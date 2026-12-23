#include "edge.h"
#include "ip_packet.h"

#include <array>
#include <unistd.h>

namespace pvpn {

namespace {
std::string address_text(const IpPacket& ip, const IpPacket::Address& addr) {
    if (ip.is_v6) return "[" + ip6_to_string(addr) + "]";
    return ip_to_string(ip.low32(addr));
}
} // namespace

bool Edge::acl_allows(const IpPacket& ip, uint32_t peer_vip) {
    if (!cfg_.acl.configured) return true;
    auto src = ip.peer_address(peer_vip, pool6_set_ ? &pool6_net_ : nullptr);
    if (cfg_.acl.allow(ip.is_v6, src, ip.is_v6, ip.dst, ip.dport)) return true;

    uint64_t suppressed = 0;
    if (acl_throttle_.allow(suppressed)) {
        auto dst = address_text(ip, ip.dst);
        if (ip.dport != 0) dst += ":" + std::to_string(ip.dport);
        log(LogLevel::Warn, "acl: deny %s -> %s, dropped (+%llu suppressed)",
            address_text(ip, src).c_str(), dst.c_str(), (unsigned long long)suppressed);
    }
    return false;
}

// 普通节点直接交给内核。子网路由器只转发到自己宣告的网段，出口可转发外网流量。
bool Edge::allow_delivery(const IpPacket& ip) {
    bool exit = cfg_.exit_node && (!ip.is_v6 || pool6_set_);
    if (!exit && local_subnets_.empty()) return true;

    uint32_t dst = ip.low32(ip.dst);
    if (ip.is_v6 ? (pool6_set_ && in_pool6(ip.dst)) : (dst == my_vip_ || in_vpn_net(dst)))
        return true;

    if (!exit && !(ip.is_v6 ? local_subnet_covers_v6(ip.dst) : local_subnet_covers_v4(dst))) {
        uint64_t suppressed = 0;
        if (fwd_log_throttle_.allow(suppressed))
            log(LogLevel::Warn, "route: %s -> %s not in advertised subnets, dropped "
                "(+%llu suppressed)", address_text(ip, ip.src).c_str(),
                address_text(ip, ip.dst).c_str(), (unsigned long long)suppressed);
        return false;
    }

    // 对地址对的首次转发记日志，IPv6 仅取低 32 位作去重键。
    if (exit_fwd_seen_.insert({ip.low32(ip.src), dst}).second)
        log(LogLevel::Info, "%s: forward%s %s -> %s via kernel %s", exit ? "exit" : "route",
            ip.is_v6 ? "6" : "", address_text(ip, ip.src).c_str(), address_text(ip, ip.dst).c_str(),
            exit ? (ip.is_v6 ? "NAT66" : "NAT") : "(subnet)");
    return true;
}

void Edge::handle_data(const Header& h, std::span<uint8_t> packet, const sockaddr_storage& from) {
    if (packet.size() < kDataOverhead) return;
    auto payload = packet.subspan(kHeaderLen);
    Peer* peer = peers_.find_by_id(h.src);
    if (peer == nullptr || peer->session.state != SessionState::Established) return;
    auto& sess = peer->session;
    auto now = std::chrono::steady_clock::now();

    uint32_t si = (static_cast<uint32_t>(payload[0]) << 24) |
                  (static_cast<uint32_t>(payload[1]) << 16) |
                  (static_cast<uint32_t>(payload[2]) << 8) | payload[3];
    // rekey 平滑切换：按 session_index 区分新旧会话——新会话包用新密钥，
    // 宽限期内的旧会话在途包用旧接收密钥解密，其余（过期/未知 index）拒绝
    const SessionKey* rx_key = nullptr;
    ReplayWindow* rx_window = nullptr;
    if (!sess.select_rx(si, now, rx_key, rx_window)) {
        log(LogLevel::Warn, "DATA from %s with stale/unknown session index %08x, dropped",
            node_id_hex(h.src).c_str(), si);
        return;
    }

    auto& job = (*batch_)[pending_rx_];
    job.packet = packet;
    job.key = rx_key;
    job.index = si;
    contexts_[pending_rx_++] = {peer, rx_window, &from};
    if (pending_rx_ == kUdpBatchMax) drain_data();
}

void Edge::drain_data() {
    if (!pending_rx_) return;
    batch_->run(CryptoBatch::Mode::Decrypt, pending_rx_);
    for (size_t i = 0; i < pending_rx_; ++i) deliver_data(i);
    pending_rx_ = 0;
}

void Edge::deliver_data(size_t i) {
    auto& job = (*batch_)[i];
    const auto& [peer, window, from] = contexts_[i];
    if (!job.ok) {
        log(LogLevel::Warn, "undecryptable DATA from %s, dropped", node_id_hex(peer->id).c_str());
        return;
    }
    if (!window->check_and_update(job.counter)) {
        log(LogLevel::Warn, "replayed/duplicate DATA from %s (counter=%llu), dropped",
            node_id_hex(peer->id).c_str(), (unsigned long long)job.counter);
        return;
    }
    auto plain = job.packet.subspan(kDataBodyOffset, job.packet.size() - kDataOverhead);
    IpPacket ip;
    if (!parse_ip_packet(plain.data(), plain.size(), ip) || !acl_allows(ip, peer->vip)) return;

    note_peer_packet(*peer, *from);
    peer->last_seen = peer->session.last_activity = std::chrono::steady_clock::now();
    if (!allow_delivery(ip)) return;
    size_t queue = tun_fds_.size() == 1 ? 0 : ip.flow_hash() % tun_fds_.size();
    if (write(tun_fds_[queue], plain.data(), plain.size()) < 0)
        log(LogLevel::Warn, "write tun failed");
    else
        ++st_tun_tx_pkts_;
}

// 虚拟 IP 优先，随后按最长前缀匹配子网，最后才走默认出口。
Peer* Edge::resolve_destination(const IpPacket& ip) {
    uint32_t dst = ip.low32(ip.dst);
    if (ip.is_v6 ? (!pool6_set_ || ip.dst == my_vip6_) : dst == my_vip_) return nullptr;

    // 多 supernode 下可存在池外 /32 的 IPv4 peer；IPv6 只在池内按低 32 位查找。
    if (!ip.is_v6 || in_pool6(ip.dst)) {
        if (Peer* peer = peers_.find_by_vip(dst)) return peer;
        if (ip.is_v6 || in_vpn_net(dst)) {
            query_peer(dst);
            return nullptr;
        }
    }

    SubnetKey sk;
    if (ip.is_v6 ? subnet_routes_.match_v6(ip.dst, sk) : subnet_routes_.match_v4(dst, sk)) {
        auto best = subnet_best_.find(sk);
        if (best != subnet_best_.end()) {
            if (Peer* peer = peers_.find_by_id(best->second)) return peer;
        }
    }
    if (cfg_.use_exit && exit_selected_ != NodeId{}) {
        if (Peer* peer = peers_.find_by_id(exit_selected_)) return peer;
    }
    auto now = std::chrono::steady_clock::now();
    if (now - last_noexit_log_ > std::chrono::seconds(5)) {
        last_noexit_log_ = now;
        log(LogLevel::Warn, "no exit node for %s, dropped", address_text(ip, ip.dst).c_str());
    }
    return nullptr;
}

void Edge::on_tun(int fd) {
    size_t count = 0;
    // TUN 直接写入固定槽的密文位置，预留外层头和认证标签。每次唤醒只读一批。
    for (size_t i = 0; i < kUdpBatchMax; ++i) {
        auto frame = batch_->frame(count);
        auto* buf = frame.data() + kDataBodyOffset;
        ssize_t n = read(fd, buf, CryptoBatch::kCapacity);
        if (n <= 0) break;
        ++st_tun_rx_pkts_;
        IpPacket ip;
        if (!parse_ip_packet(buf, static_cast<size_t>(n), ip)) continue;
        Peer* peer = resolve_destination(ip);
        if (!peer) continue;
        if (peer->path.state == PathState::Idle) start_punch(*peer);  // 有流量才开始打洞

        if (peer->session.state != SessionState::Established) {
            maybe_initiate_handshake(*peer);
            continue;  // 握手期间不缓存数据包
        }

        auto& sess = peer->session;
        auto& job = (*batch_)[count];
        job.key = &sess.tx_key;
        job.index = sess.session_index;
        job.counter = ++sess.tx_counter;
        job.flow = batch_->workers() == 1 ? 0 : ip.flow_hash();
        job.packet = frame.first(n + kDataOverhead);
        job.header = {kMsgData, peer->id, identity_.id};
        contexts_[count++].peer = peer;
    }
    batch_->run(CryptoBatch::Mode::Encrypt, count);
    for (size_t i = 0; i < count; ++i) {
        auto& job = (*batch_)[i];
        if (job.ok) route_send(*contexts_[i].peer, job.packet.data(), job.packet.size(), true);
    }
    // udp_tx_ 借用本批固定槽，必须在下一轮 TUN 读取前刷出。
    flush_udp_tx();
}

} // namespace pvpn
