#include "supernode.h"

#include <chrono>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <stdexcept>
#include <unistd.h>
#include <vector>

#include "log.h"

namespace pvpn {

namespace {
constexpr auto kKeepaliveExpire = std::chrono::seconds(60);
constexpr auto kTickInterval = std::chrono::milliseconds(10000);

// 控制消息时间戳（unix 秒）
uint32_t now_unix() { return static_cast<uint32_t>(std::time(nullptr)); }

// Peer -> 协议层 PeerInfo：主地址为 supernode 观察到的注册地址，
// 附加 edge 上报的候选地址（改进 6，打洞时双方可并行尝试）
PeerInfo peer_to_info(const Peer& p) {
    PeerInfo pi;
    pi.node_id = p.id;
    pi.vip = p.vip;
    pi.ip = ntohl(p.addr.sin_addr.s_addr);
    pi.port = ntohs(p.addr.sin_port);
    pi.pk = p.pk;
    for (const auto& a : p.cand_addrs) {
        if (a.sin_addr.s_addr == p.addr.sin_addr.s_addr && a.sin_port == p.addr.sin_port)
            continue;  // 主地址已在 ip/port 字段里
        pi.addrs.push_back({ntohl(a.sin_addr.s_addr), ntohs(a.sin_port)});
    }
    return pi;
}
} // namespace

Supernode::Supernode(const Config& cfg) : cfg_(cfg) {
    // 解析地址池 "10.0.0.0/24"
    auto slash = cfg.pool.find('/');
    if (slash == std::string::npos)
        throw std::invalid_argument("invalid pool (expect CIDR): " + cfg.pool);
    uint32_t base;
    if (!ip_from_string(cfg.pool.substr(0, slash), base))
        throw std::invalid_argument("invalid pool ip: " + cfg.pool);
    int prefix = std::stoi(cfg.pool.substr(slash + 1));
    if (prefix < 8 || prefix > 30)
        throw std::invalid_argument("pool prefix must be 8..30: " + cfg.pool);
    prefix_len_ = prefix;
    int host_bits = 32 - prefix;
    uint32_t mask = host_bits == 32 ? 0 : (~0u) << host_bits;
    pool_base_ = base & mask;
    pool_last_ = pool_base_ + ((1u << host_bits) - 1) - 1;  // 去掉广播地址
    self_vip_ = pool_base_ + 1;                             // supernode 占第一个地址
}

uint32_t Supernode::allocate_vip(const NodeId& id, std::optional<uint32_t> want) {
    auto in_pool = [&](uint32_t ip) { return ip >= pool_base_ + 1 && ip <= pool_last_; };
    auto it = bindings_.find(id);
    if (it != bindings_.end()) {
        // 多 SN（M7）：edge 带来的 IP 不在本池 => 是经其他 SN 分配的权威地址，更新记录
        if (want.has_value() && !in_pool(*want) && it->second != *want) {
            log(LogLevel::Info, "record binding update: node=%s vip %s -> %s (allocated elsewhere)",
                node_id_hex(id).c_str(), ip_to_string(it->second).c_str(),
                ip_to_string(*want).c_str());
            it->second = *want;
        }
        return it->second;
    }

    auto used = [&](uint32_t ip) {
        if (ip == self_vip_) return true;
        for (const auto& [nid, vip] : bindings_) {
            (void)nid;
            if (vip == ip) return true;
        }
        return false;
    };

    // 多 supernode（M7，design §4.1）：want_ip 不在本池说明本节点不是分配 SN，
    // 只记录绑定、不分配（地址段预划分不重叠，记录哪台 SN 的段都行）
    if (want.has_value() && !in_pool(*want)) {
        bindings_[id] = *want;
        log(LogLevel::Info, "record binding: node=%s vip=%s (allocated elsewhere)",
            node_id_hex(id).c_str(), ip_to_string(*want).c_str());
        return *want;
    }
    // edge 想续用旧 IP：在池内且空闲则满足
    if (want.has_value() && in_pool(*want) && !used(*want)) {
        bindings_[id] = *want;
        return *want;
    }
    // 顺序扫描找第一个空闲地址
    for (uint32_t ip = pool_base_ + 1; ip <= pool_last_; ip++) {
        if (!used(ip)) {
            bindings_[id] = ip;
            return ip;
        }
    }
    throw std::runtime_error("address pool exhausted");
}

void Supernode::on_udp() {
    uint8_t buf[65536];
    for (;;) {
        sockaddr_in from{};
        ssize_t n = udp_recv(udp_fd_, buf, sizeof(buf), from);
        if (n < 0) break;  // EAGAIN
        Header h;
        if (!decode_header(buf, static_cast<size_t>(n), h)) continue;
        const uint8_t* payload = buf + kHeaderLen;
        size_t plen = static_cast<size_t>(n) - kHeaderLen;

        if (h.type == kMsgPeerQuery) {
            handle_peer_query(h, payload, plen, from);
            continue;
        }
        if (h.type != kMsgRegister) {
            relay_forward(buf, static_cast<size_t>(n), h, from);
            continue;
        }

        NodeId node_id{};
        Ed25519Pk pk{};
        std::optional<uint32_t> want;
        std::vector<AddrCand> local_addrs;  // edge 上报的本机局域网候选地址（改进 6）
        if (!parse_register(payload, plen, node_id, pk, want, local_addrs)) {
            log(LogLevel::Warn, "malformed REGISTER from %s", addr_to_string(from).c_str());
            continue;
        }
        // 校验公钥哈希 == node_id，防冒名注册
        if (node_id_from_pubkey(pk) != node_id) {
            log(LogLevel::Warn, "REGISTER from %s: pubkey hash != node_id %s, rejected",
                addr_to_string(from).c_str(), node_id_hex(node_id).c_str());
            continue;
        }
        // 控制面保护（改进 3）：验签（含时间戳防重放）+ PSK 准入门（本端配了 PSK 才强制）
        uint32_t reg_ts = 0;
        auto auth = control_verify("PVPN-REG", kMsgRegister, h.dst, node_id, pk,
                                   cfg_.psk.has_value() ? cfg_.psk->data() : nullptr, payload,
                                   plen, now_unix(), reg_ts);
        if (auth != CtrlAuth::Ok) {
            log(LogLevel::Warn, "REGISTER from %s (node=%s) rejected: %s",
                addr_to_string(from).c_str(), node_id_hex(node_id).c_str(),
                ctrl_auth_str(auth));
            continue;
        }

        uint32_t vip;
        try {
            vip = allocate_vip(node_id, want);
        } catch (const std::exception& e) {
            log(LogLevel::Error, "allocate vip failed: %s", e.what());
            continue;
        }
        const Peer* existing = peers_.find_by_id(node_id);
        bool is_new = existing == nullptr;
        // 改进 7：注册来源地址变化（节点漫游 / NAT 映射变化）
        bool addr_changed = existing != nullptr &&
                            (existing->addr.sin_addr.s_addr != from.sin_addr.s_addr ||
                             existing->addr.sin_port != from.sin_port);
        peers_.upsert(node_id, vip, from, pk);
        // 候选地址（改进 6）：观察到的注册来源地址置顶 + edge 上报的局域网地址，去重限量；
        // 每次注册刷新（局域网地址可能变化）
        std::vector<sockaddr_in> extra;
        for (const auto& a : local_addrs) extra.push_back(make_addr(a.ip, a.port));
        peers_.find_by_id(node_id)->cand_addrs = merge_candidate_addrs(from, extra);
        if (is_new)
            log(LogLevel::Info, "register: node=%s vip=%s addr=%s candidates=%zu (peers=%zu)",
                node_id_hex(node_id).c_str(), ip_to_string(vip).c_str(),
                addr_to_string(from).c_str(),
                peers_.find_by_id(node_id)->cand_addrs.size(), peers_.size());

        // REGISTER_ACK：分配的虚拟 IP + supernode 公钥（TOFU 用）+ 当前全部已知 peer 列表，
        // 由 supernode 签名（改进 3，edge 验签防伪造/篡改）
        std::vector<PeerInfo> infos;
        for (const auto& p : peers_.list()) infos.push_back(peer_to_info(p));
        auto ack_payload = build_register_ack(vip, identity_.pk, infos);
        control_sign(identity_, "PVPN-REGACK", kMsgRegisterAck, node_id, now_unix(), nullptr,
                     ack_payload);
        Header ah;
        ah.type = kMsgRegisterAck;
        ah.dst = node_id;
        ah.src = identity_.id;
        auto pkt = encode_packet(ah, ack_payload);
        udp_send(udp_fd_, pkt.data(), pkt.size(), from);

        // 改进 7：注册地址变化 => 主动把新地址（PEER_INFO）推送给其余在线 peer。
        // 对端收到后向新地址探测打洞（Direct 保留实测地址、漫游回包到达即切换），
        // 明显快于 45s 心跳超时的被动收敛
        if (addr_changed) {
            PeerInfo pi = peer_to_info(*peers_.find_by_id(node_id));
            size_t notified = 0;
            for (const auto& p : peers_.list()) {
                if (p.id == node_id) continue;
                auto push = build_peer_info(identity_.pk, {pi});
                control_sign(identity_, "PVPN-PINFO", kMsgPeerInfo, p.id, now_unix(), nullptr,
                             push);
                Header ph;
                ph.type = kMsgPeerInfo;
                ph.dst = p.id;
                ph.src = identity_.id;
                auto push_pkt = encode_packet(ph, push);
                udp_send(udp_fd_, push_pkt.data(), push_pkt.size(), p.addr);
                notified++;
            }
            log(LogLevel::Info, "peer %s addr changed -> %s, pushed to %zu peer(s) (roaming?)",
                node_id_hex(node_id).c_str(), addr_to_string(from).c_str(), notified);
        }
    }
}

void Supernode::handle_peer_query(const Header& h, const uint8_t* payload, size_t len,
                                  const sockaddr_in& from) {
    // 控制面保护（改进 3）：查询者必须是已注册节点，用其注册公钥验签 + PSK 门
    const Peer* querier_peer = peers_.find_by_id(h.src);
    if (querier_peer == nullptr) {
        log(LogLevel::Warn, "PEER_QUERY from unregistered node %s (%s), dropped",
            node_id_hex(h.src).c_str(), addr_to_string(from).c_str());
        return;
    }
    uint32_t q_ts = 0;
    auto auth = control_verify("PVPN-PQUERY", kMsgPeerQuery, h.dst, h.src, querier_peer->pk,
                               cfg_.psk.has_value() ? cfg_.psk->data() : nullptr, payload, len,
                               now_unix(), q_ts);
    if (auth != CtrlAuth::Ok) {
        log(LogLevel::Warn, "PEER_QUERY from %s (node=%s) rejected: %s",
            addr_to_string(from).c_str(), node_id_hex(h.src).c_str(), ctrl_auth_str(auth));
        return;
    }

    std::optional<NodeId> id;
    std::optional<uint32_t> vip;
    if (!parse_peer_query(payload, len, id, vip)) {
        log(LogLevel::Warn, "malformed PEER_QUERY from %s", addr_to_string(from).c_str());
        return;
    }
    const Peer* p = nullptr;
    if (id.has_value())
        p = peers_.find_by_id(*id);
    else
        p = peers_.find_by_vip(*vip);

    std::vector<PeerInfo> found;
    if (p != nullptr) found.push_back(peer_to_info(*p));
    // PEER_INFO 由 supernode 签名（改进 3）
    auto out = build_peer_info(identity_.pk, found);
    control_sign(identity_, "PVPN-PINFO", kMsgPeerInfo, h.src, now_unix(), nullptr, out);
    Header ih;
    ih.type = kMsgPeerInfo;
    ih.dst = h.src;
    ih.src = identity_.id;
    auto pkt = encode_packet(ih, out);
    udp_send(udp_fd_, pkt.data(), pkt.size(), from);

    // 协助打洞：把查询者的地址推给目标，双方同时 PUNCH 穿透 NAT（推送携带全部候选地址，改进 6）
    if (p != nullptr && h.src != p->id) {
        const Peer* querier = peers_.find_by_id(h.src);
        if (querier != nullptr) {
            auto push = build_peer_info(identity_.pk, {peer_to_info(*querier)});
            control_sign(identity_, "PVPN-PINFO", kMsgPeerInfo, p->id, now_unix(), nullptr, push);
            Header ph;
            ph.type = kMsgPeerInfo;
            ph.dst = p->id;  // 推给目标（此前误写 querier->id，会被目标当转发包丢弃）
            ph.src = identity_.id;
            auto push_pkt = encode_packet(ph, push);
            udp_send(udp_fd_, push_pkt.data(), push_pkt.size(), p->addr);
            log(LogLevel::Info, "notify %s about %s (punch assist)",
                node_id_hex(p->id).c_str(), node_id_hex(querier->id).c_str());
        }
    }
}

void Supernode::relay_forward(uint8_t* buf, size_t n, const Header& h,
                              const sockaddr_in& from) {
    NodeId zero{};
    // dst 是自己或全零：发给 supernode 的控制消息，不认识的类型直接丢
    if (h.dst == identity_.id || h.dst == zero) return;
    // 中继源端认证（改进 4）：src 必须已注册且注册地址 == 包来源地址，
    // 防伪造外层头部注入定向垃圾流量（限速日志）
    if (!relay_source_ok(peers_, h.src, from)) {
        uint64_t suppressed = 0;
        if (relay_drop_throttle_.allow(suppressed)) {
            std::string suffix =
                suppressed > 0 ? " (+" + std::to_string(suppressed) + " suppressed)" : "";
            log(LogLevel::Warn, "relay: unauthenticated src %s from %s, dropped%s",
                node_id_hex(h.src).c_str(), addr_to_string(from).c_str(), suffix.c_str());
        }
        return;
    }
    if (h.ttl <= 1) {
        log(LogLevel::Warn, "relay: ttl exhausted, drop %s -> %s (type=0x%02x)",
            node_id_hex(h.src).c_str(), node_id_hex(h.dst).c_str(), h.type);
        return;
    }
    const Peer* target = peers_.find_by_id(h.dst);
    if (target == nullptr) {
        log(LogLevel::Warn, "relay: unknown dst %s, dropped", node_id_hex(h.dst).c_str());
        return;
    }
    if (target->addr.sin_addr.s_addr == from.sin_addr.s_addr &&
        target->addr.sin_port == from.sin_port)
        return;  // 发回来源会形成环路
    buf[33]--;  // ttl-1（外层头部偏移 33，payload 原样不动）
    udp_send(udp_fd_, buf, n, target->addr);
    // 逐包日志限速（M7）：1s 窗口最多一条，抑制数随下一条输出
    uint64_t suppressed = 0;
    if (relay_log_throttle_.allow(suppressed)) {
        std::string suffix =
            suppressed > 0 ? " (+" + std::to_string(suppressed) + " suppressed)" : "";
        log(LogLevel::Info, "relay: type=0x%02x %s -> %s (%zu bytes, ttl=%u)%s", h.type,
            node_id_hex(h.src).c_str(), node_id_hex(h.dst).c_str(), n,
            static_cast<unsigned>(h.ttl - 1), suffix.c_str());
    }
}

void Supernode::on_tick() {
    size_t removed = peers_.expire(kKeepaliveExpire);
    if (removed > 0)
        log(LogLevel::Info, "expired %zu peer(s), now %zu online", removed, peers_.size());
}

int Supernode::run() {
    identity_ = load_or_create_identity(cfg_.data_dir);
    sockaddr_in listen_addr{};
    if (!parse_addr(cfg_.listen, listen_addr))
        throw std::invalid_argument("invalid --listen addr: " + cfg_.listen);
    udp_fd_ = udp_socket_bind(listen_addr);
    log(LogLevel::Info, "supernode listening on %s, node_id=%s, pool %s (self vip %s)%s",
        addr_to_string(listen_addr).c_str(), node_id_hex(identity_.id).c_str(),
        cfg_.pool.c_str(), ip_to_string(self_vip_).c_str(),
        cfg_.psk.has_value() ? ", PSK admission enabled" : "");

    loop_.add_fd(udp_fd_, [this] { on_udp(); });
    loop_.add_timer(kTickInterval, [this] { on_tick(); });
    loop_.run();
    close(udp_fd_);
    return 0;
}

} // namespace pvpn
