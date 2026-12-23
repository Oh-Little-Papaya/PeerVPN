#include "supernode.h"

#include <chrono>
#include <cstdio>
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

// Peer -> 协议层 PeerInfo：主地址为 supernode 观察到的注册地址（v4/v6 均可，改进 16），
// 附加 edge 上报的候选地址（改进 6，打洞时双方可并行尝试）
PeerInfo peer_to_info(const Peer& p) {
    PeerInfo pi;
    pi.node_id = p.id;
    pi.vip = p.vip;
    pi.addr = addr_to_cand(p.addr);
    pi.pk = p.pk;
    for (const auto& a : p.cand_addrs) {
        if (addr_equal(a, p.addr)) continue;  // 主地址已在 addr 字段里
        pi.addrs.push_back(addr_to_cand(a));
    }
    return pi;
}
} // namespace

Supernode::Supernode(const Config& cfg) : cfg_(cfg) {
    // 解析地址池（如 "10.0.0.0/24"），它是 VPN 网段的唯一事实来源（改进 12：随 REGISTER_ACK 下发）
    auto slash = cfg.pool.find('/');
    if (slash == std::string::npos)
        throw std::invalid_argument("invalid pool (expect CIDR): " + cfg.pool);
    uint32_t base;
    if (!ip_from_string(cfg.pool.substr(0, slash), base))
        throw std::invalid_argument("invalid pool ip: " + cfg.pool);
    int prefix = -1;
    try {
        prefix = std::stoi(cfg.pool.substr(slash + 1));
    } catch (const std::exception&) {
        throw std::invalid_argument("invalid pool prefix (expect 8..30): " + cfg.pool);
    }
    if (prefix < 8 || prefix > 30)
        throw std::invalid_argument("pool prefix must be 8..30: " + cfg.pool);
    prefix_len_ = prefix;
    int host_bits = 32 - prefix;
    uint32_t mask = host_bits == 32 ? 0 : (~0u) << host_bits;
    pool_base_ = base & mask;
    uint32_t last = pool_base_ + ((1u << host_bits) - 2);  // 去掉广播地址
    self_vip_ = pool_base_ + 1;  // supernode 占第一个地址
    bindings_ = BindingTable(pool_base_, last, self_vip_);
    // 非私网地址池只警告不拒绝（RFC1918 + CGNAT 之外多半是配错）
    bool is_private = (pool_base_ & 0xff000000u) == 0x0a000000u ||    // 10.0.0.0/8
                      (pool_base_ & 0xfff00000u) == 0xac100000u ||    // 172.16.0.0/12
                      (pool_base_ & 0xffff0000u) == 0xc0a80000u ||    // 192.168.0.0/16
                      (pool_base_ & 0xffc00000u) == 0x64400000u;      // 100.64.0.0/10
    if (!is_private)
        log(LogLevel::Warn, "pool %s is not a private network (RFC1918/CGNAT), sure?",
            cfg.pool.c_str());
    // 改进 16：可选 v6 虚拟地址池（如 "fd00:10::/64"）。v6 虚拟地址 = 池前缀 | v4 虚拟 IP
    // 低 32 位（确定性派生），因此前缀需 <= /96；不配则纯 v4 行为不变
    if (!cfg.pool_v6.empty()) {
        auto s6 = cfg.pool_v6.find('/');
        if (s6 == std::string::npos)
            throw std::invalid_argument("invalid pool-v6 (expect CIDR): " + cfg.pool_v6);
        std::array<uint8_t, 16> p6{};
        if (!ip6_from_string(cfg.pool_v6.substr(0, s6), p6))
            throw std::invalid_argument("invalid pool-v6 ip: " + cfg.pool_v6);
        int plen = -1;
        try {
            plen = std::stoi(cfg.pool_v6.substr(s6 + 1));
        } catch (const std::exception&) {
            throw std::invalid_argument("invalid pool-v6 prefix (expect 8..96): " + cfg.pool_v6);
        }
        if (plen < 8 || plen > 96)
            throw std::invalid_argument("pool-v6 prefix must be 8..96: " + cfg.pool_v6);
        PoolV6 pool;
        pool.prefix = ip6_mask_prefix(p6, plen);
        pool.len = static_cast<uint8_t>(plen);
        pool6_ = pool;
        // 非 ULA（fc00::/7）只警告不拒绝
        if ((p6[0] & 0xfe) != 0xfc)
            log(LogLevel::Warn, "pool-v6 %s is not a ULA network (fc00::/7), sure?",
                cfg.pool_v6.c_str());
    }
    bindings_path_ = cfg_.data_dir + "/bindings";  // 改进 13：绑定表持久化文件
}

// 地址分配策略在 binding.cpp（改进 13 起单测可覆盖）；这里只负责分配变化后的持久化
uint32_t Supernode::allocate_vip(const NodeId& id, std::optional<uint32_t> want) {
    bool changed = false;
    uint32_t vip = bindings_.allocate(id, want, changed);
    if (changed) {
        try {
            bindings_.save(bindings_path_);
        } catch (const std::exception& e) {
            // 持久化失败不影响本次分配（重启后该绑定丢失，退化为旧行为），但必须有日志
            log(LogLevel::Error, "persist bindings failed: %s", e.what());
        }
    }
    return vip;
}

void Supernode::on_udp() {
    // 批量收取（改进 15）：一次 recvmmsg 最多 kUdpBatchMax 个包；队列有剩余时
    // level-trigger 的 epoll 会再次唤醒，与原"循环 recvfrom 到 EAGAIN"等价
    size_t pkts = udp_rx_.recv(udp_fd_);
    st_udp_rx_pkts_ += pkts;  // 改进 17 统计
    for (size_t i = 0; i < pkts; i++) {
        uint8_t* buf = udp_rx_.data(i);
        size_t n = udp_rx_.len(i);
        st_udp_rx_bytes_ += n;
        const sockaddr_storage& from = udp_rx_.from(i);
        Header h;
        if (!decode_header(buf, n, h)) continue;
        const uint8_t* payload = buf + kHeaderLen;
        size_t plen = n - kHeaderLen;

        if (h.type == kMsgPeerQuery) {
            handle_peer_query(h, payload, plen, from);
            continue;
        }
        if (h.type != kMsgRegister) {
            relay_forward(i, h);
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
        // 控制面保护（改进 3）：验签（含时间戳防重放）+ PSK 准入门（本端配了 PSK 才强制）；
        // 改进 22：验签通过后签名查重，窗口内的重放 REGISTER 直接拒
        uint32_t reg_ts = 0;
        auto auth = control_verify("PVPN-REG", kMsgRegister, h.dst, node_id, pk,
                                   cfg_.psk.has_value() ? cfg_.psk->data() : nullptr, payload,
                                   plen, now_unix(), reg_ts, &seen_sigs_);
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
        st_registers_++;  // 改进 17 统计：验签通过并受理的注册
        const Peer* existing = peers_.find_by_id(node_id);
        bool is_new = existing == nullptr;
        // 改进 7：注册来源地址变化（节点漫游 / NAT 映射变化）
        bool addr_changed = existing != nullptr && !addr_equal(existing->addr, from);
        Peer& registered = peers_.upsert(node_id, vip, from, pk);
        // 候选地址（改进 6/16）：观察到的注册来源地址置顶 + edge 上报的局域网地址
        // （v4/v6 均可），去重限量；每次注册刷新（局域网地址可能变化）
        std::vector<sockaddr_storage> extra;
        for (const auto& a : local_addrs) extra.push_back(addr_from_cand(a));
        peers_.update_candidates(registered, merge_candidate_addrs(from, extra));
        if (is_new)
            log(LogLevel::Info, "register: node=%s vip=%s addr=%s candidates=%zu (peers=%zu)",
                node_id_hex(node_id).c_str(), ip_to_string(vip).c_str(),
                addr_to_string(from).c_str(),
                registered.cand_addrs.size(), peers_.size());

        // REGISTER_ACK：分配的虚拟 IP + supernode 公钥（TOFU 用）+ 地址池网段（改进 12）
        // [+ v6 地址池（改进 16，配了 --pool-v6 才下发）]
        // + 当前全部已知 peer 列表，由 supernode 签名（改进 3，edge 验签防伪造/篡改）
        std::vector<PeerInfo> infos;
        infos.reserve(peers_.size());
        for (const auto& [id, p] : peers_.entries()) infos.push_back(peer_to_info(p));
        auto ack_payload =
            build_register_ack(vip, identity_.pk, pool_base_,
                               static_cast<uint8_t>(prefix_len_), pool6_, infos);
        control_sign(identity_, "PVPN-REGACK", kMsgRegisterAck, node_id, now_unix(), nullptr,
                     ack_payload);
        Header ah;
        ah.type = kMsgRegisterAck;
        ah.dst = node_id;
        ah.src = identity_.id;
        auto pkt = encode_packet(ah, ack_payload);
        udp_tx_.push(pkt.data(), pkt.size(), from);  // 攒批，随本批收包处理完统一刷出

        // 改进 7：注册地址变化 => 主动把新地址（PEER_INFO）推送给其余在线 peer。
        // 对端收到后向新地址探测打洞（Direct 保留实测地址、漫游回包到达即切换），
        // 明显快于心跳超时（kDirectTimeout，批次 9 起 15s）的被动收敛
        if (addr_changed) {
            PeerInfo pi = peer_to_info(registered);
            size_t notified = 0;
            for (const auto& [id, p] : peers_.entries()) {
                if (p.id == node_id) continue;
                auto push = build_peer_info(identity_.pk, {pi});
                control_sign(identity_, "PVPN-PINFO", kMsgPeerInfo, p.id, now_unix(), nullptr,
                             push);
                Header ph;
                ph.type = kMsgPeerInfo;
                ph.dst = p.id;
                ph.src = identity_.id;
                auto push_pkt = encode_packet(ph, push);
                udp_tx_.push(push_pkt.data(), push_pkt.size(), p.addr);
                notified++;
            }
            log(LogLevel::Info, "peer %s addr changed -> %s, pushed to %zu peer(s) (roaming?)",
                node_id_hex(node_id).c_str(), addr_to_string(from).c_str(), notified);
        }
    }
    // 本批收包产生的全部发送一次刷出（改进 15）；失败包计数告警（UDP 尽力而为）
    if (!udp_tx_.empty()) {
        size_t n = udp_tx_.size();
        size_t failed = udp_tx_.flush();
        st_udp_tx_pkts_ += n - failed;  // 改进 17 统计
        if (failed > 0)
            log(LogLevel::Warn, "udp send: %zu packet(s) dropped (socket send buffer full?)",
                failed);
    }
}

void Supernode::handle_peer_query(const Header& h, const uint8_t* payload, size_t len,
                                  const sockaddr_storage& from) {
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
                               now_unix(), q_ts, &seen_sigs_);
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
    udp_tx_.push(pkt.data(), pkt.size(), from);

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
            udp_tx_.push(push_pkt.data(), push_pkt.size(), p->addr);
            log(LogLevel::Info, "notify %s about %s (punch assist)",
                node_id_hex(p->id).c_str(), node_id_hex(querier->id).c_str());
        }
    }
}

void Supernode::relay_forward(size_t slot, const Header& h) {
    const auto& from = udp_rx_.from(slot);
    const size_t n = udp_rx_.len(slot);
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
    if (addr_equal(target->addr, from)) return;  // 发回来源会形成环路
    udp_rx_.data(slot)[kHeaderTtlOffset]--;
    // on_udp 在本批结束时同步发送，期间接收槽一直有效。
    udp_tx_.forward(udp_rx_, slot, target->addr);
    st_relay_pkts_++;     // 改进 17 统计
    st_relay_bytes_ += n;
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

// 改进 17：状态查询快照（纯文本 kv 行；`peervpn status` 原样打印，脚本可 grep/awk）
std::string Supernode::build_status() const {
    std::string o;
    char num[256];
    auto now = std::chrono::steady_clock::now();
    o += "role=supernode\n";
    o += "gso_packets=" + std::to_string(udp_tx_.gso_packets()) + "\n";
    o += "gro_packets=" + std::to_string(udp_rx_.gro_packets()) + "\n";
    o += "node_id=" + node_id_hex(identity_.id) + "\n";
    o += "listen=" + cfg_.listen + "\n";
    o += "pool=" + cfg_.pool + "\n";
    if (pool6_.has_value()) o += "pool_v6=" + cfg_.pool_v6 + "\n";
    std::snprintf(num, sizeof(num), "uptime_s=%lld\n",
                  (long long)std::chrono::duration_cast<std::chrono::seconds>(now - started_)
                      .count());
    o += num;
    std::snprintf(num, sizeof(num), "peers=%zu\nbindings=%zu\n", peers_.size(),
                  bindings_.size());
    o += num;
    // 注册表：node_id / 虚拟 IP / 注册来源地址 / 打洞候选数 / 最近注册距今
    for (const auto& [id, p] : peers_.entries()) {
        o += "peer node_id=" + node_id_hex(p.id) + " vip=" + ip_to_string(p.vip);
        o += " addr=" + addr_to_string(p.addr);
        std::snprintf(num, sizeof(num), " candidates=%zu seen_age_s=%lld\n",
                      p.cand_addrs.size(),
                      (long long)std::chrono::duration_cast<std::chrono::seconds>(now - p.last_seen)
                          .count());
        o += num;
    }
    std::snprintf(num, sizeof(num),
                  "counters udp_rx_pkts=%llu udp_rx_bytes=%llu udp_tx_pkts=%llu"
                  " relay_pkts=%llu relay_bytes=%llu registers=%llu\n",
                  (unsigned long long)st_udp_rx_pkts_, (unsigned long long)st_udp_rx_bytes_,
                  (unsigned long long)st_udp_tx_pkts_, (unsigned long long)st_relay_pkts_,
                  (unsigned long long)st_relay_bytes_, (unsigned long long)st_registers_);
    o += num;
    return o;
}

int Supernode::run() {
    identity_ = load_or_create_identity(cfg_.data_dir);
    bindings_.load(bindings_path_);  // 改进 13：恢复重启前的地址绑定（不存在则空表）
    started_ = std::chrono::steady_clock::now();
    sockaddr_storage listen_addr{};
    if (!parse_addr(cfg_.listen, listen_addr))
        throw std::invalid_argument("invalid --listen addr: " + cfg_.listen);
    udp_fd_ = udp_socket_bind(listen_addr);
    udp_rx_.enable_gro(udp_fd_);
    udp_tx_ = UdpSendQueue(udp_fd_);
    log(LogLevel::Info, "supernode listening on %s, node_id=%s, pool %s (self vip %s)%s%s",
        addr_to_string(listen_addr).c_str(), node_id_hex(identity_.id).c_str(),
        cfg_.pool.c_str(), ip_to_string(self_vip_).c_str(),
        pool6_.has_value() ? (", pool-v6 " + cfg_.pool_v6).c_str() : "",
        cfg_.psk.has_value() ? ", PSK admission enabled" : "");

    loop_.add_fd(udp_fd_, [this] { on_udp(); });
    loop_.add_timer(kTickInterval, [this] { on_tick(); });
    // 改进 17：状态查询 IPC（默认 <data-dir>/peervpn.sock；"off" 关闭；失败只告警）
    {
        std::string sock = cfg_.status_socket.empty() ? cfg_.data_dir + "/peervpn.sock"
                                                      : cfg_.status_socket;
        if (sock != "off") {
            try {
                status_.start(sock, [this] { return build_status(); }, loop_);
                log(LogLevel::Info, "status socket: %s", sock.c_str());
            } catch (const std::exception& e) {
                log(LogLevel::Warn, "status socket disabled: %s", e.what());
            }
        }
    }
    loop_.run();
    // 改进 18：优雅停机——删 status socket 文件、关 fd（supernode 无系统配置要清理）
    log(LogLevel::Info, "shutting down");
    status_.stop();
    close(udp_fd_);
    return 0;
}

} // namespace pvpn
