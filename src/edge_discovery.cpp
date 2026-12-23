#include "edge.h"

#include <algorithm>
#include <cstring>
#include <ctime>
#include <ifaddrs.h>
#include <net/if.h>
#include "tun.h"

namespace pvpn {

namespace {
uint32_t ctrl_ts_now() { return static_cast<uint32_t>(std::time(nullptr)); }
} // namespace

// 枚举本机局域网候选地址（排除回环与本 VPN 的 TUN 网卡；v6 只取全球单播，
// 跳过链路本地 fe80::/10——链路本地地址带 scope 无法作为打洞候选），
// 端口取 UDP socket 绑定端口（双栈 socket 同端口收发 v4/v6）；注册时上报，
// 同网段的 peer 可直接打通局域网地址
std::vector<AddrCand> Edge::enum_local_addrs() {
    std::vector<AddrCand> out;
    sockaddr_storage bound{};
    socklen_t blen = sizeof(bound);
    if (getsockname(udp_fd_, reinterpret_cast<sockaddr*>(&bound), &blen) < 0) return out;
    uint16_t port = addr_port(bound);
    ifaddrs* ifs = nullptr;
    if (getifaddrs(&ifs) != 0) return out;
    for (ifaddrs* it = ifs; it != nullptr; it = it->ifa_next) {
        if (it->ifa_addr == nullptr) continue;
        if ((it->ifa_flags & IFF_LOOPBACK) != 0) continue;
        if (cfg_.tun_name == it->ifa_name) continue;  // VPN 虚拟地址不是打洞候选
        AddrCand c;
        c.port = port;
        if (it->ifa_addr->sa_family == AF_INET) {
            auto* sin = reinterpret_cast<sockaddr_in*>(it->ifa_addr);
            std::memcpy(c.ip.data(), &sin->sin_addr, 4);
        } else if (it->ifa_addr->sa_family == AF_INET6) {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(it->ifa_addr);
            const uint8_t* a = sin6->sin6_addr.s6_addr;
            if ((a[0] & 0xff) == 0xfe && (a[1] & 0xc0) == 0x80) continue;  // fe80::/10 链路本地
            if (IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr)) continue;
            c.is_v6 = true;
            std::memcpy(c.ip.data(), a, 16);
        } else {
            continue;
        }
        bool dup = false;
        for (const auto& e : out) {
            if (e.is_v6 == c.is_v6 && e.ip == c.ip) {
                dup = true;
                break;
            }
        }
        if (!dup) out.push_back(c);
    }
    freeifaddrs(ifs);
    return out;
}

// 节点漫游主动检测。周期性枚举本机接口地址并与快照比较，发现变化（漫游/
// 网络切换）立即向所有 supernode 重注册（不等 10s 周期），并对所有 Direct peer 主动
// 发 PUNCH——对端从本端新地址收到合法包即由 note_peer_packet 更新锁定地址，
// 明显快于心跳超时（kDirectTimeout，批次 9 起 15s）的被动收敛
void Edge::check_roaming() {
    auto cur = enum_local_addrs();
    if (std::is_permutation(cur.begin(), cur.end(), last_local_addrs_.begin(),
                            last_local_addrs_.end())) return;
    last_local_addrs_ = std::move(cur);
    log(LogLevel::Info, "local addresses changed (roaming?), re-registering and re-punching");
    send_register();  // 立即重注册，supernode 侧地址/候选集即时刷新
    peers_.for_each([this](Peer& p) {
        if (p.path.state == PathState::Direct) send_punch(p);  // 让对端尽快看到新来源地址
    });
}

void Edge::send_register() {
    std::optional<uint32_t> want;
    if (my_vip_ != 0) want = my_vip_;  // 希望续用已分配的 IP（多 SN：非分配 SN 只记录）
    // 随注册上报本机局域网候选地址（每次注册重新枚举，接口变化可刷新）
    auto payload = build_register(identity_.id, identity_.pk, want, enum_local_addrs());
    Header h;
    h.type = kMsgRegister;
    h.dst.fill(0);  // 控制消息发往 supernode，dst 全零
    h.src = identity_.id;
    // 控制面保护：签名 + 时间戳；配了 PSK 则附带 AUTH_MAC 准入门
    control_sign(identity_, "PVPN-REG", kMsgRegister, h.dst, ctrl_ts_now(),
                 cfg_.psk.has_value() ? cfg_.psk->data() : nullptr, payload);
    auto pkt = encode_packet(h, payload);
    // 向全部 supernode 注册（M7 容灾）；未分配 IP 时第一个响应的 SN 即分配 SN
    for (const auto& sn : sn_addrs_) {
        udp_tx_.push(pkt.data(), pkt.size(), sn);  // 攒批，随本周期结束统一刷出
    }
    // 注册迟迟无应答：多半是 supernode 拒绝（PSK 不一致会明确记录在 supernode 日志）
    auto now = std::chrono::steady_clock::now();
    if (my_vip_ == 0 && now - started_ > std::chrono::seconds(30) &&
        now - last_noack_log_ > std::chrono::seconds(30)) {
        last_noack_log_ = now;
        log(LogLevel::Warn,
            "no REGISTER_ACK from any supernode yet (check address / PSK match on both sides)");
    }
}

// supernode 控制消息统一校验（TOFU + 签名 + 时间戳）
bool Edge::check_sn_auth(const Header& h, const char* domain, uint8_t msg_type,
                         const Ed25519Pk& sn_pk, const uint8_t* payload, size_t len,
                         const sockaddr_storage& from) {
    if (!is_sn_addr(from)) return false;  // 只接受配置的 supernode 发来的控制消息
    // 外层 src 必须是消息内公钥对应的 node_id（防张冠李戴）
    if (node_id_from_pubkey(sn_pk) != h.src) {
        log(LogLevel::Warn, "%s from %s: pubkey hash != src node_id, rejected", domain,
            addr_to_string(from).c_str());
        return false;
    }
    // 首次信任会持久化公钥，因此必须先验证签名、时间戳和重放缓存。
    uint32_t ts = 0;
    auto auth = control_verify(domain, msg_type, identity_.id, h.src, sn_pk, nullptr, payload,
                               len, ctrl_ts_now(), ts, &seen_sigs_);
    if (auth != CtrlAuth::Ok) {
        log(LogLevel::Warn, "%s from %s rejected: %s", domain, addr_to_string(from).c_str(),
            ctrl_auth_str(auth));
        return false;
    }
    if (!tofu_->check(addr_to_string(from), sn_pk)) {
        log(LogLevel::Error,
            "supernode %s pubkey mismatch (pinned fingerprint or changed TOFU key, possible "
            "MITM), rejecting its messages",
            addr_to_string(from).c_str());
        return false;
    }
    return true;
}

void Edge::handle_register_ack(const Header& h, const uint8_t* payload, size_t len,
                               const sockaddr_storage& from) {
    uint32_t vip;
    Ed25519Pk sn_pk{};
    uint32_t pool_net = 0;
    uint8_t pool_prefix = 0;  // supernode 下发的地址池网段；0 = 未下发（旧版本）
    std::optional<PoolV6> pool6;  // supernode 下发的 v6 地址池；空 = 未下发（纯 v4）
    std::vector<PeerInfo> peers;
    if (!parse_register_ack(payload, len, vip, sn_pk, pool_net, pool_prefix, pool6, peers)) {
        log(LogLevel::Warn, "malformed REGISTER_ACK, ignored");
        return;
    }
    if (!check_sn_auth(h, "PVPN-REGACK", kMsgRegisterAck, sn_pk, payload, len, from)) return;

    // 记录响应时间；中继/查询固定走最近有响应的 supernode
    auto now = std::chrono::steady_clock::now();
    for (size_t i = 0; i < sn_addrs_.size(); i++) {
        if (addr_equal(sn_addrs_[i], from)) {
            sn_ack_[i] = now;
            if (sn_ack_[i] >= sn_ack_[sn_cur_]) sn_cur_ = i;
        }
    }

    if (!vip_configured_) {
        my_vip_ = vip;
        // 网段以下发的地址池为准（须合法且包含分到的 vip）；否则回退 /24 兼容旧版本
        if (pool_prefix >= 8 && pool_prefix <= 30) {
            uint32_t mask = ~0u << (32 - pool_prefix);
            if ((vip & mask) == pool_net) {
                pool_net_ = pool_net;
                pool_mask_ = mask;
                pool_prefix_ = pool_prefix;
            } else {
                log(LogLevel::Warn, "pool %s/%u from %s does not contain vip %s, fallback to /24",
                    ip_to_string(pool_net).c_str(), pool_prefix, addr_to_string(from).c_str(),
                    ip_to_string(vip).c_str());
            }
        }
        if (pool_net_ == 0) {  // 未下发或不一致：与 vip 同段的 /24（默认 10.0.0.0/24 兼容）
            pool_mask_ = 0xffffff00u;
            pool_net_ = my_vip_ & pool_mask_;
            pool_prefix_ = 24;
        }
        tun_config_addr(cfg_.tun_name, my_vip_, pool_prefix_);
        vip_configured_ = true;
        // 下发了 v6 地址池则派生本节点 v6 虚拟地址（前缀 | v4 vip 低 32 位）并配 TUN。
        // v6 配置失败只告警（退化为纯 v4），不影响已配好的 v4
        if (pool6.has_value() && pool6->len >= 8 && pool6->len <= 96) {
            pool6_net_ = ip6_mask_prefix(pool6->prefix, pool6->len);
            pool6_prefix_len_ = pool6->len;
            my_vip6_ = vip6_from_vip4(pool6_net_, my_vip_);
            try {
                tun_config_addr6(cfg_.tun_name, my_vip6_, pool6_prefix_len_);
                pool6_set_ = true;
            } catch (const std::exception& e) {
                log(LogLevel::Warn, "v6 overlay disabled: %s", e.what());
            }
        }
        log(LogLevel::Info, "registered: vip=%s%s vpn-net=%s/%d peers=%zu (via %s)",
            ip_to_string(my_vip_).c_str(),
            pool6_set_ ? (", vip6=" + ip6_to_string(my_vip6_)).c_str() : "",
            ip_to_string(pool_net_).c_str(), pool_prefix_,
            peers.size(), addr_to_string(from).c_str());
        // M6：出口/用出口的节点在 TUN 配好后做一次性系统配置
        if (cfg_.exit_node) setup_exit_node();
        if (cfg_.use_exit) setup_exit_client();
        // 配了 --route 的节点启用子网路由（ip_forward + 宣告网段的 SNAT）
        if (!local_subnets_.empty()) setup_subnet_router();
    } else if (vip != my_vip_) {
        // M1 简化：同一会话内 IP 变化只记录，不重新配置（重启后即恢复）
        log(LogLevel::Warn, "supernode reassigned vip %s -> %s, keeping current",
            ip_to_string(my_vip_).c_str(), ip_to_string(vip).c_str());
    }

    // 刷新 peer 表（多个 supernode 的视图天然互补合并）
    for (const auto& p : peers) learn_peer(p);

    // 多 SN：该 ACK 下发的地址段若未被已知网段覆盖（来自其他 SN 的预划分段），
    // 加进 TUN 路由——否则段外 peer 的 vip 不走隧道
    if (vip_configured_ && pool_prefix >= 8 && pool_prefix <= 30)
        learn_vpn_net(pool_net, pool_prefix, from);
}

bool Edge::covers_vpn_net(uint32_t net, int prefix) const {
    // 主网段包含它（前缀不小于主网段且落在主网段内）
    if (prefix >= pool_prefix_ && (net & pool_mask_) == pool_net_) return true;
    for (const auto& n : extra_vpn_nets_)
        if (n.net == net && n.prefix == prefix) return true;
    return false;
}

void Edge::learn_vpn_net(uint32_t net, int prefix, const sockaddr_storage& from) {
    uint32_t mask = ~0u << (32 - prefix);
    net &= mask;
    if (covers_vpn_net(net, prefix)) return;
    std::string cidr = ip_to_string(net) + "/" + std::to_string(prefix);
    if (!rules_.add_vpn_route(cidr, cfg_.tun_name)) {
        log(LogLevel::Warn, "learn vpn net %s from %s: 'ip route add' failed",
            cidr.c_str(), addr_to_string(from).c_str());
        return;
    }
    extra_vpn_nets_.push_back({net, prefix});
    log(LogLevel::Info, "learned vpn net %s from %s, routed via %s", cidr.c_str(),
        addr_to_string(from).c_str(), cfg_.tun_name.c_str());
    // 本节点是 exit：其他段来的出访流量也要 NAT
    if (cfg_.exit_node && !rules_.masquerade(false, cidr))
        log(LogLevel::Warn, "exit-node: MASQUERADE setup failed for learned net %s", cidr.c_str());
}

bool Edge::in_vpn_net(uint32_t ip) const {
    if ((ip & pool_mask_) == pool_net_) return true;
    for (const auto& n : extra_vpn_nets_)
        if ((ip & (~0u << (32 - n.prefix))) == n.net) return true;
    return false;
}

// 多 SN 段外 peer（来自本节点未注册的 SN 的地址段）：其 vip 不在任何已知网段，
// connected/段路由都不覆盖，补 /32 TUN 路由否则回包被内核丢给默认路由
void Edge::ensure_peer_route(uint32_t vip) {
    if (!vip_configured_ || vip == 0 || in_vpn_net(vip)) return;
    if (peer_vip_routes_.count(vip)) return;
    auto addr = ip_to_string(vip);
    if (!rules_.add_vpn_route(addr + "/32", cfg_.tun_name)) {
        log(LogLevel::Warn, "add /32 route for peer vip %s failed（需要 ip 命令）", addr.c_str());
        return;
    }
    peer_vip_routes_.insert(vip);
    log(LogLevel::Info, "peer vip %s outside known vpn nets, /32 routed via %s",
        addr.c_str(), cfg_.tun_name.c_str());
}

Peer* Edge::learn_peer(const PeerInfo& p) {
    if (p.node_id == identity_.id) return nullptr;
    ensure_peer_route(p.vip);  // 多 SN：段外 peer 补 /32 TUN 路由
    auto now = std::chrono::steady_clock::now();
    sockaddr_storage addr = addr_from_cand(p.addr);
    // 打洞候选地址 = supernode 观察到的映射地址（置顶）+ 对端上报的局域网
    // 地址等（v4/v6 均可）
    std::vector<sockaddr_storage> extra;
    for (const auto& a : p.addrs) extra.push_back(addr_from_cand(a));
    auto cands = merge_candidate_addrs(addr, extra);
    Peer* peer = peers_.find_by_id(p.node_id);
    if (peer == nullptr) {
        peer = &peers_.upsert(p.node_id, p.vip, addr, p.pk);
        peers_.update_candidates(*peer, std::move(cands));
        log(LogLevel::Info, "learned peer %s vip=%s addr=%s candidates=%zu",
            node_id_hex(p.node_id).c_str(), ip_to_string(p.vip).c_str(),
            addr_to_string(addr).c_str(), peer->cand_addrs.size());
        // 新 peer 立即打洞建立邻接：多跳路由（M5）要求邻接关系先于用户流量存在。
        // （restricted-cone 双 NAT 下双方开始打洞的时间差过大会触发 NAT 端口改判死锁，
        //   由中继兜底；mesh 里邻接优先。）
        start_punch(*peer);
        return peer;
    }
    peers_.update_vip(*peer, p.vip);
    peer->pk = p.pk;
    peer->last_seen = now;
    peers_.update_candidates(*peer, std::move(cands));  // 候选地址随 supernode 下发刷新
    bool addr_changed = !addr_equal(peer->addr, addr);
    // Direct 状态保留实测地址不动：NAT 的 p2p 映射地址可能与 supernode 观察到的注册地址不同。
    // 但对端可能漫游（注册地址已变）——向新地址/全部候选发 PUNCH 探测；
    // 对端真漫游时其回包从新地址到达，note_peer_packet 据此立即切换锁定地址
    if (addr_changed && peer->path.state == PathState::Direct) {
        log(LogLevel::Info, "peer %s registered new address %s, probing (roaming?)",
            node_id_hex(peer->id).c_str(), addr_to_string(addr).c_str());
        Header ph;
        ph.type = kMsgPunch;
        ph.dst = peer->id;
        ph.src = identity_.id;
        auto pkt = encode_packet(ph, {});
        for (const auto& a : peer->cand_addrs)
            udp_tx_.push(pkt.data(), pkt.size(), a);
        return peer;
    }
    if (addr_changed && peer->path.state != PathState::Direct) {
        peers_.update_addr(*peer, addr);
        start_punch(*peer);
    }
    return peer;
}

bool Edge::is_sn_addr(const sockaddr_storage& a) const {
    for (const auto& sn : sn_addrs_) {
        if (addr_equal(a, sn)) return true;
    }
    return false;
}

void Edge::query_peer(uint32_t vip) {
    auto now = std::chrono::steady_clock::now();
    auto it = last_query_.find(vip);
    if (it != last_query_.end() && now - it->second < std::chrono::seconds(2)) return;
    last_query_[vip] = now;

    auto payload = build_peer_query(vip);
    Header h;
    h.type = kMsgPeerQuery;
    h.dst.fill(0);  // 控制消息发往 supernode
    h.src = identity_.id;
    // 控制面保护：签名 + 时间戳；配了 PSK 则附带 AUTH_MAC
    control_sign(identity_, "PVPN-PQUERY", kMsgPeerQuery, h.dst, ctrl_ts_now(),
                 cfg_.psk.has_value() ? cfg_.psk->data() : nullptr, payload);
    auto pkt = encode_packet(h, payload);
    udp_tx_.push(pkt.data(), pkt.size(), sn_addr());
    log(LogLevel::Info, "querying supernode for vip %s", ip_to_string(vip).c_str());
}

void Edge::handle_peer_info(const Header& h, const uint8_t* payload, size_t len,
                            const sockaddr_storage& from) {
    Ed25519Pk sn_pk{};
    std::vector<PeerInfo> peers;
    if (!parse_peer_info(payload, len, sn_pk, peers)) return;
    if (!check_sn_auth(h, "PVPN-PINFO", kMsgPeerInfo, sn_pk, payload, len, from)) return;
    if (peers.empty()) {
        log(LogLevel::Info, "PEER_INFO: peer not found / offline");
        return;
    }
    // supernode 协助打洞：收到推送说明对方要来连（或我们查对方，对方也被推送），
    // 双方同时 PUNCH 穿透 NAT——同时开始是关键，避免单方早发包的入向 conntrack
    // 占用映射端口导致 NAT 改判源端口（打洞死锁）
    for (const auto& p : peers) {
        Peer* peer = learn_peer(p);
        if (peer != nullptr) start_punch(*peer);
    }
}

} // namespace pvpn
