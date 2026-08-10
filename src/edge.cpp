#include "edge.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

#include "log.h"
#include "tun.h"

namespace pvpn {

namespace {
constexpr auto kRegisterInterval = std::chrono::milliseconds(10000);
constexpr auto kHandshakeRetry = std::chrono::milliseconds(1000);
// M4 打洞参数（状态机决策参数在 peer.h，改进 14 起供 punch_tick 与单测共用）
constexpr auto kPunchTick = std::chrono::milliseconds(200);  // 打洞/保活 tick 周期
// M5 路由参数
constexpr auto kRouteTick = std::chrono::seconds(1);          // 路由维护 tick 周期
constexpr auto kRouteAdvertise = std::chrono::seconds(15);    // 周期通告间隔
constexpr auto kRouteExpire = std::chrono::seconds(60);       // 路由条目过期时间
// 改进 8：路由失效后不可达通告（hops=kMaxHops）的持有传播窗口（触发更新，不等 60s 过期）
constexpr auto kPoisonHold = std::chrono::seconds(30);
// 改进 7：本机接口地址漫游检测周期（发现变化立即重注册 + 对 Direct peer 重打洞）
constexpr auto kRoamingCheck = std::chrono::seconds(5);
// M6 出口参数
constexpr auto kEchoInterval = std::chrono::seconds(5);       // 出口候选 RTT 探测周期
constexpr int kExitMaxFail = 3;         // ECHO 连续失败这么多次判出口死亡（M7 快速切换）
constexpr uint32_t kSelfFwmark = 0x70;  // peervpn 自身 UDP 的 SO_MARK（策略路由例外）
constexpr int kExitTable = 100;         // use-exit 策略路由表号
// 改进 23：学到的子网路由装在独立表 101（主表之前经 priority 250 规则查阅）；
// peervpn 自身 UDP（SO_MARK 0x70）经 priority 150 规则永远走主表——否则打洞/注册包
// 的目的地址落在宣告网段内时会被网段路由劫回 TUN，经 overlay 绕回形成环路
constexpr int kSubnetTable = 101;
// 改进 10：出口连通性自测参数（TCP connect 到 --exit-probe，不依赖 raw socket）
constexpr auto kExitProbeInterval = std::chrono::seconds(10);  // 自测周期
constexpr auto kExitProbeTimeout = std::chrono::seconds(3);    // 单次探测超时
constexpr int kExitProbeMaxFail = 2;      // 连续失败这么多次停止宣告出口
constexpr uint16_t kExitProbePort = 53;   // 探测端口（公共 DNS 均开 TCP/53）
// M7 加固参数
constexpr auto kRekeyInterval = std::chrono::seconds(120);  // 会话密钥定期更换
constexpr uint64_t kRekeyCounter = 1ull << 60;              // 计数器接近上限也触发 rekey
constexpr auto kRekeyGrace = std::chrono::seconds(15);      // rekey 后旧接收密钥宽限期
constexpr auto kRekeyRetryMax = std::chrono::seconds(30);   // rekey 失败重试退避上限

// INIT 时间戳：墙钟毫秒（响应方据此拒绝旧 INIT 重放，见 crypto.h）
uint64_t hs_ts_now() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count());
}

// 控制消息时间戳（unix 秒，supernode 侧校验偏差窗口，见 crypto.h 改进 3）
uint32_t ctrl_ts_now() { return static_cast<uint32_t>(std::time(nullptr)); }
} // namespace

Edge::Edge(const Config& cfg) : cfg_(cfg) {}

// 改进 6/16：枚举本机局域网候选地址（排除回环与本 VPN 的 TUN 网卡；v6 只取全球单播，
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

// 改进 7：节点漫游主动检测。周期性枚举本机接口地址并与快照比较，发现变化（漫游/
// 网络切换）立即向所有 supernode 重注册（不等 10s 周期），并对所有 Direct peer 主动
// 发 PUNCH——对端从本端新地址收到合法包即由 note_peer_packet 更新锁定地址，
// 明显快于心跳超时（kDirectTimeout，批次 9 起 15s）的被动收敛
void Edge::check_roaming() {
    auto cur = enum_local_addrs();
    auto a = cur, b = last_local_addrs_;
    std::sort(a.begin(), a.end());
    std::sort(b.begin(), b.end());
    if (a == b) return;
    last_local_addrs_ = cur;
    log(LogLevel::Info, "local addresses changed (roaming?), re-registering and re-punching");
    send_register();  // 立即重注册，supernode 侧地址/候选集即时刷新
    peers_.for_each([this](Peer& p) {
        if (p.path.state == PathState::Direct) send_punch(p);  // 让对端尽快看到新来源地址
    });
}

void Edge::send_register() {
    std::optional<uint32_t> want;
    if (my_vip_ != 0) want = my_vip_;  // 希望续用已分配的 IP（多 SN：非分配 SN 只记录）
    // 改进 6：随注册上报本机局域网候选地址（每次注册重新枚举，接口变化可刷新）
    auto payload = build_register(identity_.id, identity_.pk, want, enum_local_addrs());
    Header h;
    h.type = kMsgRegister;
    h.dst.fill(0);  // 控制消息发往 supernode，dst 全零
    h.src = identity_.id;
    // 控制面保护（改进 3）：签名 + 时间戳；配了 PSK 则附带 AUTH_MAC 准入门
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

// 改进 3：supernode 控制消息统一校验（TOFU + 签名 + 时间戳）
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
    // TOFU / 指纹预置（改进 21）：预置指纹的地址只接受指定公钥；未预置的首次信任并持久化，
    // 之后公钥不一致 = 可能的中间人，拒绝并告警
    if (!tofu_->check(addr_to_string(from), sn_pk)) {
        log(LogLevel::Error,
            "supernode %s pubkey mismatch (pinned fingerprint or changed TOFU key, possible "
            "MITM), rejecting its messages",
            addr_to_string(from).c_str());
        return false;
    }
    // 改进 22：验签通过后签名查重——窗口内重放的 ACK/PEER_INFO 直接拒
    uint32_t ts = 0;
    auto auth = control_verify(domain, msg_type, identity_.id, h.src, sn_pk, nullptr, payload,
                               len, ctrl_ts_now(), ts, &seen_sigs_);
    if (auth != CtrlAuth::Ok) {
        log(LogLevel::Warn, "%s from %s rejected: %s", domain, addr_to_string(from).c_str(),
            ctrl_auth_str(auth));
        return false;
    }
    return true;
}

void Edge::handle_register_ack(const Header& h, const uint8_t* payload, size_t len,
                               const sockaddr_storage& from) {
    uint32_t vip;
    Ed25519Pk sn_pk{};
    uint32_t pool_net = 0;
    uint8_t pool_prefix = 0;  // 改进 12：supernode 下发的地址池网段；0 = 未下发（旧版本）
    std::optional<PoolV6> pool6;  // 改进 16：supernode 下发的 v6 地址池；空 = 未下发（纯 v4）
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
        // 改进 12：网段以下发的地址池为准（须合法且包含分到的 vip）；否则回退 /24 兼容旧版本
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
        // 改进 16：下发了 v6 地址池则派生本节点 v6 虚拟地址（前缀 | v4 vip 低 32 位）并配 TUN。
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
        // 改进 23：配了 --route 的节点启用子网路由（ip_forward + 宣告网段的 SNAT）
        if (!local_subnets_.empty()) setup_subnet_router();
    } else if (vip != my_vip_) {
        // M1 简化：同一会话内 IP 变化只记录，不重新配置（重启后即恢复）
        log(LogLevel::Warn, "supernode reassigned vip %s -> %s, keeping current",
            ip_to_string(my_vip_).c_str(), ip_to_string(vip).c_str());
    }

    // 刷新 peer 表（多个 supernode 的视图天然互补合并）
    for (const auto& p : peers) learn_peer(p);

    // 改进 12 多 SN：该 ACK 下发的地址段若未被已知网段覆盖（来自其他 SN 的预划分段），
    // 加进 TUN 路由——否则段外 peer 的 vip 不走隧道
    if (vip_configured_ && pool_prefix >= 8 && pool_prefix <= 30)
        learn_vpn_net(pool_net, pool_prefix, from);
}

// ---------- 改进 12：动态 VPN 网段 ----------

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
    extra_vpn_nets_.push_back({net, prefix});
    std::string cidr = ip_to_string(net) + "/" + std::to_string(prefix);
    std::string cmd = "ip route replace " + cidr + " dev " + cfg_.tun_name;
    if (std::system(cmd.c_str()) != 0)
        log(LogLevel::Warn, "learn vpn net %s from %s: 'ip route replace' failed（需要 ip 命令）",
            cidr.c_str(), addr_to_string(from).c_str());
    else
        log(LogLevel::Info, "learned vpn net %s from %s, routed via %s", cidr.c_str(),
            addr_to_string(from).c_str(), cfg_.tun_name.c_str());
    // 本节点是 exit：其他段来的出访流量也要 NAT
    if (cfg_.exit_node && !ensure_masquerade(net, prefix))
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
    if (!peer_vip_routes_.insert(vip).second) return;  // 已加过（幂等）
    std::string cmd = "ip route replace " + ip_to_string(vip) + "/32 dev " + cfg_.tun_name;
    if (std::system(cmd.c_str()) != 0)
        log(LogLevel::Warn, "add /32 route for peer vip %s failed（需要 ip 命令）",
            ip_to_string(vip).c_str());
    else
        log(LogLevel::Info, "peer vip %s outside known vpn nets, /32 routed via %s",
            ip_to_string(vip).c_str(), cfg_.tun_name.c_str());
}

// ---------- 发现：按需查询 + 打洞 ----------

Peer* Edge::learn_peer(const PeerInfo& p) {
    if (p.node_id == identity_.id) return nullptr;
    ensure_peer_route(p.vip);  // 改进 12 多 SN：段外 peer 补 /32 TUN 路由
    auto now = std::chrono::steady_clock::now();
    sockaddr_storage addr = addr_from_cand(p.addr);
    // 改进 6/16：打洞候选地址 = supernode 观察到的映射地址（置顶）+ 对端上报的局域网
    // 地址等（v4/v6 均可）
    std::vector<sockaddr_storage> extra;
    for (const auto& a : p.addrs) extra.push_back(addr_from_cand(a));
    auto cands = merge_candidate_addrs(addr, extra);
    Peer* peer = peers_.find_by_id(p.node_id);
    if (peer == nullptr) {
        peers_.upsert(p.node_id, p.vip, addr, p.pk);
        peer = peers_.find_by_id(p.node_id);
        peer->cand_addrs = cands;
        log(LogLevel::Info, "learned peer %s vip=%s addr=%s candidates=%zu",
            node_id_hex(p.node_id).c_str(), ip_to_string(p.vip).c_str(),
            addr_to_string(addr).c_str(), cands.size());
        // 新 peer 立即打洞建立邻接：多跳路由（M5）要求邻接关系先于用户流量存在。
        // （restricted-cone 双 NAT 下双方开始打洞的时间差过大会触发 NAT 端口改判死锁，
        //   由中继兜底；mesh 里邻接优先。）
        start_punch(*peer);
        return peer;
    }
    peer->vip = p.vip;
    peer->pk = p.pk;
    peer->last_seen = now;
    peer->cand_addrs = cands;  // 候选地址随 supernode 下发刷新
    bool addr_changed = !addr_equal(peer->addr, addr);
    // Direct 状态保留实测地址不动：NAT 的 p2p 映射地址可能与 supernode 观察到的注册地址不同。
    // 改进 7：但对端可能漫游（注册地址已变）——向新地址/全部候选发 PUNCH 探测；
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
        peer->addr = addr;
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

bool Edge::route_send(const NodeId& dst, const uint8_t* data, size_t len, bool is_data) {
    if (cfg_.relay_only) {
        udp_tx_.push(data, len, sn_addr());
        return true;
    }
    Peer* peer = peers_.find_by_id(dst);
    // 优先级 1：Direct 直连
    if (peer != nullptr && peer->path.state == PathState::Direct) {
        peer_xmit(*peer, data, len);
        peer->path.last_tx = std::chrono::steady_clock::now();
        return true;
    }
    // 优先级 2：多跳路由（下一跳必须是一跳可达的 peer）
    const Route* r = routes_.find(dst);
    if (r != nullptr) {
        Peer* next = peers_.find_by_id(r->next_hop);
        if (next != nullptr && (next->path.state == PathState::Direct ||
                                next->path.state == PathState::Relayed)) {
            send_via_peer(*next, data, len);
            return true;
        }
    }
    // Punching：DATA 丢弃等打洞结果（控制消息照常走中继）
    if (peer != nullptr && peer->path.state == PathState::Punching && is_data) return false;
    // 优先级 3：supernode 中继
    udp_tx_.push(data, len, sn_addr());
    return true;
}

void Edge::send_via_peer(Peer& next, const uint8_t* data, size_t len) {
    if (!cfg_.relay_only && next.path.state == PathState::Direct) {
        peer_xmit(next, data, len);
        next.path.last_tx = std::chrono::steady_clock::now();
    } else {
        // 下一跳 Relayed：经 supernode 转给它（supernode 按其注册地址转发）
        udp_tx_.push(data, len, sn_addr());
    }
}

void Edge::forward_packet(uint8_t* buf, size_t n, const Header& h) {
    if (h.ttl <= 1) {
        log(LogLevel::Warn, "fwd: ttl exhausted, drop %s -> %s (type=0x%02x)",
            node_id_hex(h.src).c_str(), node_id_hex(h.dst).c_str(), h.type);
        return;
    }
    buf[kHeaderTtlOffset]--;  // ttl-1，payload 不动（AEAD AAD 不含 TTL）
    const char* via = "sn";
    Peer* peer = peers_.find_by_id(h.dst);
    if (!cfg_.relay_only && peer != nullptr && peer->path.state == PathState::Direct) {
        peer_xmit(*peer, buf, n);
        peer->path.last_tx = std::chrono::steady_clock::now();
        via = "direct";
    } else if (!cfg_.relay_only) {
        const Route* r = routes_.find(h.dst);
        Peer* next = r != nullptr ? peers_.find_by_id(r->next_hop) : nullptr;
        if (next != nullptr) {
            send_via_peer(*next, buf, n);
            via = "nexthop";
        } else {
            udp_tx_.push(buf, n, sn_addr());
        }
    } else {
        udp_tx_.push(buf, n, sn_addr());
    }
    // 逐包日志限速（M7）：1s 窗口最多一条，抑制数随下一条输出
    uint64_t suppressed = 0;
    if (fwd_log_throttle_.allow(suppressed)) {
        std::string suffix = suppressed > 0 ? " (+" + std::to_string(suppressed) + " suppressed)" : "";
        log(LogLevel::Info, "fwd: type=0x%02x %s -> %s (%zu bytes, via %s)%s", h.type,
            node_id_hex(h.src).c_str(), node_id_hex(h.dst).c_str(), n, via, suffix.c_str());
    }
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
    // 控制面保护（改进 3）：签名 + 时间戳；配了 PSK 则附带 AUTH_MAC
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

// ---------- 打洞 ----------

void Edge::start_punch(Peer& peer) {
    if (cfg_.relay_only) return;  // 强制中继，不打洞
    // Punching 不重置计时；Direct 不打扰（直连可用就没必要重打洞）
    if (peer.path.state == PathState::Punching || peer.path.state == PathState::Direct) return;
    peer.path.state = PathState::Punching;
    peer.path.punch_started = std::chrono::steady_clock::now();
    peer.path.spray_round = 0;  // 改进 5：喷扫进度随新一轮打洞复位
    peer.path.last_spray = {};
    peer.path.sym_active = false;  // 改进 25：多 socket 阶段状态一并复位（防御性）
    log(LogLevel::Info, "punching peer %s at %s (+%zu candidate(s))",
        node_id_hex(peer.id).c_str(), addr_to_string(peer.addr).c_str(),
        peer.cand_addrs.size() > 1 ? peer.cand_addrs.size() - 1 : 0);
    send_punch(peer);  // 立即发第一个，不等 tick
}

void Edge::send_punch(Peer& peer) {
    Header h;
    h.type = kMsgPunch;
    h.dst = peer.id;
    h.src = identity_.id;
    auto pkt = encode_packet(h, {});  // PUNCH 无 payload，node_id 在外层头部
    // 改进 6：Punching 中向全部候选地址并行发 PUNCH（同网段时局域网地址往往直接通）；
    // 任一地址收到合法响应即由 note_peer_packet 锁定为 peer.addr。其余状态只发已锁定地址。
    if (peer.path.state == PathState::Punching && !peer.cand_addrs.empty()) {
        for (const auto& a : peer.cand_addrs) udp_tx_.push(pkt.data(), pkt.size(), a);
    } else {
        peer_xmit(peer, pkt.data(), pkt.size());  // Direct/keepalive：有专用 socket 经它发（改进 25）
    }
    auto now = std::chrono::steady_clock::now();
    peer.path.last_punch = now;
    peer.path.last_tx = now;
}

// 改进 5：端口预测喷扫。restricted-cone/对称型 NAT 可能把对端的出向映射端口改判成
// 与 supernode 观察值不同的端口（如 conntrack 元组冲突），此时向观察地址打洞永远打不通。
// 本端源端口固定（同一 UDP socket，Linux MASQUERADE 下出向映射端口不变），向对端观察 IP 的
// 一批预测端口喷扫 PUNCH；对端入向收到任何一个即锁定本端真实映射地址，回 PUNCH 即打通。
// 与普通打洞并行（首轮喷扫突发抢在对端 PUNCH 到达前建立 conntrack，否则元组被抢占形成
// 死锁）；规模受限（kSprayRounds 轮 × kSprayPortsPerRound 端口，见 peer.h），避免变成端口扫描器。
void Edge::send_spray(Peer& peer) {
    // v6 通常无 NAT（映射端口不会被改判），喷扫无意义，只对 v4 peer 喷扫
    if (addr_is_v6(peer.addr)) return;
    auto& path = peer.path;
    uint32_t seed = (static_cast<uint32_t>(peer.id[0]) << 24) |
                    (static_cast<uint32_t>(peer.id[1]) << 16) |
                    (static_cast<uint32_t>(peer.id[2]) << 8) | peer.id[3];
    uint16_t base = addr_port(peer.addr);
    auto ports = spray_ports(base, path.spray_round, seed);
    Header h;
    h.type = kMsgPunch;
    h.dst = peer.id;
    h.src = identity_.id;
    auto pkt = encode_packet(h, {});
    sockaddr_storage to = peer.addr;  // 喷扫只针对对端被观察到的公网 IP（局域网候选直接 PUNCH 即可）
    auto* to4 = reinterpret_cast<sockaddr_in*>(&to);
    for (uint16_t port : ports) {
        to4->sin_port = htons(port);
        udp_tx_.push(pkt.data(), pkt.size(), to);
    }
    path.spray_round++;
    path.last_spray = std::chrono::steady_clock::now();
    log(LogLevel::Info, "spray: peer %s round %u/%u, %zu ports near %s:%u",
        node_id_hex(peer.id).c_str(), path.spray_round,
        path.sym_active ? kSymSprayRounds : kSprayRounds, ports.size(),
        addr_to_string(peer.addr).c_str(), base);
}

// ---------- 改进 25：真·对称 NAT 多 socket 生日悖论喷扫 ----------

// 向 peer 当前锁定地址发包：该 peer 有专用 socket（多 socket 喷扫命中保留）时必须经它
// 直发——对称 NAT 的出向映射绑定在该 socket 上，换主 socket 发会拿到不同的映射端口，
// 对端过滤不允许即丢包；无专用 socket 走主 socket 攒批队列（热路径批量优化不变）。
// 专用通道是打洞失败的冷门兜底路径，逐包 sendto 的开销可接受
void Edge::peer_xmit(Peer& peer, const uint8_t* data, size_t len) {
    if (peer.path.ded_fd >= 0) {
        if (udp_send(peer.path.ded_fd, data, len, peer.addr) >= 0) {
            st_udp_tx_pkts_++;
            st_udp_tx_bytes_ += len;
        }
        return;
    }
    udp_tx_.push(data, len, peer.addr);
}

// 多 socket 阶段开启：开 kSymSockets 个临时 UDP socket（内核分配随机临时端口，经对称 NAT
// 后各占一个不可预测的映射端口），全部加入事件循环并立即向对端观察地址发首轮 PUNCH
// （抢早建立映射/conntrack，与改进 5 喷扫并行的理由相同）。SO_MARK 与主 socket 一致
// （--use-exit 策略路由下防止打洞包被劫回 TUN）。一个都没开成（fd 耗尽等）返回 false
bool Edge::sym_spray_begin(Peer& peer) {
    int opened = 0;
    for (int i = 0; i < kSymSockets; i++) {
        int fd = -1;
        try {
            fd = udp_socket_bind(make_addr(0, 0));  // 临时端口由内核分配
            int mark = static_cast<int>(kSelfFwmark);
            setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));  // best effort，同主 socket
            loop_.add_fd(fd, [this, fd] { on_sym_udp(fd); });
        } catch (const std::exception& e) {
            if (fd >= 0) close(fd);
            log(LogLevel::Warn, "sym spray: opened %d/%d sockets (%s)", opened, kSymSockets,
                e.what());
            break;
        }
        sym_socks_[fd] = SymSock{peer.id, false};
        opened++;
    }
    if (opened == 0) return false;
    log(LogLevel::Info,
        "sym spray: peer %s unresponsive to normal punch, spraying with %d extra sockets",
        node_id_hex(peer.id).c_str(), opened);
    sym_spray_punch(peer);  // 立即首轮，不等 tick
    return true;
}

// 各未认领临时 socket 向对端观察地址发一轮 PUNCH（维持 NAT 映射；每个映射端口都是
// 对端喷扫包的潜在命中目标）。已认领的专用 socket 不参与（其 keepalive 走 Direct 路径）
void Edge::sym_spray_punch(Peer& peer) {
    Header h;
    h.type = kMsgPunch;
    h.dst = peer.id;
    h.src = identity_.id;
    auto pkt = encode_packet(h, {});
    for (auto& [fd, s] : sym_socks_) {
        if (s.peer != peer.id || s.adopted) continue;
        udp_send(fd, pkt.data(), pkt.size(), peer.addr);  // UDP 尽力而为，失败不重试
    }
    peer.path.last_sym_punch = std::chrono::steady_clock::now();
}

// 命中认领：临时 socket 收到对端合法包 => 该 socket 的映射端口对对端可达。保留它为该
// peer 的专用通道（之后与该 peer 的收发都经它），立即从它回一个 PUNCH（绕过 last_punch
// 节流——对端可能也处于窗口尾声，及时回包让对端在其临时 socket 关闭前确认反向通道，
// 避免单边死直连），并关闭该 peer 其余临时 socket
void Edge::sym_adopt(int fd, Peer& peer, const sockaddr_storage& from) {
    auto& sock = sym_socks_.at(fd);
    sock.adopted = true;
    sock.peer = peer.id;
    peer.path.ded_fd = fd;
    close_sym_sockets(peer.id, fd);
    Header h;
    h.type = kMsgPunch;
    h.dst = peer.id;
    h.src = identity_.id;
    auto pkt = encode_packet(h, {});
    udp_send(fd, pkt.data(), pkt.size(), from);  // 立即反向确认（UDP 尽力而为）
    peer.path.last_punch = std::chrono::steady_clock::now();
    sockaddr_storage bound{};
    socklen_t blen = sizeof(bound);
    uint16_t lport = getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &blen) == 0
                         ? addr_port(bound)
                         : 0;
    log(LogLevel::Info,
        "sym spray: hit on socket :%u for peer %s, kept as dedicated channel",
        lport, node_id_hex(peer.id).c_str());
}

// 关闭该 peer 的全部临时/专用 socket（except_fd 除外，-1 全关）
void Edge::close_sym_sockets(const NodeId& id, int except_fd) {
    for (auto it = sym_socks_.begin(); it != sym_socks_.end();) {
        if (it->second.peer == id && it->first != except_fd) {
            loop_.remove_fd(it->first);
            close(it->first);
            it = sym_socks_.erase(it);
        } else {
            ++it;
        }
    }
}

// 直连失效（DirectTimeout 重打洞）时关闭已认领的专用 socket：旧映射多半已死，
// 新一轮打洞从主 socket 重新开始（5s 未通会再次进入多 socket 阶段）
void Edge::close_peer_socket(Peer& peer) {
    if (peer.path.ded_fd < 0) return;
    int fd = peer.path.ded_fd;
    peer.path.ded_fd = -1;
    auto it = sym_socks_.find(fd);
    if (it != sym_socks_.end()) {
        loop_.remove_fd(fd);
        close(fd);
        sym_socks_.erase(it);
    }
    log(LogLevel::Info, "sym spray: dedicated socket for %s closed (direct lost)",
        node_id_hex(peer.id).c_str());
}

// 临时/专用 socket 收包：未认领 socket 收到某 Punching peer 的合法包即命中认领
// （该 socket 的映射端口对对端可达），之后与主 socket 走同一报文分发
void Edge::on_sym_udp(int fd) {
    auto sit = sym_socks_.find(fd);
    if (sit == sym_socks_.end()) return;
    size_t pkts = sym_rx_.recv(fd);
    st_udp_rx_pkts_ += pkts;
    for (size_t i = 0; i < pkts; i++) {
        uint8_t* buf = sym_rx_.data(i);
        size_t n = sym_rx_.len(i);
        st_udp_rx_bytes_ += n;
        const sockaddr_storage& from = sym_rx_.from(i);
        if (!sit->second.adopted) {
            Header h;
            if (decode_header(buf, n, h) && h.dst == identity_.id) {
                Peer* p = peers_.find_by_id(h.src);
                // 只认领"尚未直连且还没有专用 socket"的 peer（Punching 或 Relayed——
                // Relayed 是宽限期内的迟到命中，同样宝贵）：Direct 的 peer 已有可用
                // 通道，不必为它占用临时 socket
                if (p != nullptr && p->path.state != PathState::Direct &&
                    p->path.ded_fd < 0 && !is_sn_addr(from)) {
                    sym_adopt(fd, *p, from);
                }
            }
        }
        handle_udp_packet(buf, n, from);
    }
    flush_udp_tx();  // 本批收包产生的 queued 发送（如中继方向的包）一次刷出
}

void Edge::handle_punch(const Header& h, const sockaddr_storage& from) {
    if (h.dst != identity_.id) return;
    Peer* peer = peers_.find_by_id(h.src);
    if (peer == nullptr) return;  // 只接受 peer 表内节点，防任意 UDP 包冒充打通
    note_peer_packet(*peer, from);
    // 回 PUNCH 让对端也能确认（发送间隔复用 last_punch 限速）
    auto now = std::chrono::steady_clock::now();
    if (now - peer->path.last_punch >= kPunchInterval) send_punch(*peer);
}

void Edge::note_peer_packet(Peer& peer, const sockaddr_storage& from) {
    if (cfg_.relay_only) return;
    if (is_sn_addr(from)) return;  // 经中继来的包不能证明直连
    // 改进 23：来源地址落在 VPN 网段内的"合法包"是经 overlay 绕回来的（如远端节点学到
    // 网段路由后把打洞包打进自己的 TUN，经隧道送达本机 UDP socket），不能据此确认
    // underlay 直连——否则会锁出指向虚拟 IP 的假直连，回包全部回环进隧道形成环路
    if (from.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&from);
        if (vip_configured_ && in_vpn_net(ntohl(sin->sin_addr.s_addr))) return;
    } else if (from.ss_family == AF_INET6 && pool6_set_) {
        std::array<uint8_t, 16> a{};
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&from);
        std::memcpy(a.data(), sin6->sin6_addr.s6_addr, 16);
        if (in_pool6(a)) return;
    }
    // 来源地址属于另一个已知 peer => 包是经它转发的，不能据此确认与本 peer 直连
    const Peer* fwd = peers_.find_by_addr(from);
    if (fwd != nullptr && fwd->id != peer.id) return;
    bool addr_changed = !addr_equal(peer.addr, from);
    peer.addr = from;              // 以实测来源地址为准（NAT 映射地址）
    peer.path.direct_verified = std::chrono::steady_clock::now();
    if (peer.path.state != PathState::Direct) {
        peer.path.state = PathState::Direct;
        // 改进 25：直连打通，多 socket 喷扫收尾——保留已认领的专用 socket（ded_fd，
        // 它就是本次打通用的通道），关闭其余临时 socket
        peer.path.sym_active = false;
        close_sym_sockets(peer.id, peer.path.ded_fd);
        poisoned_routes_.erase(peer.id);  // 改进 8：重新一跳可达，停止毒化
        routes_dirty_ = true;  // 可达性变化，触发路由通告
        log(LogLevel::Info, "path to %s: direct (%s)", node_id_hex(peer.id).c_str(),
            addr_to_string(from).c_str());
    } else if (addr_changed) {
        // 改进 7：已知 peer 从新地址发来合法包（验签/解密通过）=> 对端漫游，
        // 立即更新锁定地址（不等心跳超时）
        log(LogLevel::Info, "peer %s roamed, addr -> %s", node_id_hex(peer.id).c_str(),
            addr_to_string(from).c_str());
    }
}

void Edge::on_punch_tick() {
    if (cfg_.relay_only) return;
    auto now = std::chrono::steady_clock::now();
    // 打洞超时/多 socket 阶段未开启成功 => 回退中继（与 PunchTimeout 迁移的副作用一致）。
    // 临时 socket 不在这里关：sym_stop 动作走宽限期（见下）
    auto to_relayed = [this, now](Peer& p) {
        p.path.state = PathState::Relayed;
        p.path.sym_active = false;
        p.path.relay_retry = now + kRelayRetry;
        poisoned_routes_.erase(p.id);  // 改进 8：经中继恢复数据面可达，停止毒化
        routes_dirty_ = true;          // 链路状态变化（Direct 路由平面退出），触发路由通告
        log(LogLevel::Info, "path to %s: relayed (punch timeout)", node_id_hex(p.id).c_str());
    };
    peers_.for_each([this, now, &to_relayed](Peer& p) {
        // 状态机决策是抽出的纯逻辑（peer.cpp::punch_tick，改进 14，单测覆盖）；
        // 这里只负责按迁移/动作做日志、毒化与实际收发。
        // 改进 25：多 socket 升级仅对 v4 peer 启用（v6 无 NAT，喷扫无意义）
        auto act = punch_tick(p.path, now,
                              cfg_.symmetric_spray && !addr_is_v6(p.addr));
        switch (act.transition) {
            case PunchTransition::PunchTimeout:
                to_relayed(p);
                break;
            case PunchTransition::DirectTimeout:
                log(LogLevel::Info, "path to %s: direct timeout, re-punching",
                    node_id_hex(p.id).c_str());
                close_peer_socket(p);  // 改进 25：专用 socket 随直连失效关闭
                // 新一轮打洞开始：清掉可能残留的宽限期临时 socket（旧映射多半已死）
                sym_close_after_.erase(p.id);
                close_sym_sockets(p.id, -1);
                poison_route(p.id);  // 改进 8：一跳可达性失效，毒化传播（含触发通告）
                break;
            case PunchTransition::RelayRetry:
                log(LogLevel::Info, "retry punching %s", node_id_hex(p.id).c_str());
                // 新一轮打洞开始：关掉上一轮的宽限期临时 socket（占用 fd 且旧映射多半已死）
                sym_close_after_.erase(p.id);
                close_sym_sockets(p.id, -1);
                break;
            case PunchTransition::None:
                break;
        }
        if (act.sym_start && !sym_spray_begin(p)) to_relayed(p);  // fd 耗尽等：直接回退中继
        // 窗口耗尽：临时 socket 进入关闭宽限（只收不发）——对端可能在窗口尾声才命中认领，
        // 其反向确认/keepalive 到达时本端 socket 若已关会形成单边死直连（打洞包已验证
        // e2e 可达性，宽限内迟到的命中仍可经 on_sym_udp 认领打通）
        if (act.sym_stop) sym_close_after_[p.id] = now + kSymSprayGrace;
        if (act.send_punch) send_punch(p);
        if (act.send_spray) send_spray(p);
        if (act.sym_punch) sym_spray_punch(p);
    });
    // 宽限期到期的临时 socket 统一关闭（已认领的专用 socket 除外）
    for (auto it = sym_close_after_.begin(); it != sym_close_after_.end();) {
        if (now < it->second) {
            ++it;
            continue;
        }
        const Peer* p = peers_.find_by_id(it->first);
        close_sym_sockets(it->first, p != nullptr ? p->path.ded_fd : -1);
        it = sym_close_after_.erase(it);
    }
}

// ---------- 握手 ----------

void Edge::maybe_initiate_handshake(Peer& peer) {
    auto now = std::chrono::steady_clock::now();
    if (peer.session.state == SessionState::Handshaking &&
        now - peer.session.hs_started < kHandshakeRetry)
        return;  // 握手在途，等 RESP（M2 简化：期间数据包直接丢弃）

    auto& sess = peer.session;
    if (sess.state == SessionState::Handshaking)
        secure_zero(sess.eph_sk.data(), sess.eph_sk.size());  // 重试：擦除上一轮临时私钥
    HandshakeNonce nonce;
    uint64_t ts = hs_ts_now();
    if (ts <= sess.last_hs_ts) ts = sess.last_hs_ts + 1;  // 保证对同一 peer 单调递增
    auto payload =
        build_handshake_init(identity_, peer.id, ts, sess.eph_pk, sess.eph_sk, nonce);
    sess.last_hs_ts = ts;
    sess.state = SessionState::Handshaking;
    sess.hs_started = now;

    Header h;
    h.type = kMsgHandshakeInit;
    h.dst = peer.id;
    h.src = identity_.id;
    auto pkt = encode_packet(h, payload);
    route_send(peer.id, pkt.data(), pkt.size(), false);  // 握手控制消息可走中继/多跳
    log(LogLevel::Info, "handshake initiated with %s", node_id_hex(peer.id).c_str());
}

void Edge::handle_handshake_init(const Header& h, const uint8_t* payload, size_t len,
                                 const sockaddr_storage& from) {
    HandshakeInitData d;
    if (!verify_handshake_init(payload, len, h.src, identity_.id, d)) {
        log(LogLevel::Warn, "bad HANDSHAKE_INIT from %s (src=%s), ignored",
            addr_to_string(from).c_str(), node_id_hex(h.src).c_str());
        return;
    }

    Peer* peer = peers_.find_by_id(h.src);
    if (peer == nullptr) {
        // 只接受 supernode 下发过的 peer（防任意节点蹭网；发现走 REGISTER_ACK）
        log(LogLevel::Warn, "HANDSHAKE_INIT from unknown peer %s, ignored",
            node_id_hex(h.src).c_str());
        return;
    }
    auto now = std::chrono::steady_clock::now();
    note_peer_packet(*peer, from);  // 合法握手包来自直连地址则确认直连
    peer->last_seen = now;
    peer->pk = d.ed_pk;
    auto& sess = peer->session;

    // 同时发起握手的冲突消解：node_id 小的一方保持发起方角色，忽略对方 INIT；
    // 大的一方放弃自己的握手、转为响应方，双方最终收敛到同一条会话。
    if (sess.state == SessionState::Handshaking && identity_.id < h.src) return;

    // 握手 DoS 收紧：已建会话时，逐字节相同的 INIT 幂等重放 RESP；
    // 旧的、不同的 INIT 直接忽略（不重置会话）；只有时间戳更新的新 INIT 才重建
    switch (classify_handshake_init(sess.state, sess.last_init_ts, d.ts, sess.last_init,
                                    payload, len)) {
        case InitAction::Reject:
            log(LogLevel::Warn, "stale HANDSHAKE_INIT from %s (ts=%llu <= %llu), ignored",
                node_id_hex(h.src).c_str(), (unsigned long long)d.ts,
                (unsigned long long)sess.last_init_ts);
            return;
        case InitAction::Replay: {
            Header rh;
            rh.type = kMsgHandshakeResp;
            rh.dst = h.src;
            rh.src = identity_.id;
            auto pkt = encode_packet(rh, sess.last_resp);
            route_send(h.src, pkt.data(), pkt.size(), false);
            return;
        }
        case InitAction::Accept:
            break;
    }

    // 本端正 rekey 在途而对端发来更新的 INIT（如对端重启丢了会话）：
    // 对端的握手优先，取消本端 rekey，等下轮 rekey 周期再发起
    if (sess.rekey_pending) {
        sess.rekey_pending = false;
        sess.rekey_attempts = 0;
        secure_zero(sess.eph_sk.data(), sess.eph_sk.size());
    }

    X25519Pk eph_pk;
    X25519Sk eph_sk;
    HandshakeNonce nonce;
    uint32_t session_index;
    auto resp = build_handshake_resp(identity_, h.src, d.eph_pk, eph_pk, eph_sk, nonce,
                                     session_index);
    SessionKey tx, rx;
    if (!derive_session_keys(eph_sk, d.eph_pk, h.src, identity_.id, false, tx, rx)) {
        log(LogLevel::Warn, "handshake with %s failed: bad ephemeral key",
            node_id_hex(h.src).c_str());
        secure_zero(eph_sk.data(), eph_sk.size());
        return;
    }
    secure_zero(eph_sk.data(), eph_sk.size());

    sess.rotate_session(tx, rx, session_index, now, kRekeyGrace);  // 旧接收密钥转入宽限期
    sess.peer_pk = d.ed_pk;
    sess.last_init_ts = d.ts;
    sess.last_init.assign(payload, payload + len);
    sess.last_resp = resp;

    Header rh;
    rh.type = kMsgHandshakeResp;
    rh.dst = h.src;
    rh.src = identity_.id;
    auto pkt = encode_packet(rh, resp);
    route_send(h.src, pkt.data(), pkt.size(), false);
    log(LogLevel::Info, "session established with %s (responder, index=%08x)",
        node_id_hex(h.src).c_str(), session_index);
}

void Edge::handle_handshake_resp(const Header& h, const uint8_t* payload, size_t len,
                                 const sockaddr_storage& from) {
    Peer* peer = peers_.find_by_id(h.src);
    if (peer == nullptr) return;
    auto& sess = peer->session;
    // 受理两种在途握手：初始握手（Handshaking）与 rekey（Established + rekey_pending，
    // 期间旧会话保持可用）
    bool is_rekey = sess.state == SessionState::Established && sess.rekey_pending;
    if (sess.state != SessionState::Handshaking && !is_rekey) return;

    HandshakeRespData d;
    if (!verify_handshake_resp(payload, len, h.src, identity_.id, sess.eph_pk, d)) {
        log(LogLevel::Warn, "bad HANDSHAKE_RESP from %s (src=%s), ignored",
            addr_to_string(from).c_str(), node_id_hex(h.src).c_str());
        return;
    }

    SessionKey tx, rx;
    if (!derive_session_keys(sess.eph_sk, d.eph_pk, identity_.id, h.src, true, tx, rx)) {
        log(LogLevel::Warn, "handshake with %s failed: bad ephemeral key",
            node_id_hex(h.src).c_str());
        return;
    }

    auto now = std::chrono::steady_clock::now();
    note_peer_packet(*peer, from);  // 合法 RESP 来自直连地址则确认直连
    peer->last_seen = now;
    peer->pk = d.ed_pk;
    sess.rotate_session(tx, rx, d.session_index, now, kRekeyGrace);  // 旧接收密钥转入宽限期
    sess.peer_pk = d.ed_pk;
    sess.last_init.clear();
    sess.last_resp.clear();
    log(LogLevel::Info, "session established with %s (initiator%s, index=%08x)",
        node_id_hex(h.src).c_str(), is_rekey ? ", rekey" : "", d.session_index);
}

// ---------- 数据收发 ----------

// ---------- 路由（距离矢量） ----------

void Edge::on_route_tick() {
    auto now = std::chrono::steady_clock::now();
    // M7 rekey：会话满 kRekeyInterval 或发送计数器接近上限时，由 node_id 小的一方重新握手。
    // 平滑切换：rekey 期间旧会话保持 Established 继续使用，对端无响应不中断通信，
    // 按指数退避重试（1s/2s/4s/...，上限 kRekeyRetryMax）；新会话建立后旧接收密钥
    // 保留 kRekeyGrace 宽限期解密在途包（rotate_session / select_rx，见 crypto.h）。
    peers_.for_each([this, now](Peer& p) {
        auto& s = p.session;
        s.expire_old_rx(now);  // 宽限期到，安全擦除旧接收密钥
        if (s.state != SessionState::Established) return;
        if (identity_.id >= p.id) return;  // rekey 发起方固定为 node_id 小的一方（防双方同时发起）
        bool due = now - s.established_at > kRekeyInterval || s.tx_counter > kRekeyCounter;
        if (!due && !s.rekey_pending) return;
        if (s.rekey_pending) {
            // rekey 失败（对端无响应）：旧会话继续用，退避后重试
            auto backoff = kHandshakeRetry * (1 << std::min(s.rekey_attempts, 5));
            if (backoff > kRekeyRetryMax) backoff = kRekeyRetryMax;
            if (now - s.hs_started < backoff) return;
            secure_zero(s.eph_sk.data(), s.eph_sk.size());  // 擦除上一轮临时私钥
        }
        HandshakeNonce nonce;
        uint64_t ts = hs_ts_now();
        if (ts <= s.last_hs_ts) ts = s.last_hs_ts + 1;
        auto payload = build_handshake_init(identity_, p.id, ts, s.eph_pk, s.eph_sk, nonce);
        s.last_hs_ts = ts;
        s.rekey_pending = true;
        s.rekey_attempts++;
        s.hs_started = now;
        Header h;
        h.type = kMsgHandshakeInit;
        h.dst = p.id;
        h.src = identity_.id;
        auto pkt = encode_packet(h, payload);
        route_send(p.id, pkt.data(), pkt.size(), false);  // 握手控制消息可走中继/多跳
        log(LogLevel::Info, "rekey: re-handshaking with %s (attempt %d)",
            node_id_hex(p.id).c_str(), s.rekey_attempts);
    });
    // 级联删除：下一跳退出路由平面（不再是 Direct 一跳）的路径记录全部删除
    // （改进 11：最优消失时次优回填，该目的记录全部消失才判不可达并毒化传播）
    {
        std::set<NodeId> dead_nh;
        for (const auto& r : routes_.list_all()) {
            const Peer* p = peers_.find_by_id(r.next_hop);
            bool reachable = p != nullptr && routing_plane_peer(p->path.state);
            if (!reachable) dead_nh.insert(r.next_hop);
        }
        for (const auto& nh : dead_nh) {
            std::vector<NodeId> gone, changed;
            routes_.remove_via(nh, &gone, &changed);
            for (const auto& d : gone) {
                poison_route(d);  // 改进 8：失效立即毒化传播（触发更新，不等 60s 过期）
                log(LogLevel::Info, "route to %s removed (next hop %s unreachable)",
                    node_id_hex(d).c_str(), node_id_hex(nh).c_str());
            }
            for (const auto& d : changed) {
                const Route* nr = routes_.find(d);
                routes_dirty_ = true;  // 次优回填，重新通告最优
                log(LogLevel::Info, "route to %s: next hop %s unreachable, backup via %s hops=%d",
                    node_id_hex(d).c_str(), node_id_hex(nh).c_str(),
                    nr != nullptr ? node_id_hex(nr->next_hop).c_str() : "?",
                    nr != nullptr ? nr->hops : 0);
            }
        }
    }
    // 改进 23：网段簿中级联删除——通告者退出路由平面（不再是 Direct 一跳）的记录全部删除，
    // origin 记录全空的传播撤回并重选最优（与上面路由表的下一跳失联级联同理）
    {
        std::set<NodeId> dead_adv;
        for (const auto& adv : subnet_routes_.advertisers()) {
            const Peer* p = peers_.find_by_id(adv);
            bool reachable = p != nullptr && routing_plane_peer(p->path.state);
            if (!reachable) dead_adv.insert(adv);
        }
        for (const auto& adv : dead_adv) {
            std::vector<std::pair<SubnetKey, NodeId>> sgone;
            if (subnet_routes_.remove_via(adv, &sgone) == 0) continue;
            for (const auto& g : sgone) {
                poisoned_subnets_[g] = now + kPoisonHold;  // 撤回继续传播（触发更新）
                routes_dirty_ = true;
                log(LogLevel::Info,
                    "subnet route %s via %s: advertiser %s unreachable, removed",
                    cidr_to_string(g.first.is_v6, g.first.net, g.first.prefix).c_str(),
                    node_id_hex(g.second).c_str(), node_id_hex(adv).c_str());
            }
            refresh_subnet_routes();
        }
    }
    std::vector<NodeId> expired, exp_changed;
    routes_.expire(kRouteExpire, &expired, &exp_changed);
    for (const auto& d : expired) poison_route(d);  // 改进 8：过期同样毒化传播
    for (const auto& d : exp_changed) {
        const Route* nr = routes_.find(d);
        routes_dirty_ = true;  // 最优过期、次优回填，重新通告
        log(LogLevel::Info, "route to %s: best expired, backup via %s hops=%d",
            node_id_hex(d).c_str(),
            nr != nullptr ? node_id_hex(nr->next_hop).c_str() : "?",
            nr != nullptr ? nr->hops : 0);
    }
    // 清理过了持有窗口的毒化条目（不可达通告已充分传播）
    for (auto it = poisoned_routes_.begin(); it != poisoned_routes_.end();) {
        if (now >= it->second)
            it = poisoned_routes_.erase(it);
        else
            ++it;
    }
    // 改进 10/11：出口撤回持有窗口同样清理
    for (auto it = poisoned_exits_.begin(); it != poisoned_exits_.end();) {
        if (now >= it->second)
            it = poisoned_exits_.erase(it);
        else
            ++it;
    }
    // 批次 6：ECHO 判死墓碑过期清理（学习侧按时间判断，这里只是防止 map 无限增长）
    for (auto it = echo_dead_exits_.begin(); it != echo_dead_exits_.end();) {
        if (now >= it->second)
            it = echo_dead_exits_.erase(it);
        else
            ++it;
    }
    // 改进 23：网段簿过期清理（origin 记录全空 => 传播撤回 + 重选最优）+ 撤回窗口清理
    {
        std::vector<std::pair<SubnetKey, NodeId>> sgone;
        if (subnet_routes_.expire(kRouteExpire, &sgone) > 0) {
            for (const auto& g : sgone) {
                poisoned_subnets_[g] = now + kPoisonHold;
                routes_dirty_ = true;
                log(LogLevel::Info, "subnet route %s via %s expired, removed",
                    cidr_to_string(g.first.is_v6, g.first.net, g.first.prefix).c_str(),
                    node_id_hex(g.second).c_str());
            }
            refresh_subnet_routes();
        }
        for (auto it = poisoned_subnets_.begin(); it != poisoned_subnets_.end();) {
            if (now >= it->second)
                it = poisoned_subnets_.erase(it);
            else
                ++it;
        }
    }
    if (cfg_.exit_node) exit_probe_tick();  // 改进 10：出口连通性自测
    select_exit();        // M6：出口自动选择（含候选过期）
    send_echo_probes();   // M6：候选出口 RTT 探测
    send_subnet_probes(); // 改进 23：网段 origin 存活探测（判死 => 撤宣告传播）
    // 改进 23：路径可达性可能随本 tick 的路由维护变化（影响 has_path(origin)），重选网段最优
    refresh_subnet_routes();
    if (routes_dirty_ || now - last_advertise_ >= kRouteAdvertise) {
        advertise_routes();
        routes_dirty_ = false;
        last_advertise_ = now;
    }
}

void Edge::advertise_routes() {
    auto now = std::chrono::steady_clock::now();
    // 批次 9：路由平面只用 Direct 链路（routing_plane_peer，理由见 peer.h——幻影路径
    // 构造性消除 + 防 Relayed 对互通报文连成 DV 环）：通告的发送对象与一跳集合都只取
    // Direct peer。Relayed peer 收不到通告，其路由表为空、数据面回退中继（等价路径）
    std::vector<Peer*> reachable;
    std::vector<NodeId> one_hop;
    peers_.for_each([&](Peer& p) {
        if (routing_plane_peer(p.path.state)) {
            reachable.push_back(&p);
            one_hop.push_back(p.id);
        }
    });
    // 改进 8：持有窗口内的失效目的（触发更新：随本次通告发不可达条目）
    std::set<NodeId> poisoned;
    for (const auto& [d, until] : poisoned_routes_) {
        if (until > now) poisoned.insert(d);
    }
    for (Peer* x : reachable) {
        // 改进 8 毒化逆转：下一跳为 X 的路由以 kMaxHops（不可达）回告（替代水平分割省略）
        auto entries = route_build_advertisement(identity_.id, x->id, one_hop, routes_, poisoned);
        // 出口条目（M6）：自己是出口则宣告 {self, 0}；学到的出口条目继续传播
        std::vector<RouteEntry> exits;
        if (cfg_.exit_node) {
            // 改进 10：连通性自测通过才宣告出口；未通过则以 kMaxHops 主动宣告不可达（撤回），
            // 下游收到后删除经本节点的出口记录并继续传播，客户端快速切换而非干等 60s 过期
            exits.push_back({identity_.id, exit_self_ok_ ? static_cast<uint8_t>(0) : kMaxHops});
        }
        for (const auto& [xid, c] : exit_cands_) {
            NodeId nh{};
            const Peer* p = peers_.find_by_id(xid);
            // 批次 9：出口路径判定同样只认 Direct 一跳（路由平面 Direct 化）
            if (p != nullptr && routing_plane_peer(p->path.state))
                nh = xid;  // 出口本身是一跳 peer
            else if (const Route* r = routes_.find(xid))
                nh = r->next_hop;
            else
                continue;  // 无路径，不传播
            if (xid == x->id) continue;
            // 毒化逆转：到出口的路径经 X 时以 kMaxHops 回告（替代水平分割省略）；
            // 改进 11：跳数取该 origin 各通告者记录的最优（最小）值
            exits.push_back({xid, nh == x->id ? kMaxHops : c.paths.best_hops()});
        }
        // 改进 10/11：出口撤回在持有窗口内随通告传播不可达（触发更新，不等 60s 过期）
        for (const auto& [xid, until] : poisoned_exits_) {
            if (until <= now || xid == x->id || xid == identity_.id) continue;
            if (exit_cands_.count(xid) > 0) continue;  // 已重新学到有效路径（一致性兜底）
            exits.push_back({xid, kMaxHops});
        }
        // 改进 23 子网路由条目：自己宣告的网段（--route）记 {self, 0}；学到的继续传播
        std::vector<SubnetEntry> subnets;
        for (const auto& sk : local_subnets_)
            subnets.push_back({identity_.id, sk.is_v6, sk.net, sk.prefix, 0});
        for (const auto& [sk, origins] : subnet_routes_.all()) {
            for (const auto& [origin, book] : origins) {
                if (origin == x->id) continue;
                NodeId nh{};
                const Peer* p = peers_.find_by_id(origin);
                // 严格路径（改进 23）：Relayed 的 origin 不传播（子网转发流量不应占用
                // 中继带宽；批次 9 起整个路由平面都是 Direct 限定，见 peer.h）
                if (p != nullptr && p->path.state == PathState::Direct)
                    nh = origin;  // origin 本身是 Direct 一跳 peer
                else if (const Route* r = routes_.find(origin))
                    nh = r->next_hop;
                else
                    continue;  // 无路径，不传播
                // 毒化逆转：到 origin 的路径经 X 时以 kMaxHops 回告；
                // 跳数取该 origin 各通告者记录的最优（最小）值
                subnets.push_back({origin, sk.is_v6, sk.net, sk.prefix,
                                   nh == x->id ? kMaxHops : book.best_hops()});
            }
        }
        // 网段撤回在持有窗口内随通告传播不可达（触发更新）
        for (const auto& [key, until] : poisoned_subnets_) {
            if (until <= now || key.second == x->id || key.second == identity_.id) continue;
            auto sit = subnet_routes_.all().find(key.first);
            if (sit != subnet_routes_.all().end() && sit->second.count(key.second) > 0)
                continue;  // 已重新学到有效宣告（一致性兜底）
            subnets.push_back(
                {key.second, key.first.is_v6, key.first.net, key.first.prefix, kMaxHops});
        }
        // 改进 9：时间戳改墙钟毫秒（8B，签名覆盖同步更新）；保证单调（接收方据此防重放）
        uint64_t ts = hs_ts_now();
        if (ts <= route_ts_) ts = route_ts_ + 1;
        route_ts_ = ts;
        auto payload = build_route_update(identity_, ts, entries, exits, subnets);
        Header h;
        h.type = kMsgRouteUpdate;
        h.dst = x->id;
        h.src = identity_.id;
        auto pkt = encode_packet(h, payload);
        send_via_peer(*x, pkt.data(), pkt.size());
        log(LogLevel::Info, "route update to %s: %zu entries, %zu exits",
            node_id_hex(x->id).c_str(), entries.size(), exits.size());
    }
}

// 改进 8：路由/可达性失效 => 持有不可达通告窗口，下一个 tick 内随通告向所有 peer
// 传播 hops=kMaxHops（触发更新，不等 60s 过期自然消失）
void Edge::poison_route(const NodeId& dest) {
    poisoned_routes_[dest] = std::chrono::steady_clock::now() + kPoisonHold;
    routes_dirty_ = true;
}

void Edge::handle_route_update(const Header& h, const uint8_t* payload, size_t len,
                               const sockaddr_storage& from) {
    Peer* adv = peers_.find_by_id(h.src);
    if (adv == nullptr) return;  // 只接受 peer 表内节点的通告
    uint64_t ts = 0;
    std::vector<RouteEntry> entries, exits;
    std::vector<SubnetEntry> subnets;
    uint64_t last = 0;
    auto it = route_ts_accepted_.find(h.src);
    if (it != route_ts_accepted_.end()) last = it->second;
    if (!verify_route_update(payload, len, adv->pk, h.src, last, ts, entries, exits, subnets)) {
        log(LogLevel::Warn, "bad ROUTE_UPDATE from %s, ignored", node_id_hex(h.src).c_str());
        return;
    }
    route_ts_accepted_[h.src] = ts;
    note_peer_packet(*adv, from);  // 验签通过且直连来的话确认 Direct

    bool changed = false;
    for (const auto& e : entries) {
        // 改进 8/11：hops>=kMaxHops 为不可达通告（毒化逆转/触发更新），只删经通告者
        // 学到的记录——全部消失才判目的不可达并继续传播；最优被删但有次优则回填
        auto res = route_apply_entry(routes_, identity_.id, h.src, e,
                                     [this](const NodeId& id) {
                                         const Peer* dp = peers_.find_by_id(id);
                                         return dp != nullptr &&
                                                dp->path.state == PathState::Direct;
                                     });
        if (res.removed) {
            poison_route(e.dest);  // 不可达继续向其余 peer 传播
            log(LogLevel::Info, "route: %s via %s unreachable (poisoned), removed",
                node_id_hex(e.dest).c_str(), node_id_hex(h.src).c_str());
        } else if (res.backup) {
            poisoned_routes_.erase(e.dest);  // 仍有有效路径，停止毒化
            const Route* nr = routes_.find(e.dest);
            log(LogLevel::Info, "route: %s via %s withdrawn, backup via %s hops=%d",
                node_id_hex(e.dest).c_str(), node_id_hex(h.src).c_str(),
                nr != nullptr ? node_id_hex(nr->next_hop).c_str() : "?", res.hops);
        } else if (res.changed) {
            poisoned_routes_.erase(e.dest);  // 重新学到路由，停止毒化
            log(LogLevel::Info, "route: %s via %s hops=%d", node_id_hex(e.dest).c_str(),
                node_id_hex(h.src).c_str(), res.hops);
        }
        if (res.changed) changed = true;
    }
    // 出口候选（M6 + 改进 11）：key 为出口节点 id（origin），按通告者分别记录跳数，
    // 有效跳数取最小（多路径通告不再 last-writer-wins）；
    // 不可达宣告（改进 10 撤回/毒化逆转）只删经该通告者的记录，全部消失则继续传播撤回
    for (const auto& e : exits) {
        if (e.dest == identity_.id) continue;
        auto now = std::chrono::steady_clock::now();
        if (e.hops >= kMaxHops) {
            auto it = exit_cands_.find(e.dest);
            if (it != exit_cands_.end() && it->second.paths.remove_via(h.src) &&
                it->second.paths.empty()) {
                exit_cands_.erase(it);
                poisoned_exits_[e.dest] = now + kPoisonHold;  // 撤回继续传播（触发更新）
                routes_dirty_ = true;
                log(LogLevel::Info, "exit: %s via %s withdrawn, removed",
                    node_id_hex(e.dest).c_str(), node_id_hex(h.src).c_str());
            }
            continue;
        }
        if (e.hops + 1 >= kMaxHops) continue;  // 跳数随传播 +1 后超限，不学
        // 批次 6：ECHO 判死持有期内的 origin 不复活（墓碑过期则放行正常学习）
        auto tomb = echo_dead_exits_.find(e.dest);
        if (tomb != echo_dead_exits_.end()) {
            if (now < tomb->second) continue;
            echo_dead_exits_.erase(tomb);
        }
        exit_cands_[e.dest].paths.update(h.src, e.hops + 1);
        poisoned_exits_.erase(e.dest);  // 重新学到有效宣告，停止撤回传播
    }
    // 改进 23 子网路由条目：簿内按（网段, origin, 通告者）记录；撤回（hops>=kMaxHops）
    // 只删经该通告者的记录，origin 记录全空则传播撤回并重选最优
    bool subnet_changed = false;
    for (const auto& e : subnets) {
        SubnetKey sk;
        if (!subnet_key_of(e, sk)) continue;  // 前缀非法（含 /0）忽略
        auto now = std::chrono::steady_clock::now();
        auto res = subnet_routes_.apply(identity_.id, h.src, e);
        if (res.origin_gone) {
            poisoned_subnets_[{sk, e.origin}] = now + kPoisonHold;  // 撤回继续传播（触发更新）
            routes_dirty_ = true;
            subnet_changed = true;
            log(LogLevel::Info, "subnet route %s via %s withdrawn (by %s), removed",
                cidr_to_string(sk.is_v6, sk.net, sk.prefix).c_str(),
                node_id_hex(e.origin).c_str(), node_id_hex(h.src).c_str());
        } else if (res.changed && e.hops < kMaxHops) {
            poisoned_subnets_.erase({sk, e.origin});  // 重新学到有效宣告，停止撤回传播
            routes_dirty_ = true;
            subnet_changed = true;
            log(LogLevel::Info, "subnet route %s via %s hops=%d (from %s)",
                cidr_to_string(sk.is_v6, sk.net, sk.prefix).c_str(),
                node_id_hex(e.origin).c_str(), e.hops + 1, node_id_hex(h.src).c_str());
        } else if (res.changed) {
            subnet_changed = true;  // 部分路径记录被撤回（origin 仍在）
        }
    }
    if (subnet_changed) refresh_subnet_routes();  // 同步内核路由/最优 origin
    // 节点路由变化可能影响 has_path(origin)（如 origin 的多跳路由被毒化），同样触发重选
    if (changed && !subnet_changed) refresh_subnet_routes();
    if (changed) routes_dirty_ = true;
}

void Edge::handle_data(const Header& h, const uint8_t* raw_header, const uint8_t* payload,
                       size_t len, const sockaddr_storage& from) {
    Peer* peer = peers_.find_by_id(h.src);
    if (peer == nullptr || peer->session.state != SessionState::Established) return;
    auto& sess = peer->session;
    auto now = std::chrono::steady_clock::now();

    if (len < kDataPrefixLen) return;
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

    uint64_t counter;
    std::vector<uint8_t> plain;
    // 外层头部作为 AAD；TTL 中继可变，置 0 后再校验
    uint8_t aad[kHeaderLen];
    std::memcpy(aad, raw_header, kHeaderLen);
    aad[kHeaderTtlOffset] = 0;
    if (!parse_data_payload(payload, len, *rx_key, si, aad, sizeof(aad), counter, plain)) {
        log(LogLevel::Warn, "undecryptable DATA from %s, dropped",
            node_id_hex(h.src).c_str());
        return;
    }
    if (!rx_window->check_and_update(counter)) {
        log(LogLevel::Warn, "replayed/duplicate DATA from %s (counter=%llu), dropped",
            node_id_hex(h.src).c_str(), (unsigned long long)counter);
        return;
    }
    // 改进 24：ACL 访问控制（配置了 [acl] 节才生效）。源身份 = 外层 src 节点（AEAD 认证通过，
    // 其绑定虚拟 IP 可信），匹配用对端虚拟 IP 而不是内层 IP 源地址（后者可伪造）。一个执行点
    // 同时覆盖"谁能访问我本机"与"谁能经我访问我宣告的网段/出口"；拒绝则丢弃 + 限速日志
    if (acl_.configured && plain.size() >= 20) {
        int aver = plain[0] >> 4;
        bool denied = false;
        std::string src_s, dst_s;
        if (aver == 4) {
            uint32_t dst = (static_cast<uint32_t>(plain[16]) << 24) |
                           (static_cast<uint32_t>(plain[17]) << 16) |
                           (static_cast<uint32_t>(plain[18]) << 8) | plain[19];
            uint8_t proto = plain[9];
            // TCP/UDP 且非后续分片（首片/未分片才带端口）时提取目的端口；其余只按 IP 层匹配
            uint16_t dport = 0;
            size_t ihl = (plain[0] & 0x0f) * 4;
            uint16_t frag = static_cast<uint16_t>((plain[6] << 8) | plain[7]);
            if ((proto == 6 || proto == 17) && (frag & 0x1fff) == 0 && plain.size() >= ihl + 4)
                dport = static_cast<uint16_t>((plain[ihl + 2] << 8) | plain[ihl + 3]);
            std::array<uint8_t, 16> s{}, d{};
            s[0] = static_cast<uint8_t>(peer->vip >> 24);
            s[1] = static_cast<uint8_t>(peer->vip >> 16);
            s[2] = static_cast<uint8_t>(peer->vip >> 8);
            s[3] = static_cast<uint8_t>(peer->vip);
            std::memcpy(d.data(), plain.data() + 16, 4);
            denied = !acl_.allow(false, s, false, d, dport);
            src_s = ip_to_string(peer->vip);
            dst_s = ip_to_string(dst) + (dport != 0 ? ":" + std::to_string(dport) : "");
        } else if (aver == 6 && plain.size() >= 40) {
            std::array<uint8_t, 16> dst6{}, src6{};
            std::memcpy(dst6.data(), plain.data() + 24, 16);
            // 源 = 对端 v4 虚拟 IP 派生的 v6 虚拟地址（无 v6 池时全零，只命中 * / ::/0 规则）
            if (pool6_set_) src6 = vip6_from_vip4(pool6_net_, peer->vip);
            uint8_t proto = plain[6];
            uint16_t dport = 0;  // v6 扩展头部不解析，next header 直接是 TCP/UDP 才提取端口
            if ((proto == 6 || proto == 17) && plain.size() >= 44)
                dport = static_cast<uint16_t>((plain[42] << 8) | plain[43]);
            denied = !acl_.allow(true, src6, true, dst6, dport);
            src_s = "[" + ip6_to_string(src6) + "]";
            dst_s = "[" + ip6_to_string(dst6) + "]" +
                    (dport != 0 ? ":" + std::to_string(dport) : "");
        }
        if (denied) {
            uint64_t suppressed = 0;
            if (acl_throttle_.allow(suppressed))
                log(LogLevel::Warn, "acl: deny %s -> %s, dropped (+%llu suppressed)",
                    src_s.c_str(), dst_s.c_str(), (unsigned long long)suppressed);
            return;
        }
    }
    note_peer_packet(*peer, from);  // 解密成功且来自直连地址则确认直连
    peer->last_seen = now;
    sess.last_activity = now;
    // 内层 IP 目的不是本机、不在 VPN 网段的包：exit node 放行交内核 NAT 出访（M6）；
    // 子网路由宣告节点（改进 23）只放行落在本机宣告网段内的（防被当成任意流量的开放
    // 转发器），其余丢弃；普通节点维持原样写 TUN（内核无转发即丢弃）
    bool deliver = true;
    if (plain.size() >= 20) {
        int ver = plain[0] >> 4;
        if (ver == 4) {
            uint32_t dst = (static_cast<uint32_t>(plain[16]) << 24) |
                           (static_cast<uint32_t>(plain[17]) << 16) |
                           (static_cast<uint32_t>(plain[18]) << 8) | plain[19];
            if (dst != my_vip_ && !in_vpn_net(dst)) {
                uint32_t src = (static_cast<uint32_t>(plain[12]) << 24) |
                               (static_cast<uint32_t>(plain[13]) << 16) |
                               (static_cast<uint32_t>(plain[14]) << 8) | plain[15];
                if (cfg_.exit_node) {
                    if (exit_fwd_seen_.insert({src, dst}).second)
                        log(LogLevel::Info, "exit: forward %s -> %s via kernel NAT",
                            ip_to_string(src).c_str(), ip_to_string(dst).c_str());
                } else if (!local_subnets_.empty()) {
                    if (local_subnet_covers_v4(dst)) {
                        if (exit_fwd_seen_.insert({src, dst}).second)
                            log(LogLevel::Info, "route: forward %s -> %s via kernel (subnet)",
                                ip_to_string(src).c_str(), ip_to_string(dst).c_str());
                    } else {
                        deliver = false;  // 不在本机宣告网段内：不放行
                        uint64_t suppressed = 0;
                        if (fwd_log_throttle_.allow(suppressed))
                            log(LogLevel::Warn,
                                "route: %s -> %s not in advertised subnets, dropped "
                                "(+%llu suppressed)",
                                ip_to_string(src).c_str(), ip_to_string(dst).c_str(),
                                (unsigned long long)suppressed);
                    }
                }
            }
        } else if (ver == 6 && plain.size() >= 40) {
            std::array<uint8_t, 16> dst6{}, src6{};
            std::memcpy(src6.data(), plain.data() + 8, 16);
            std::memcpy(dst6.data(), plain.data() + 24, 16);
            bool mine = pool6_set_ && dst6 == my_vip6_;
            bool inpool = pool6_set_ && in_pool6(dst6);
            if (!mine && !inpool) {
                // 日志去重复用 exit_fwd_seen_（v6 地址折进低 32 位，仅用于日志去重）
                std::pair<uint32_t, uint32_t> key{vip4_from_vip6(src6), vip4_from_vip6(dst6)};
                if (cfg_.exit_node && pool6_set_) {
                    // 改进 16：v6 出访——写 TUN 由内核转发 + NAT66 出访
                    if (exit_fwd_seen_.insert(key).second)
                        log(LogLevel::Info, "exit: forward6 [%s] -> [%s] via kernel NAT66",
                            ip6_to_string(src6).c_str(), ip6_to_string(dst6).c_str());
                } else if (!local_subnets_.empty()) {
                    if (local_subnet_covers_v6(dst6)) {
                        if (exit_fwd_seen_.insert(key).second)
                            log(LogLevel::Info, "route: forward6 [%s] -> [%s] via kernel (subnet)",
                                ip6_to_string(src6).c_str(), ip6_to_string(dst6).c_str());
                    } else {
                        deliver = false;
                        uint64_t suppressed = 0;
                        if (fwd_log_throttle_.allow(suppressed))
                            log(LogLevel::Warn,
                                "route: [%s] -> [%s] not in advertised subnets, dropped "
                                "(+%llu suppressed)",
                                ip6_to_string(src6).c_str(), ip6_to_string(dst6).c_str(),
                                (unsigned long long)suppressed);
                    }
                }
            }
        }
    }
    if (deliver && !plain.empty()) {
        if (write(tun_fd_, plain.data(), plain.size()) < 0)
            log(LogLevel::Warn, "write tun failed");
        else
            st_tun_tx_pkts_++;  // 改进 17 统计
    }
}

// ---------- 出口节点（M6） ----------

// 开内核 v4 转发（exit node 与子网路由共用）。容器里 /proc/sys 只读时写不进去——已置 1 即可
static bool enable_ipv4_forward() {
    const char* kFwd = "/proc/sys/net/ipv4/ip_forward";
    auto read_val = [&] {
        std::ifstream in(kFwd);
        std::string v;
        in >> v;
        return v;
    };
    if (read_val() != "1") {
        std::ofstream out(kFwd, std::ios::trunc);
        out << "1";
        out.close();
    }
    return read_val() == "1";
}

void Edge::setup_exit_node() {
    // 容器内 /proc/sys 只读时请用 --sysctl net.ipv4.ip_forward=1 预置
    if (!enable_ipv4_forward())
        throw std::runtime_error(
            "exit-node: cannot enable ip_forward（容器请用 --sysctl net.ipv4.ip_forward=1）");
    // NAT：VPN 网段出访流量做 MASQUERADE。网段为 supernode 下发的地址池（改进 12，不再写死 /24）。
    // 依赖系统 iptables 命令（M7+ 可考虑内置 netlink 实现）
    if (!ensure_masquerade(pool_net_, pool_prefix_))
        throw std::runtime_error("exit-node: iptables MASQUERADE setup failed（需要 iptables）");
    log(LogLevel::Info, "exit node enabled: ip_forward=1, MASQUERADE src %s/%d",
        ip_to_string(pool_net_).c_str(), pool_prefix_);
    // 改进 16：v6 池存在时配 v6 出访（NAT66）。best effort——失败只告警，不影响 v4 出口
    if (pool6_set_) {
        const char* kFwd6 = "/proc/sys/net/ipv6/conf/all/forwarding";
        auto read6 = [&] {
            std::ifstream in(kFwd6);
            std::string v;
            in >> v;
            return v;
        };
        if (read6() != "1") {
            std::ofstream out(kFwd6, std::ios::trunc);
            out << "1";
            out.close();
        }
        if (read6() != "1")
            log(LogLevel::Warn,
                "exit-node: cannot enable ipv6 forwarding（容器请用 --sysctl "
                "net.ipv6.conf.all.forwarding=1），v6 出访不可用");
        else if (ensure_masquerade6())
            log(LogLevel::Info, "exit node v6 enabled: forwarding=1, NAT66 src %s/%d",
                ip6_to_string(pool6_net_).c_str(), pool6_prefix_len_);
        else
            log(LogLevel::Warn, "exit-node: ip6tables MASQUERADE setup failed，v6 出访不可用");
    }
}

// 对指定 VPN 网段确保 MASQUERADE 规则存在（幂等：先 -C 检查再 -A 追加）。
// 主网段在 setup_exit_node 调用；多 SN 时其余段由 learn_vpn_net 补充（改进 12）。
// 改进 18：本进程新添加的规则登记撤销命令，优雅停机时删除（已存在的规则不是本进程
// 添加的，不登记也不动它）
bool Edge::ensure_masquerade(uint32_t net, int prefix) {
    std::string cidr = ip_to_string(net) + "/" + std::to_string(prefix);
    std::string check = "iptables -t nat -C POSTROUTING -s " + cidr + " -j MASQUERADE >/dev/null 2>&1";
    std::string add = "iptables -t nat -A POSTROUTING -s " + cidr + " -j MASQUERADE";
    if (std::system(check.c_str()) == 0) return true;
    if (std::system(add.c_str()) != 0) return false;
    cleanup_cmds_.push_back("iptables -t nat -D POSTROUTING -s " + cidr + " -j MASQUERADE");
    return true;
}

// 改进 16：v6 池网段的 NAT66（ip6tables MASQUERADE），幂等；清理登记同 v4（改进 18）
bool Edge::ensure_masquerade6() {
    if (!pool6_set_) return false;
    std::string cidr = ip6_to_string(pool6_net_) + "/" + std::to_string(pool6_prefix_len_);
    std::string check =
        "ip6tables -t nat -C POSTROUTING -s " + cidr + " -j MASQUERADE >/dev/null 2>&1";
    std::string add = "ip6tables -t nat -A POSTROUTING -s " + cidr + " -j MASQUERADE";
    if (std::system(check.c_str()) == 0) return true;
    if (std::system(add.c_str()) != 0) return false;
    cleanup_cmds_.push_back("ip6tables -t nat -D POSTROUTING -s " + cidr + " -j MASQUERADE");
    return true;
}

// ---------- 改进 23：子网路由（subnet router） ----------

// 宣告节点的一次性系统配置：开 ip_forward（内网转发必需）；--route-snat（默认开）时
// 对"VPN 网段 -> 宣告网段"的转发流量做 MASQUERADE——内网主机看到的来源是宣告节点的
// 内网 IP，回包自然回到它，免配回 VPN 网段的回程路由
void Edge::setup_subnet_router() {
    if (!enable_ipv4_forward())
        throw std::runtime_error(
            "subnet router: cannot enable ip_forward（容器请用 --sysctl net.ipv4.ip_forward=1）");
    std::string cidrs;
    bool any_v6 = false;
    for (const auto& sk : local_subnets_) {
        cidrs += (cidrs.empty() ? "" : ",") + cidr_to_string(sk.is_v6, sk.net, sk.prefix);
        if (sk.is_v6) {
            any_v6 = true;
            continue;  // v6 网段的 NAT66 在下面统一处理（依赖 v6 池已下发）
        }
        if (cfg_.route_snat && !ensure_subnet_masquerade(sk))
            log(LogLevel::Warn, "subnet router: MASQUERADE setup failed for %s（需要 iptables）",
                cidr_to_string(sk.is_v6, sk.net, sk.prefix).c_str());
    }
    log(LogLevel::Info, "subnet router enabled: ip_forward=1, advertising %s%s", cidrs.c_str(),
        cfg_.route_snat ? " (snat)" : " (no snat)");
    // v6 宣告网段：开 v6 转发 + NAT66（源为 v6 池网段）。best effort——失败只告警不影响 v4
    if (any_v6) {
        const char* kFwd6 = "/proc/sys/net/ipv6/conf/all/forwarding";
        std::ofstream out(kFwd6, std::ios::trunc);
        out << "1";
        out.close();
        std::ifstream in(kFwd6);
        std::string v;
        in >> v;
        if (v != "1") {
            log(LogLevel::Warn, "subnet router: cannot enable ipv6 forwarding，v6 网段不可用");
        } else if (cfg_.route_snat && pool6_set_) {
            for (const auto& sk : local_subnets_) {
                if (sk.is_v6 && !ensure_subnet_masquerade(sk))
                    log(LogLevel::Warn,
                        "subnet router: ip6tables MASQUERADE setup failed for %s",
                        cidr_to_string(sk.is_v6, sk.net, sk.prefix).c_str());
            }
        }
    }
}

// 对"VPN 网段 -> 宣告网段"的流量确保 MASQUERADE 规则存在（幂等：先 -C 检查再 -A 追加）。
// 改进 18：本进程新添加的规则登记撤销命令，优雅停机时删除
bool Edge::ensure_subnet_masquerade(const SubnetKey& sk) {
    std::string dst = cidr_to_string(sk.is_v6, sk.net, sk.prefix);
    if (sk.is_v6) {
        if (!pool6_set_) return false;
        std::string src =
            ip6_to_string(pool6_net_) + "/" + std::to_string(pool6_prefix_len_);
        std::string check = "ip6tables -t nat -C POSTROUTING -s " + src + " -d " + dst +
                            " -j MASQUERADE >/dev/null 2>&1";
        std::string add =
            "ip6tables -t nat -A POSTROUTING -s " + src + " -d " + dst + " -j MASQUERADE";
        if (std::system(check.c_str()) == 0) return true;
        if (std::system(add.c_str()) != 0) return false;
        cleanup_cmds_.push_back("ip6tables -t nat -D POSTROUTING -s " + src + " -d " + dst +
                                " -j MASQUERADE");
        return true;
    }
    std::string src = ip_to_string(pool_net_) + "/" + std::to_string(pool_prefix_);
    std::string check = "iptables -t nat -C POSTROUTING -s " + src + " -d " + dst +
                        " -j MASQUERADE >/dev/null 2>&1";
    std::string add =
        "iptables -t nat -A POSTROUTING -s " + src + " -d " + dst + " -j MASQUERADE";
    if (std::system(check.c_str()) == 0) return true;
    if (std::system(add.c_str()) != 0) return false;
    cleanup_cmds_.push_back("iptables -t nat -D POSTROUTING -s " + src + " -d " + dst +
                            " -j MASQUERADE");
    return true;
}

bool Edge::local_subnet_covers_v4(uint32_t ip) const {
    for (const auto& sk : local_subnets_) {
        if (sk.is_v6) continue;
        uint32_t be;
        std::memcpy(&be, sk.net.data(), 4);
        if ((ip & (~0u << (32 - sk.prefix))) == ntohl(be)) return true;
    }
    return false;
}

bool Edge::local_subnet_covers_v6(const std::array<uint8_t, 16>& ip) const {
    for (const auto& sk : local_subnets_)
        if (sk.is_v6 && ip6_in_pool(ip, sk.net, sk.prefix)) return true;
    return false;
}

// 宣告网段与本机某接口网段重叠（互相包含）=> 装内核路由会抢走本地直连路由，只告警不装
bool Edge::subnet_overlaps_local(const SubnetKey& sk) const {
    ifaddrs* ifs = nullptr;
    if (getifaddrs(&ifs) != 0) return false;
    bool overlap = false;
    for (ifaddrs* it = ifs; it != nullptr && !overlap; it = it->ifa_next) {
        if (it->ifa_addr == nullptr || it->ifa_netmask == nullptr) continue;
        if ((it->ifa_flags & IFF_LOOPBACK) != 0) continue;
        if (cfg_.tun_name == it->ifa_name) continue;  // VPN 网卡不算
        if (!sk.is_v6 && it->ifa_addr->sa_family == AF_INET) {
            auto* sin = reinterpret_cast<sockaddr_in*>(it->ifa_addr);
            auto* nm = reinterpret_cast<sockaddr_in*>(it->ifa_netmask);
            uint32_t addr = ntohl(sin->sin_addr.s_addr);
            uint32_t mask = ntohl(nm->sin_addr.s_addr);
            uint32_t be;
            std::memcpy(&be, sk.net.data(), 4);
            uint32_t net = ntohl(be);
            uint32_t smask = ~0u << (32 - sk.prefix);
            // 互相包含即重叠：较宽掩码下两网段地址相等
            uint32_t wide = mask & smask;
            overlap = (addr & wide) == (net & wide);
        } else if (sk.is_v6 && it->ifa_addr->sa_family == AF_INET6) {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(it->ifa_addr);
            auto* nm6 = reinterpret_cast<sockaddr_in6*>(it->ifa_netmask);
            int plen = 0;  // 从 netmask 数前缀长度
            for (int i = 0; i < 16; i++) {
                uint8_t b = nm6->sin6_addr.s6_addr[i];
                while (b != 0) {
                    plen += b & 1;
                    b >>= 1;
                }
            }
            int wide = std::min(plen, static_cast<int>(sk.prefix));
            std::array<uint8_t, 16> addr{};
            std::memcpy(addr.data(), sin6->sin6_addr.s6_addr, 16);
            overlap = ip6_mask_prefix(addr, wide) == ip6_mask_prefix(sk.net, wide);
        }
    }
    freeifaddrs(ifs);
    return overlap;
}

// 网段路由用的策略路由规则（幂等，v4/v6 各自一次性）：
// - fwmark 0x70 -> 主表（priority 150）：peervpn 自身 UDP 不被表 101 的网段路由劫走；
// - 其余流量查阅表 101（priority 250，先于主表 32766）：宣告网段进 TUN
void Edge::ensure_subnet_rules(bool v6) {
    bool& done = v6 ? subnet_rules6_installed_ : subnet_rules_installed_;
    if (done) return;
    std::string ipcmd = v6 ? "ip -6" : "ip";
    std::string tab = std::to_string(kSubnetTable);
    std::string c1 = ipcmd + " rule add fwmark 0x70 lookup main priority 150 2>/dev/null";
    std::string c2 = ipcmd + " rule add lookup " + tab + " priority 250 2>/dev/null";
    if (std::system(c1.c_str()) != 0 || std::system(c2.c_str()) != 0) {
        log(LogLevel::Warn, "subnet route: '%s rule add' failed（需要 ip 命令），下轮重试",
            ipcmd.c_str());
        return;
    }
    done = true;
    // 改进 18：登记撤销命令，优雅停机时逆序清理
    cleanup_cmds_.push_back(ipcmd + " rule del fwmark 0x70 lookup main priority 150");
    cleanup_cmds_.push_back(ipcmd + " rule del lookup " + tab + " priority 250");
}

void Edge::install_subnet_route(const SubnetKey& sk) {
    std::string cidr = cidr_to_string(sk.is_v6, sk.net, sk.prefix);
    if (subnet_overlaps_local(sk)) {
        log(LogLevel::Warn,
            "subnet route %s overlaps a local interface network, kernel route NOT installed "
            "(conflict)",
            cidr.c_str());
        return;
    }
    ensure_subnet_rules(sk.is_v6);
    std::string ipcmd = sk.is_v6 ? "ip -6 route" : "ip route";
    std::string tab = std::to_string(kSubnetTable);
    std::string cmd = ipcmd + " replace " + cidr + " dev " + cfg_.tun_name + " table " + tab;
    if (std::system(cmd.c_str()) != 0)
        log(LogLevel::Warn, "subnet route %s: 'ip route replace' failed（需要 ip 命令）",
            cidr.c_str());
    else
        // 改进 18：登记撤销命令，优雅停机时清理（进程异常退出也兜得住）
        cleanup_cmds_.push_back(ipcmd + " del " + cidr + " dev " + cfg_.tun_name + " table " +
                                tab);
}

void Edge::remove_subnet_route(const SubnetKey& sk) {
    std::string cidr = cidr_to_string(sk.is_v6, sk.net, sk.prefix);
    std::string ipcmd = sk.is_v6 ? "ip -6 route" : "ip route";
    std::string del = ipcmd + " del " + cidr + " dev " + cfg_.tun_name + " table " +
                      std::to_string(kSubnetTable);
    std::system((del + " 2>/dev/null").c_str());  // best effort（可能本就因重叠未装）
    // 同步摘掉已登记的清理命令，避免停机时对已删路由报 warn
    for (auto it = cleanup_cmds_.begin(); it != cleanup_cmds_.end(); ++it) {
        if (*it == del) {
            cleanup_cmds_.erase(it);
            break;
        }
    }
}

// 重算各网段的最优 origin 并同步内核路由：新最优 => ip route replace <cidr> dev tun；
// 网段消失/origin 全不可达 => 删路由。多 origin 宣告同一网段时告警冲突（选最优者）。
void Edge::refresh_subnet_routes() {
    if (!vip_configured_) return;
    auto has_path = [this](const NodeId& id) { return has_real_path_to(id); };  // Relayed 不算
    NodeId zero{};
    // 已生效但网段已消失的：撤销内核路由
    for (auto it = subnet_best_.begin(); it != subnet_best_.end();) {
        if (subnet_routes_.all().count(it->first) == 0) {
            log(LogLevel::Info, "subnet route %s lost (all origins withdrawn)",
                cidr_to_string(it->first.is_v6, it->first.net, it->first.prefix).c_str());
            remove_subnet_route(it->first);
            it = subnet_best_.erase(it);
        } else {
            ++it;
        }
    }
    for (const auto& [sk, origins] : subnet_routes_.all()) {
        NodeId best = subnet_routes_.best_origin(sk, has_path);
        auto cur = subnet_best_.find(sk);
        NodeId old = cur != subnet_best_.end() ? cur->second : zero;
        if (best == old) continue;
        std::string cidr = cidr_to_string(sk.is_v6, sk.net, sk.prefix);
        if (best == zero) {
            // 全部 origin 不可达：撤销内核路由（簿中记录留着，等过期/撤回清理）
            remove_subnet_route(sk);
            subnet_best_.erase(cur);
            log(LogLevel::Info, "subnet route %s lost (all origins unreachable)", cidr.c_str());
            continue;
        }
        subnet_best_[sk] = best;
        install_subnet_route(sk);
        uint8_t hops = origins.at(best).best_hops();
        log(LogLevel::Info, "subnet route %s via %s (hops=%d), installed on %s", cidr.c_str(),
            node_id_hex(best).c_str(), hops, cfg_.tun_name.c_str());
    }
    // 冲突告警：多节点宣告同一网段——选最优者生效，记录一次（恢复单 origin 后复位）
    for (const auto& [sk, origins] : subnet_routes_.all()) {
        std::string cidr = cidr_to_string(sk.is_v6, sk.net, sk.prefix);
        if (origins.size() > 1) {
            if (subnet_conflict_logged_.insert(sk).second) {
                auto cur = subnet_best_.find(sk);
                log(LogLevel::Warn,
                    "subnet %s advertised by %zu routers (conflict), using %s", cidr.c_str(),
                    origins.size(),
                    cur != subnet_best_.end() ? node_id_hex(cur->second).c_str() : "(none)");
            }
        } else {
            subnet_conflict_logged_.erase(sk);
        }
    }
}

void Edge::setup_exit_client() {
    // 策略路由：peervpn 自身 UDP 打了 SO_MARK 走主表（防回环进隧道）；
    // 其余目的不在 VPN 网段的流量进表 100，默认路由指向 TUN。
    // VPN 网段为 supernode 下发的地址池（改进 12，不再写死 /24）
    std::string cidr = ip_to_string(pool_net_) + "/" + std::to_string(pool_prefix_);
    std::string cmd1 = "ip rule add fwmark 0x70 priority 100 2>/dev/null";
    std::string cmd2 = "ip rule add not to " + cidr + " lookup " + std::to_string(kExitTable) +
                       " priority 200 2>/dev/null";
    std::string cmd3 = "ip route replace default dev " + cfg_.tun_name + " table " +
                       std::to_string(kExitTable);
    if (std::system(cmd1.c_str()) != 0 || std::system(cmd2.c_str()) != 0 ||
        std::system(cmd3.c_str()) != 0)
        throw std::runtime_error("use-exit: policy routing setup failed（需要 ip 命令）");
    // 改进 18：登记撤销命令，优雅停机时逆序清理（先清路由表再删规则）
    cleanup_cmds_.push_back("ip route flush table " + std::to_string(kExitTable));
    cleanup_cmds_.push_back("ip rule del not to " + cidr + " lookup " +
                            std::to_string(kExitTable) + " priority 200");
    cleanup_cmds_.push_back("ip rule del fwmark 0x70 priority 100");
    // 回程包从 TUN 进来，主表没有到外网的反向路由，rp_filter 需要宽松模式（best effort）
    const char* kRp = "/proc/sys/net/ipv4/conf/all/rp_filter";
    {
        std::ofstream out(kRp, std::ios::trunc);
        out << "2";
    }
    std::ifstream in(kRp);
    std::string v;
    in >> v;
    if (v != "2")
        log(LogLevel::Warn, "cannot set rp_filter=2（容器请用 --sysctl net.ipv4.conf.all.rp_filter=2）");
    log(LogLevel::Info, "use-exit: policy routing ready (table %d default dev %s)", kExitTable,
        cfg_.tun_name.c_str());
    // 改进 16：v6 池存在时补 v6 策略路由（结构同 v4）。best effort——失败只告警，不影响 v4
    if (pool6_set_) {
        std::string cidr6 = ip6_to_string(pool6_net_) + "/" + std::to_string(pool6_prefix_len_);
        std::string cmd6a = "ip -6 rule add fwmark 0x70 priority 100 2>/dev/null";
        std::string cmd6b = "ip -6 rule add not to " + cidr6 + " lookup " +
                            std::to_string(kExitTable) + " priority 200 2>/dev/null";
        std::string cmd6c = "ip -6 route replace default dev " + cfg_.tun_name + " table " +
                            std::to_string(kExitTable);
        if (std::system(cmd6a.c_str()) != 0 || std::system(cmd6b.c_str()) != 0 ||
            std::system(cmd6c.c_str()) != 0)
            log(LogLevel::Warn, "use-exit: v6 policy routing setup failed，v6 出访不可用");
        else {
            log(LogLevel::Info, "use-exit: v6 policy routing ready (table %d)", kExitTable);
            // 改进 18：v6 策略路由同样登记撤销
            cleanup_cmds_.push_back("ip -6 route flush table " + std::to_string(kExitTable));
            cleanup_cmds_.push_back("ip -6 rule del not to " + cidr6 + " lookup " +
                                    std::to_string(kExitTable) + " priority 200");
            cleanup_cmds_.push_back("ip -6 rule del fwmark 0x70 priority 100");
        }
    }
}

// 改进 10：出口连通性自测。周期性非阻塞 TCP connect 到 --exit-probe:53（选 TCP 而非 ICMP：
// 不依赖 raw socket/CAP_NET_RAW；公共 DNS 均开 TCP/53）。connect 成功或对端 RST
// （ECONNREFUSED）都证明到目标的双向 IP 连通；超时/无路由等算失败。
// 连续 kExitProbeMaxFail 次失败 => 停止宣告出口（advertise_routes 改发 kMaxHops 主动撤回），
// 恢复成功后立即重新宣告。由 1s 路由 tick 驱动（poll 0 超时，不阻塞事件循环）。
void Edge::exit_probe_tick() {
    auto now = std::chrono::steady_clock::now();
    // 一次探测结束：更新连续失败计数与宣告状态，状态切换时触发路由通告
    auto finish = [this, now](bool ok) {
        if (exit_probe_fd_ >= 0) {
            close(exit_probe_fd_);
            exit_probe_fd_ = -1;
        }
        last_exit_probe_ = now;
        if (ok) {
            exit_probe_fails_ = 0;
            if (!exit_self_ok_) {
                exit_self_ok_ = true;
                routes_dirty_ = true;  // 立即重新宣告出口
                log(LogLevel::Info, "exit probe %s ok, advertising exit capability",
                    ip_to_string(exit_probe_ip_).c_str());
            }
        } else {
            exit_probe_fails_++;
            log(LogLevel::Warn, "exit probe %s failed (%d/%d)",
                ip_to_string(exit_probe_ip_).c_str(), exit_probe_fails_, kExitProbeMaxFail);
            if (exit_self_ok_ && exit_probe_fails_ >= kExitProbeMaxFail) {
                exit_self_ok_ = false;
                routes_dirty_ = true;  // 立即触发通告，向全网撤回出口
                log(LogLevel::Warn, "exit probe failed x%d, withdrawing exit advertisement",
                    kExitProbeMaxFail);
            }
        }
    };
    if (exit_probe_fd_ >= 0) {
        // 探测在途：检查是否完成/超时
        pollfd pfd{};
        pfd.fd = exit_probe_fd_;
        pfd.events = POLLOUT;
        if (poll(&pfd, 1, 0) > 0) {
            int err = 0;
            socklen_t elen = sizeof(err);
            if (getsockopt(exit_probe_fd_, SOL_SOCKET, SO_ERROR, &err, &elen) == 0)
                finish(err == 0 || err == ECONNREFUSED);
            else
                finish(false);
        } else if (now - exit_probe_started_ > kExitProbeTimeout) {
            finish(false);
        }
        return;
    }
    if (now - last_exit_probe_ < kExitProbeInterval) return;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        log(LogLevel::Warn, "exit probe: socket failed: %s", std::strerror(errno));
        last_exit_probe_ = now;
        return;
    }
    // 与 use-exit 策略路由配套：探测包打 SO_MARK 留在主表，防回环进隧道
    int mark = static_cast<int>(kSelfFwmark);
    setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));  // best effort
    auto to_ss = make_addr(exit_probe_ip_, kExitProbePort);  // v4 探测目标
    const auto& to = *reinterpret_cast<const sockaddr_in*>(&to_ss);
    exit_probe_fd_ = fd;
    if (connect(fd, reinterpret_cast<const sockaddr*>(&to), sizeof(to)) == 0) {
        finish(true);  // 立即连通（本网等）
        return;
    }
    if (errno != EINPROGRESS) {
        int err = errno;  // 同步失败（如 ENETUNREACH）；RST 拒绝也证明连通
        finish(err == ECONNREFUSED);
        return;
    }
    exit_probe_started_ = now;  // EINPROGRESS：后续 tick 检查
}

bool Edge::has_path_to(const NodeId& id) const {
    const Peer* p = peers_.find_by_id(id);
    // 数据面口径：Direct/Relayed peer（中继兜底）都算可达；路由平面通告另走
    // routing_plane_peer（Direct 限定，见 peer.h）
    if (p != nullptr && (p->path.state == PathState::Direct ||
                         p->path.state == PathState::Relayed))
        return true;
    return routes_.find(id) != nullptr;
}

// 改进 23：子网路由的严格路径判定（Relayed 不算，见头文件注释）
bool Edge::has_real_path_to(const NodeId& id) const {
    const Peer* p = peers_.find_by_id(id);
    if (p != nullptr && p->path.state == PathState::Direct) return true;
    return routes_.find(id) != nullptr;
}

void Edge::select_exit() {
    if (!cfg_.use_exit) return;
    auto now = std::chrono::steady_clock::now();
    NodeId zero{};

    // 手动覆盖：--exit-via <vip>
    if (exit_via_vip_ != 0) {
        const Peer* p = peers_.find_by_vip(exit_via_vip_);
        NodeId want = p != nullptr ? p->id : zero;
        if (want != zero && want != exit_selected_) {
            exit_selected_ = want;
            log(LogLevel::Info, "exit node: %s vip=%s (manual)", node_id_hex(want).c_str(),
                ip_to_string(exit_via_vip_).c_str());
        }
        return;
    }

    // 候选路径过期（改进 11：各通告者记录分别过期；全部过期候选消失并传播撤回）
    for (auto it = exit_cands_.begin(); it != exit_cands_.end();) {
        it->second.paths.expire(kRouteExpire);
        if (it->second.paths.empty()) {
            log(LogLevel::Info, "exit candidate %s expired", node_id_hex(it->first).c_str());
            poisoned_exits_[it->first] = now + kPoisonHold;  // 撤回继续传播（触发更新）
            routes_dirty_ = true;
            it = exit_cands_.erase(it);
        } else {
            ++it;
        }
    }
    // 当前出口仍有效则不切换（故障才切次优，恢复不主动切回）
    if (exit_selected_ != zero && exit_cands_.count(exit_selected_) > 0 &&
        has_path_to(exit_selected_))
        return;
    // 跳数最少优先；同跳数比 RTT（无 RTT 的排后）；再按 node_id 保证确定性。
    // 比较逻辑抽为纯函数（routing.cpp::select_best_exit，改进 14，单测覆盖）
    std::map<NodeId, ExitScore> cands;
    for (const auto& [xid, c] : exit_cands_) {
        // 改进 11：跳数取该 origin 各通告者记录的最优值
        cands[xid] = ExitScore{c.paths.best_hops(), c.rtt_ms, c.rtt_valid, has_path_to(xid)};
    }
    NodeId best = select_best_exit(cands);
    if (best != exit_selected_) {
        exit_selected_ = best;
        if (best == zero) {
            log(LogLevel::Info, "exit node: (none available)");
        } else {
            const auto& bc = exit_cands_.at(best);
            log(LogLevel::Info, "exit node: %s (hops=%d%s)", node_id_hex(best).c_str(),
                bc.paths.best_hops(), bc.rtt_valid ? "" : ", rtt unknown");
        }
    }
}

void Edge::send_echo_probes() {
    if (!cfg_.use_exit) return;
    auto now = std::chrono::steady_clock::now();
    if (now - last_echo_ < kEchoInterval) return;
    last_echo_ = now;
    for (auto it = exit_cands_.begin(); it != exit_cands_.end();) {
        auto& c = it->second;
        // 上一轮探测未应答 => 记一次失败；连续 kExitMaxFail 次判死移除（M7 快速切换）
        if (c.outstanding != 0 && ++c.fail_count >= kExitMaxFail) {
            log(LogLevel::Info, "exit candidate %s lost (probe timeout x%d)",
                node_id_hex(it->first).c_str(), kExitMaxFail);
            // 批次 6：判死即立防复活墓碑——否则邻居的周期通告在路由过期前会立刻把
            // 死出口学回来，选择滞后检查又把本端粘回死出口整一轮探测周期
            echo_dead_exits_[it->first] = now + kRouteExpire;
            it = exit_cands_.erase(it);
            continue;
        }
        // 改进 20：ECHO 需双方 E2E 会话密钥做 HMAC 认证。无会话的候选先握手再探测——
        // 本轮不参与 RTT 比较（跳数兜底），会话建好后的下一轮开始探测
        Peer* p = peers_.find_by_id(it->first);
        if (p == nullptr) {  // 不在 peer 表：无法认证也无法握手，跳过（不计失败）
            ++it;
            continue;
        }
        if (p->session.state != SessionState::Established) {
            maybe_initiate_handshake(*p);
            ++it;
            continue;
        }
        uint64_t cookie = ++echo_cookie_;
        echo_pending_[cookie] = now;
        c.outstanding = cookie;
        auto pl = build_echo_payload(p->session.tx_key, identity_.id, it->first, cookie,
                                     /*reply=*/false);
        Header h;
        h.type = kMsgEcho;
        h.dst = it->first;
        h.src = identity_.id;
        auto pkt = encode_packet(h, pl);
        route_send(it->first, pkt.data(), pkt.size(), false);
        ++it;
    }
    // 清理超时未应答的 pending（上限 60s）
    for (auto it = echo_pending_.begin(); it != echo_pending_.end();) {
        if (now - it->second > kRouteExpire)
            it = echo_pending_.erase(it);
        else
            ++it;
    }
}

void Edge::handle_echo(const Header& h, const uint8_t* payload, size_t len) {
    // 改进 20：ECHO 用与探测方的 E2E 会话密钥（rx 方向）校验 HMAC 后才应答——
    // 密钥是端到端的，ECHO 经多跳/中继转发不影响认证；验不过（伪造/篡改）直接丢
    Peer* peer = peers_.find_by_id(h.src);
    if (peer == nullptr) return;
    if (peer->session.state != SessionState::Established) {
        // 探测方多半正在建会话；本端也发起握手（冲突由 node_id 大小消解），加速下一轮探测
        maybe_initiate_handshake(*peer);
        return;
    }
    uint64_t cookie = 0;
    if (!verify_echo_payload(payload, len, peer->session.rx_key, /*prober=*/h.src,
                             /*exit_node=*/identity_.id, /*reply=*/false, cookie)) {
        uint64_t suppressed = 0;
        if (echo_auth_throttle_.allow(suppressed))
            log(LogLevel::Warn, "unauthenticated ECHO from %s, dropped (+%llu suppressed)",
                node_id_hex(h.src).c_str(), (unsigned long long)suppressed);
        return;
    }
    // 用本端 tx 方向密钥签 ECHO_REPLY（探测方以其 rx 密钥校验）
    auto pl = build_echo_payload(peer->session.tx_key, h.src, identity_.id, cookie,
                                 /*reply=*/true);
    Header rh;
    rh.type = kMsgEchoReply;
    rh.dst = h.src;
    rh.src = identity_.id;
    auto pkt = encode_packet(rh, pl);
    route_send(h.src, pkt.data(), pkt.size(), false);
}

void Edge::handle_echo_reply(const Header& h, const uint8_t* payload, size_t len) {
    // 改进 20：先按出口节点的 E2E 会话密钥（rx 方向）验 HMAC，伪造/篡改的 REPLY 不再能
    // 操纵出口选择（RTT 与存活判定都以验通过的应答为准）
    Peer* peer = peers_.find_by_id(h.src);
    if (peer == nullptr || peer->session.state != SessionState::Established) return;
    uint64_t cookie = 0;
    if (!verify_echo_payload(payload, len, peer->session.rx_key, /*prober=*/identity_.id,
                             /*exit_node=*/h.src, /*reply=*/true, cookie)) {
        uint64_t suppressed = 0;
        if (echo_auth_throttle_.allow(suppressed))
            log(LogLevel::Warn, "unauthenticated ECHO_REPLY from %s, dropped (+%llu suppressed)",
                node_id_hex(h.src).c_str(), (unsigned long long)suppressed);
        return;
    }
    auto it = echo_pending_.find(cookie);
    if (it == echo_pending_.end()) return;
    auto now = std::chrono::steady_clock::now();
    float rtt = std::chrono::duration<float, std::milli>(now - it->second).count();
    echo_pending_.erase(it);
    auto c = exit_cands_.find(h.src);
    if (c != exit_cands_.end()) {
        c->second.rtt_ms = rtt;
        c->second.rtt_valid = true;
        c->second.fail_count = 0;   // 应答即存活
        c->second.outstanding = 0;
    }
    // 改进 23：网段 origin 的存活探测同样以验通过的应答为准
    auto sp = subnet_probes_.find(h.src);
    if (sp != subnet_probes_.end()) {
        sp->second.fail_count = 0;
        sp->second.outstanding = 0;
    }
}

// 改进 23：网段 origin 的 ECHO 存活探测（与出口探测同机制，改进 20 的 HMAC 认证）。
// 对簿中全部已知 origin 周期探测；无会话的先握手（本轮不计失败）；连续 kExitMaxFail 次
// 未应答判死。判死是必须的：peer 表 Relayed 状态无存活性，死 origin 会被当成一跳可达
// 继续通告，其网段宣告在各节点的路由簿间互相刷新、永不消失（幻影路径）
void Edge::send_subnet_probes() {
    auto now = std::chrono::steady_clock::now();
    if (now - last_subnet_echo_ < kEchoInterval) return;
    last_subnet_echo_ = now;
    // 簿中全部已知 origin（无论当前是否被选中——幻影路径下的 origin 也要探测判死）
    std::set<NodeId> origins;
    for (const auto& [sk, ob] : subnet_routes_.all()) {
        (void)sk;
        for (const auto& [origin, book] : ob) {
            (void)book;
            origins.insert(origin);
        }
    }
    for (const auto& origin : origins) {
        auto& pr = subnet_probes_[origin];
        // 上一轮探测未应答 => 记一次失败；连续失败判死（删宣告 + 毒化传播）
        if (pr.outstanding != 0 && ++pr.fail_count >= kExitMaxFail) {
            subnet_origin_dead(origin);
            continue;
        }
        Peer* p = peers_.find_by_id(origin);
        if (p == nullptr) continue;  // 不在 peer 表：无法认证也无法握手，跳过（不计失败）
        if (p->session.state != SessionState::Established) {
            maybe_initiate_handshake(*p);  // 先建会话，本轮不探测（不计失败）
            continue;
        }
        uint64_t cookie = ++echo_cookie_;
        echo_pending_[cookie] = now;
        pr.outstanding = cookie;
        auto pl = build_echo_payload(p->session.tx_key, identity_.id, origin, cookie,
                                     /*reply=*/false);
        Header h;
        h.type = kMsgEcho;
        h.dst = origin;
        h.src = identity_.id;
        auto pkt = encode_packet(h, pl);
        route_send(origin, pkt.data(), pkt.size(), false);
    }
    // 清理已不在簿中的 origin 的探测状态
    for (auto it = subnet_probes_.begin(); it != subnet_probes_.end();) {
        if (origins.count(it->first) == 0)
            it = subnet_probes_.erase(it);
        else
            ++it;
    }
}

// origin 判死：删除其在全部网段下的宣告记录并逐个毒化传播（触发更新），重选最优
void Edge::subnet_origin_dead(const NodeId& origin) {
    log(LogLevel::Info, "subnet origin %s lost (probe timeout x%d), withdrawing its routes",
        node_id_hex(origin).c_str(), kExitMaxFail);
    std::vector<SubnetKey> affected;
    subnet_routes_.remove_origin(origin, &affected);
    auto now = std::chrono::steady_clock::now();
    for (const auto& sk : affected) poisoned_subnets_[{sk, origin}] = now + kPoisonHold;
    subnet_probes_.erase(origin);
    if (!affected.empty()) {
        routes_dirty_ = true;
        refresh_subnet_routes();
    }
}

void Edge::on_tun() {
    uint8_t buf[2048];
    for (;;) {
        ssize_t n = read(tun_fd_, buf, sizeof(buf));
        if (n <= 0) break;  // EAGAIN
        if (n < 20) continue;
        st_tun_rx_pkts_++;  // 改进 17 统计
        int ver = buf[0] >> 4;

        Peer* peer = nullptr;
        if (ver == 4) {
            // 目的虚拟 IP（IPv4 头部偏移 16）
            uint32_t dst_vip = (static_cast<uint32_t>(buf[16]) << 24) |
                               (static_cast<uint32_t>(buf[17]) << 16) |
                               (static_cast<uint32_t>(buf[18]) << 8) | buf[19];
            if (dst_vip == my_vip_) continue;

            peer = peers_.find_by_vip(dst_vip);
            if (peer == nullptr) {
                // 目的在 VPN 网段内（supernode 下发的地址池，改进 12）：未知地址向 supernode 查询
                if (in_vpn_net(dst_vip)) {
                    query_peer(dst_vip);
                    continue;
                }
                // 改进 23 子网路由：目的落在学到的宣告网段 => 发给该网段的最优 origin
                // （比出口默认路由更具体，优先匹配；之后复用既有选路：Direct > 多跳 > 中继）
                SubnetKey sk;
                if (subnet_routes_.match_v4(dst_vip, sk)) {
                    auto bit = subnet_best_.find(sk);
                    if (bit != subnet_best_.end()) peer = peers_.find_by_id(bit->second);
                }
                // 外网流量：走出口节点（M6）
                if (peer == nullptr && cfg_.use_exit && exit_selected_ != NodeId{})
                    peer = peers_.find_by_id(exit_selected_);
                if (peer == nullptr) {
                    auto now = std::chrono::steady_clock::now();
                    if (now - last_noexit_log_ > std::chrono::seconds(5)) {
                        last_noexit_log_ = now;
                        log(LogLevel::Warn, "no exit node for %s, dropped",
                            ip_to_string(dst_vip).c_str());
                    }
                    continue;
                }
            }
        } else if (ver == 6) {
            // 改进 16：v6 overlay。v6 虚拟地址 = 池前缀 | v4 vip 低 32 位（确定性派生），
            // 按低 32 位反查 peer 的 v4 vip 即得路由目标
            if (n < 40 || !pool6_set_) continue;
            std::array<uint8_t, 16> dst6{};
            std::memcpy(dst6.data(), buf + 24, 16);  // IPv6 头部目的地址偏移 24
            if (dst6 == my_vip6_) continue;
            if (in_pool6(dst6)) {
                uint32_t vip4 = vip4_from_vip6(dst6);
                peer = peers_.find_by_vip(vip4);
                if (peer == nullptr) {
                    query_peer(vip4);  // 未知 v6 虚拟地址按内嵌的 v4 vip 向 supernode 查询
                    continue;
                }
            } else {
                // 改进 23：v6 宣告网段同样最长前缀匹配（优先于出口默认路由）
                SubnetKey sk;
                if (subnet_routes_.match_v6(dst6, sk)) {
                    auto bit = subnet_best_.find(sk);
                    if (bit != subnet_best_.end()) peer = peers_.find_by_id(bit->second);
                }
                // v6 外网流量：走出口节点（NAT66 出访）
                if (peer == nullptr && cfg_.use_exit && exit_selected_ != NodeId{})
                    peer = peers_.find_by_id(exit_selected_);
                if (peer == nullptr) {
                    auto now = std::chrono::steady_clock::now();
                    if (now - last_noexit_log_ > std::chrono::seconds(5)) {
                        last_noexit_log_ = now;
                        log(LogLevel::Warn, "no exit node for [%s], dropped",
                            ip6_to_string(dst6).c_str());
                    }
                    continue;
                }
            }
        } else {
            continue;  // 非 IPv4/IPv6 包忽略
        }

        if (peer->path.state == PathState::Idle) start_punch(*peer);  // 有流量才开始打洞

        if (peer->session.state != SessionState::Established) {
            maybe_initiate_handshake(*peer);
            continue;  // M2 简化：握手期间数据包丢弃，不缓存
        }

        auto& sess = peer->session;
        uint64_t counter = ++sess.tx_counter;
        Header h;
        h.type = kMsgData;
        h.dst = peer->id;
        h.src = identity_.id;
        // 外层头部作为 AAD；TTL 会被中继递减（可变字段），AAD 中置 0
        auto hdr = encode_packet(h, {});
        hdr[kHeaderTtlOffset] = 0;
        auto payload = build_data_payload(sess.tx_key, sess.session_index, counter, hdr.data(),
                                          hdr.size(), buf, static_cast<size_t>(n));
        auto pkt = encode_packet(h, payload);
        route_send(peer->id, pkt.data(), pkt.size(), true);  // Punching 中 DATA 丢弃
    }
    flush_udp_tx();  // 本轮 TUN 榨干产生的全部发送一次刷出
}

// 发送攒批队列刷出（改进 15）：一个事件/定时器处理周期结束时调用
void Edge::flush_udp_tx() {
    if (udp_tx_.empty()) return;
    size_t n = udp_tx_.size();
    size_t bytes = udp_tx_.pending_bytes();
    size_t failed = udp_tx_.flush(udp_fd_);
    // 改进 17 统计：失败批被整批丢弃，字节数无法精确到包，只在全部成功时计字节
    st_udp_tx_pkts_ += n - failed;
    if (failed == 0) st_udp_tx_bytes_ += bytes;
    if (failed > 0)
        log(LogLevel::Warn, "udp send: %zu packet(s) dropped (socket send buffer full?)", failed);
}

void Edge::on_udp() {
    // 批量收取（改进 15）：一次 recvmmsg 最多 kUdpBatchMax 个包；队列有剩余时
    // level-trigger 的 epoll 会再次唤醒，与原"循环 recvfrom 到 EAGAIN"等价
    size_t pkts = udp_rx_.recv(udp_fd_);
    st_udp_rx_pkts_ += pkts;  // 改进 17 统计
    for (size_t i = 0; i < pkts; i++) {
        st_udp_rx_bytes_ += udp_rx_.len(i);
        handle_udp_packet(udp_rx_.data(i), udp_rx_.len(i), udp_rx_.from(i));
    }
    flush_udp_tx();  // 本批收包产生的全部发送一次刷出
}

// 单报文分发（on_udp 主 socket / on_sym_udp 临时与专用 socket 共用，改进 25）
void Edge::handle_udp_packet(uint8_t* buf, size_t n, const sockaddr_storage& from) {
    Header h;
    if (!decode_header(buf, n, h)) return;
    const uint8_t* payload = buf + kHeaderLen;
    size_t plen = n - kHeaderLen;

    // dst 不是本节点：转发（M5 多跳）；全零是发给 supernode 的控制消息，edge 不处理
    if (h.dst != identity_.id) {
        NodeId zero{};
        if (h.dst != zero) forward_packet(buf, n, h);
        return;
    }

    if (h.type == kMsgRegisterAck) {
        handle_register_ack(h, payload, plen, from);
    } else if (h.type == kMsgPeerInfo) {
        handle_peer_info(h, payload, plen, from);
    } else if (h.type == kMsgRouteUpdate) {
        handle_route_update(h, payload, plen, from);
    } else if (h.type == kMsgEcho) {
        handle_echo(h, payload, plen);
    } else if (h.type == kMsgEchoReply) {
        handle_echo_reply(h, payload, plen);
    } else if (h.type == kMsgHandshakeInit) {
        handle_handshake_init(h, payload, plen, from);
    } else if (h.type == kMsgHandshakeResp) {
        handle_handshake_resp(h, payload, plen, from);
    } else if (h.type == kMsgPunch) {
        handle_punch(h, from);
    } else if (h.type == kMsgData) {
        handle_data(h, buf, payload, plen, from);
    }
    // 其余类型不认识，忽略
}

// ---------- 状态查询快照（改进 17） ----------

namespace {
const char* path_state_str(PathState s) {
    switch (s) {
        case PathState::Idle: return "idle";
        case PathState::Punching: return "punching";
        case PathState::Direct: return "direct";
        case PathState::Relayed: return "relayed";
    }
    return "?";
}

const char* session_state_str(SessionState s) {
    switch (s) {
        case SessionState::None: return "none";
        case SessionState::Handshaking: return "handshaking";
        case SessionState::Established: return "established";
    }
    return "?";
}

// steady_clock 时间点距今的秒数；零点（从未发生）返回 -1
long long age_s(std::chrono::steady_clock::time_point t,
                std::chrono::steady_clock::time_point now) {
    if (t == std::chrono::steady_clock::time_point{}) return -1;
    return std::chrono::duration_cast<std::chrono::seconds>(now - t).count();
}
} // namespace

// 纯文本 kv 行快照：一行一项；列表项（supernode/peer）每行一个、行内空格分隔 kv。
// `peervpn status` 原样打印，脚本可直接 grep/awk
std::string Edge::build_status() const {
    std::string o;
    char num[256];
    auto now = std::chrono::steady_clock::now();
    o += "role=edge\n";
    if (!cfg_.name.empty()) o += "name=" + cfg_.name + "\n";
    o += "node_id=" + node_id_hex(identity_.id) + "\n";
    o += std::string("vip=") + (my_vip_ != 0 ? ip_to_string(my_vip_) : "(none)") + "\n";
    if (pool6_set_) o += "vip6=" + ip6_to_string(my_vip6_) + "\n";
    // 本机 UDP 绑定端口（NAT 映射前的真实源端口；运维/测试定位映射关系用，如 m8 DNAT 端口发现）
    {
        sockaddr_storage bound{};
        socklen_t blen = sizeof(bound);
        if (getsockname(udp_fd_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
            std::snprintf(num, sizeof(num), "udp_port=%u\n", addr_port(bound));
            o += num;
        }
    }
    if (vip_configured_)
        o += "vpn_net=" + ip_to_string(pool_net_) + "/" + std::to_string(pool_prefix_) + "\n";
    std::snprintf(num, sizeof(num), "uptime_s=%lld\n", age_s(started_, now));
    o += num;
    // supernode 连接状态（last_ack_age_s=-1 表示从未收到 ACK）
    for (size_t i = 0; i < sn_addrs_.size(); i++) {
        std::snprintf(num, sizeof(num), " last_ack_age_s=%lld active=%d\n",
                      age_s(sn_ack_[i], now), i == sn_cur_ ? 1 : 0);
        o += "supernode addr=" + addr_to_string(sn_addrs_[i]) + num;
    }
    // peer 列表：路径状态 / 会话 / 出口 RTT（仅出口候选有）
    for (const auto& p : peers_.list()) {
        o += "peer node_id=" + node_id_hex(p.id) + " vip=" + ip_to_string(p.vip);
        o += std::string(" path=") + path_state_str(p.path.state);
        o += " addr=" + addr_to_string(p.addr);
        o += std::string(" session=") + session_state_str(p.session.state);
        if (p.session.state == SessionState::Established) {
            std::snprintf(num, sizeof(num), " session_age_s=%lld",
                          age_s(p.session.established_at, now));
            o += num;
        }
        auto ec = exit_cands_.find(p.id);
        if (ec != exit_cands_.end() && ec->second.rtt_valid) {
            std::snprintf(num, sizeof(num), " rtt_ms=%.1f", static_cast<double>(ec->second.rtt_ms));
            o += num;
        }
        std::snprintf(num, sizeof(num), " seen_age_s=%lld\n", age_s(p.last_seen, now));
        o += num;
    }
    if (cfg_.use_exit) {
        NodeId zero{};
        o += std::string("exit_node=") +
             (exit_selected_ != zero ? node_id_hex(exit_selected_) : "(none)") + "\n";
    }
    if (cfg_.exit_node)
        o += std::string("exit_self_ok=") + (exit_self_ok_ ? "1" : "0") + "\n";
    // 改进 23：子网路由——本机宣告的网段 + 学到的网段路由（最优 origin 与跳数）
    for (const auto& sk : local_subnets_)
        o += "route_advertised=" + cidr_to_string(sk.is_v6, sk.net, sk.prefix) + "\n";
    for (const auto& [sk, best] : subnet_best_) {
        o += "subnet_route net=" + cidr_to_string(sk.is_v6, sk.net, sk.prefix);
        o += " via=" + node_id_hex(best);
        auto sit = subnet_routes_.all().find(sk);
        if (sit != subnet_routes_.all().end()) {
            auto oit = sit->second.find(best);
            if (oit != sit->second.end()) {
                std::snprintf(num, sizeof(num), " hops=%d", oit->second.best_hops());
                o += num;
            }
        }
        o += "\n";
    }
    std::snprintf(num, sizeof(num),
                  "counters udp_rx_pkts=%llu udp_rx_bytes=%llu udp_tx_pkts=%llu udp_tx_bytes=%llu"
                  " tun_rx_pkts=%llu tun_tx_pkts=%llu\n",
                  (unsigned long long)st_udp_rx_pkts_, (unsigned long long)st_udp_rx_bytes_,
                  (unsigned long long)st_udp_tx_pkts_, (unsigned long long)st_udp_tx_bytes_,
                  (unsigned long long)st_tun_rx_pkts_, (unsigned long long)st_tun_tx_pkts_);
    o += num;
    return o;
}

// ---------- 优雅停机（改进 18） ----------

// 逆序撤销本进程添加的系统配置（策略路由/表 100/MASQUERADE/NAT66，添加成功时已登记
// 对应的删除命令）。逐条 best effort：单条失败只告警，不中断其余清理。
// TUN 设备随 close 由内核回收（其上的段路由/派生 v6 地址一并消失），无需显式清理。
void Edge::run_cleanup() noexcept {
    for (auto it = cleanup_cmds_.rbegin(); it != cleanup_cmds_.rend(); ++it) {
        std::string cmd = *it + " 2>/dev/null";
        if (std::system(cmd.c_str()) != 0)
            log(LogLevel::Warn, "cleanup failed: %s", it->c_str());
        else
            log(LogLevel::Info, "cleanup: %s", it->c_str());
    }
    cleanup_cmds_.clear();
}

int Edge::run() {
    // 改进 18：运行中抛异常（如出口配置失败）也要把已登记的系统配置清理掉再退出
    try {
        return run_inner();
    } catch (...) {
        status_.stop();
        run_cleanup();
        throw;
    }
}

int Edge::run_inner() {
    identity_ = load_or_create_identity(cfg_.data_dir);
    // 多 supernode（M7）：可配多个，向全部注册（地址支持 v4/v6，改进 16）
    for (const auto& s : cfg_.supernodes) {
        sockaddr_storage a{};
        if (!parse_addr(s, a)) throw std::invalid_argument("invalid --supernode addr: " + s);
        sn_addrs_.push_back(a);
    }
    if (sn_addrs_.empty()) throw std::invalid_argument("edge requires --supernode");
    sn_ack_.assign(sn_addrs_.size(), std::chrono::steady_clock::time_point{});
    tofu_.emplace(cfg_.data_dir);  // supernode 公钥 TOFU 存储（改进 3）
    // 改进 21：预置 supernode 公钥指纹（--sn-fingerprint <addr>=<64hex>）。addr 必须与某个
    // --supernode 相同（按解析后的地址比较，等价写法不影响匹配）；配了指纹的 SN 不走
    // TOFU 首信——其 ACK 携带的公钥必须匹配指纹，否则拒绝信任并告警（见 check_sn_auth）
    for (const auto& f : cfg_.sn_fingerprints) {
        auto eq = f.rfind('=');
        sockaddr_storage fa{};
        Ed25519Pk fpk{};
        if (eq == std::string::npos || !parse_addr(f.substr(0, eq), fa) ||
            !pubkey_from_hex(f.substr(eq + 1), fpk))
            throw std::invalid_argument("invalid --sn-fingerprint (expect <addr>=<64hex>): " + f);
        bool matched = false;
        for (const auto& sn : sn_addrs_) {
            if (addr_equal(sn, fa)) {
                tofu_->pin(addr_to_string(sn), fpk);
                matched = true;
            }
        }
        if (!matched)
            throw std::invalid_argument("--sn-fingerprint matches no --supernode addr: " + f);
    }
    started_ = std::chrono::steady_clock::now();
    if (!cfg_.exit_via.empty() && !ip_from_string(cfg_.exit_via, exit_via_vip_))
        throw std::invalid_argument("invalid --exit-via vip: " + cfg_.exit_via);
    if (!ip_from_string(cfg_.exit_probe, exit_probe_ip_))
        throw std::invalid_argument("invalid --exit-probe ip: " + cfg_.exit_probe);
    // 改进 23：--route 宣告的内网网段（cidr 解析 + 前缀校验，启动期快速报错）
    for (const auto& s : cfg_.routes) {
        SubnetKey sk;
        if (!cidr_from_string(s, sk.is_v6, sk.net, sk.prefix))
            throw std::invalid_argument("invalid --route cidr (expect <ip>/<prefix>): " + s);
        if (sk.prefix == 0)
            throw std::invalid_argument("--route /0 is meaningless (use --exit-node): " + s);
        bool dup = false;
        for (const auto& e : local_subnets_)
            if (e == sk) dup = true;
        if (!dup) local_subnets_.push_back(sk);
    }
    // 改进 24：ACL（配置文件 [acl] 节）。规则合法性在配置加载时已校验，这里组装匹配表；
    // 显式配置了 [acl] 而未写 default 时缺省 deny（白名单语义），未配 [acl] 全放行
    if (cfg_.acl_configured) {
        acl_.configured = true;
        acl_.default_accept = cfg_.acl_default == "accept";  // 空（缺省）=> deny
        for (const auto& r : cfg_.acl_rules) {
            AclRule rule;
            if (!acl_parse_rule(r, rule))
                throw std::invalid_argument("invalid acl rule (expect src -> dst[:port]): " + r);
            acl_.rules.push_back(rule);
        }
        log(LogLevel::Info, "acl: %zu allow rule(s), default %s", acl_.rules.size(),
            acl_.default_accept ? "accept" : "deny");
    }

    tun_fd_ = tun_open(cfg_.tun_name);
    // edge 的 UDP 端口无需固定：supernode 按 REGISTER 来源地址记录并下发给其他 peer
    udp_fd_ = udp_socket_bind(make_addr(0, 0));
    // 与 use-exit 策略路由配套：自身 UDP 打 SO_MARK 留在主表，防回环进隧道
    int mark = static_cast<int>(kSelfFwmark);
    if (setsockopt(udp_fd_, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0)
        log(LogLevel::Warn, "SO_MARK failed: %s（--use-exit 时自身流量会回环进隧道）",
            std::strerror(errno));

    std::string sns;
    for (const auto& a : sn_addrs_) sns += (sns.empty() ? "" : ",") + addr_to_string(a);
    log(LogLevel::Info, "edge %sstarting: node_id=%s tun=%s supernodes=%s%s%s%s",
        cfg_.name.empty() ? "" : ("'" + cfg_.name + "' ").c_str(),
        node_id_hex(identity_.id).c_str(), cfg_.tun_name.c_str(), sns.c_str(),
        cfg_.relay_only ? " relay-only" : "", cfg_.psk.has_value() ? " psk" : "",
        cfg_.symmetric_spray ? "" : " no-sym-spray");

    loop_.add_fd(tun_fd_, [this] { on_tun(); });
    loop_.add_fd(udp_fd_, [this] { on_udp(); });
    // 定时器处理周期内产生的发送同样攒批，周期结束统一刷出（改进 15）
    loop_.add_timer(kRegisterInterval, [this] { send_register(); flush_udp_tx(); });
    loop_.add_timer(kPunchTick, [this] { on_punch_tick(); flush_udp_tx(); });
    loop_.add_timer(kRouteTick, [this] { on_route_tick(); flush_udp_tx(); });
    loop_.add_timer(kRoamingCheck, [this] { check_roaming(); flush_udp_tx(); });  // 改进 7：漫游主动检测
    // 改进 17：状态查询 IPC。默认 <data-dir>/peervpn.sock，--status-socket 覆盖，"off" 关闭；
    // 启动失败（如目录不可写）只告警不影响主流程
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
    last_local_addrs_ = enum_local_addrs();  // 改进 7：漫游检测基线快照
    send_register();  // 首次立即注册
    flush_udp_tx();
    loop_.run();

    // 改进 18：优雅停机（SIGINT/SIGTERM 后事件循环退出走到这里）——
    // 删 status socket 文件、撤销已登记的系统配置（策略路由/MASQUERADE）、关 fd
    log(LogLevel::Info, "shutting down");
    status_.stop();
    run_cleanup();
    if (exit_probe_fd_ >= 0) close(exit_probe_fd_);
    for (auto& [fd, s] : sym_socks_) {  // 改进 25：临时/专用 socket 全部关闭
        (void)s;
        close(fd);
    }
    sym_socks_.clear();
    close(tun_fd_);
    close(udp_fd_);
    return 0;
}

} // namespace pvpn
