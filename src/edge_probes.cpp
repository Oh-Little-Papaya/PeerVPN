#include "edge.h"

#include <cerrno>
#include <cstring>
#include <poll.h>
#include <unistd.h>

namespace pvpn {

namespace {
constexpr auto kEchoInterval = std::chrono::seconds(5);       // 出口候选 RTT 探测周期
constexpr int kExitMaxFail = 3;         // ECHO 连续失败这么多次判出口死亡（M7 快速切换）
// 出口连通性自测参数（TCP connect 到 --exit-probe，不依赖 raw socket）
constexpr auto kExitProbeInterval = std::chrono::seconds(10);  // 自测周期
constexpr auto kExitProbeTimeout = std::chrono::seconds(3);    // 单次探测超时
constexpr int kExitProbeMaxFail = 2;      // 连续失败这么多次停止宣告出口
constexpr uint16_t kExitProbePort = 53;   // 探测端口（公共 DNS 均开 TCP/53）
} // namespace

// 出口连通性自测。周期性非阻塞 TCP connect 到 --exit-probe:53（选 TCP 而非 ICMP：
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

// 子网路由的严格路径判定（Relayed 不算，见头文件注释）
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

    // 候选路径过期（各通告者记录分别过期；全部过期候选消失并传播撤回）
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
        // 跳数取该 origin 各通告者记录的最优值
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

// 出口和子网路由器共用一次认证探测。每个节点最多保留一个待应答 cookie。
void Edge::send_echo_probes() {
    auto now = std::chrono::steady_clock::now();
    if (now - last_echo_ < kEchoInterval) return;
    last_echo_ = now;
    std::set<NodeId> targets;
    if (cfg_.use_exit)
        for (const auto& [id, candidate] : exit_cands_) targets.insert(id);
    for (const auto& [subnet, origins] : subnet_routes_.all())
        for (const auto& [id, paths] : origins) targets.insert(id);

    for (auto it = probes_.begin(); it != probes_.end();) {
        if (targets.count(it->first) == 0)
            it = probes_.erase(it);
        else
            ++it;
    }
    for (const auto& id : targets) {
        auto& probe = probes_[id];
        if (probe.cookie && ++probe.missed >= kExitMaxFail) {
            if (cfg_.use_exit && exit_cands_.erase(id)) {
                log(LogLevel::Info, "exit candidate %s lost (probe timeout x%d)",
                    node_id_hex(id).c_str(), kExitMaxFail);
                // 路由过期前忽略邻居仍在传播的失效出口。
                echo_dead_exits_[id] = now + kRouteExpire;
            }
            subnet_origin_dead(id);
            probes_.erase(id);
            continue;
        }
        Peer* p = peers_.find_by_id(id);
        if (!p) continue;
        if (p->session.state != SessionState::Established) {
            maybe_initiate_handshake(*p);
            continue;
        }
        probe.cookie = ++echo_cookie_;
        probe.sent = now;
        auto payload = build_echo_payload(p->session.tx_key, identity_.id, id, probe.cookie, false);
        Header h;
        h.type = kMsgEcho;
        h.dst = id;
        h.src = identity_.id;
        auto pkt = encode_packet(h, payload);
        route_send(id, pkt.data(), pkt.size(), false);
    }
}

void Edge::handle_echo(const Header& h, const uint8_t* payload, size_t len) {
    // ECHO 用与探测方的 E2E 会话密钥（rx 方向）校验 HMAC 后才应答——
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
    // 先按出口节点的 E2E 会话密钥（rx 方向）验 HMAC，伪造/篡改的 REPLY 不再能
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
    auto it = probes_.find(h.src);
    if (it == probes_.end() || !cookie || it->second.cookie != cookie) return;
    if (auto c = exit_cands_.find(h.src); c != exit_cands_.end()) {
        auto elapsed = std::chrono::steady_clock::now() - it->second.sent;
        c->second.rtt_ms = std::chrono::duration<float, std::milli>(elapsed).count();
        c->second.rtt_valid = true;
    }
    it->second = {};
}

void Edge::subnet_origin_dead(const NodeId& origin) {
    std::vector<SubnetKey> affected;
    subnet_routes_.remove_origin(origin, &affected);
    auto now = std::chrono::steady_clock::now();
    for (const auto& sk : affected) poisoned_subnets_[{sk, origin}] = now + kPoisonHold;
    if (!affected.empty()) {
        log(LogLevel::Info, "subnet origin %s lost (probe timeout x%d), withdrawing its routes",
            node_id_hex(origin).c_str(), kExitMaxFail);
        routes_dirty_ = true;
        refresh_subnet_routes();
    }
}

} // namespace pvpn
