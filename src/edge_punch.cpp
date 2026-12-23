#include "edge.h"

#include <cerrno>
#include <cstring>
#include <unistd.h>

namespace pvpn {

void Edge::start_punch(Peer& peer) {
    if (cfg_.relay_only) return;  // 强制中继，不打洞
    // Punching 不重置计时；Direct 不打扰（直连可用就没必要重打洞）
    if (peer.path.state == PathState::Punching || peer.path.state == PathState::Direct) return;
    peer.path.state = PathState::Punching;
    peer.path.punch_started = std::chrono::steady_clock::now();
    peer.path.spray_round = 0;  // 喷扫进度随新一轮打洞复位
    peer.path.last_spray = {};
    peer.path.sym_active = false;  // 多 socket 阶段状态一并复位（防御性）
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
    // Punching 中向全部候选地址并行发 PUNCH（同网段时局域网地址往往直接通）；
    // 任一地址收到合法响应即由 note_peer_packet 锁定为 peer.addr。其余状态只发已锁定地址。
    if (peer.path.state == PathState::Punching && !peer.cand_addrs.empty()) {
        for (const auto& a : peer.cand_addrs) udp_tx_.push(pkt.data(), pkt.size(), a);
    } else {
        peer_xmit(peer, pkt.data(), pkt.size());  // Direct/keepalive：有专用 socket 经它发
    }
    auto now = std::chrono::steady_clock::now();
    peer.path.last_punch = now;
    peer.path.last_tx = now;
}

// 端口预测喷扫。restricted-cone/对称型 NAT 可能把对端的出向映射端口改判成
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

// 向 peer 当前锁定地址发包：该 peer 有专用 socket（多 socket 喷扫命中保留）时必须经它
// 直发——对称 NAT 的出向映射绑定在该 socket 上，换主 socket 发会拿到不同的映射端口，
// 对端过滤不允许即丢包；无专用 socket 走主 socket 攒批队列（热路径批量优化不变）。
// 专用通道是打洞失败的冷门兜底路径，逐包 sendto 的开销可接受
void Edge::peer_xmit(Peer& peer, const uint8_t* data, size_t len, bool borrow) {
    if (peer.path.ded_fd >= 0) {
        if (udp_send(peer.path.ded_fd, data, len, peer.addr) >= 0) {
            st_udp_tx_pkts_++;
            st_udp_tx_bytes_ += len;
        }
        return;
    }
    if (borrow) udp_tx_.borrow(data, len, peer.addr);
    else udp_tx_.push(data, len, peer.addr);
}

// 多 socket 阶段开启：开 kSymSockets 个临时 UDP socket（内核分配随机临时端口，经对称 NAT
// 后各占一个不可预测的映射端口），全部加入事件循环并立即向对端观察地址发首轮 PUNCH
// （抢早建立映射/conntrack，与喷扫并行的理由相同）。SO_MARK 与主 socket 一致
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
    drain_data();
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
    // 来源地址落在 VPN 网段内的"合法包"是经 overlay 绕回来的（如远端节点学到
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
    // 稳定直连的热路径不必逐包遍历所有节点及其候选地址。
    if (peer.path.state == PathState::Direct && addr_equal(peer.addr, from)) {
        peer.path.direct_verified = std::chrono::steady_clock::now();
        return;
    }
    // 漫游或初次连接时，区分真实来源与其他 peer 的转发地址。
    const Peer* fwd = peers_.find_by_addr(from);
    if (fwd != nullptr && fwd->id != peer.id) return;
    peers_.update_addr(peer, from);              // 以实测来源地址为准（NAT 映射地址）
    peer.path.direct_verified = std::chrono::steady_clock::now();
    if (peer.path.state != PathState::Direct) {
        peer.path.state = PathState::Direct;
        // 直连打通，多 socket 喷扫收尾——保留已认领的专用 socket（ded_fd，
        // 它就是本次打通用的通道），关闭其余临时 socket
        peer.path.sym_active = false;
        close_sym_sockets(peer.id, peer.path.ded_fd);
        poisoned_routes_.erase(peer.id);  // 重新一跳可达，停止毒化
        routes_dirty_ = true;  // 可达性变化，触发路由通告
        log(LogLevel::Info, "path to %s: direct (%s)", node_id_hex(peer.id).c_str(),
            addr_to_string(from).c_str());
    } else {
        // 已知 peer 从新地址发来合法包（验签/解密通过）=> 对端漫游，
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
        poisoned_routes_.erase(p.id);  // 经中继恢复数据面可达，停止毒化
        routes_dirty_ = true;          // 链路状态变化（Direct 路由平面退出），触发路由通告
        log(LogLevel::Info, "path to %s: relayed (punch timeout)", node_id_hex(p.id).c_str());
    };
    peers_.for_each([this, now, &to_relayed](Peer& p) {
        // 状态机决策是抽出的纯逻辑（peer.cpp::punch_tick，改进 14，单测覆盖）；
        // 这里只负责按迁移/动作做日志、毒化与实际收发。
        // 多 socket 升级仅对 v4 peer 启用（v6 无 NAT，喷扫无意义）
        auto act = punch_tick(p.path, now,
                              cfg_.symmetric_spray && !addr_is_v6(p.addr));
        switch (act.transition) {
            case PunchTransition::PunchTimeout:
                to_relayed(p);
                break;
            case PunchTransition::DirectTimeout:
                log(LogLevel::Info, "path to %s: direct timeout, re-punching",
                    node_id_hex(p.id).c_str());
                close_peer_socket(p);  // 专用 socket 随直连失效关闭
                // 新一轮打洞开始：清掉可能残留的宽限期临时 socket（旧映射多半已死）
                sym_close_after_.erase(p.id);
                close_sym_sockets(p.id, -1);
                poison_route(p.id);  // 一跳可达性失效，毒化传播（含触发通告）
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

} // namespace pvpn
