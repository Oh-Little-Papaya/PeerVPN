#include "edge.h"

#include <algorithm>

namespace pvpn {

namespace {
constexpr auto kRouteAdvertise = std::chrono::seconds(15);    // 周期通告间隔
} // namespace

bool Edge::route_send(Peer& peer, const uint8_t* data, size_t len, bool is_data) {
    if (cfg_.relay_only) {
        if (is_data) udp_tx_.borrow(data, len, sn_addr());
        else udp_tx_.push(data, len, sn_addr());
        return true;
    }
    // 优先级 1：Direct 直连
    if (peer.path.state == PathState::Direct) {
        peer_xmit(peer, data, len, is_data);
        peer.path.last_tx = std::chrono::steady_clock::now();
        return true;
    }
    // 优先级 2：多跳路由（下一跳必须是一跳可达的 peer）
    const Route* r = routes_.find(peer.id);
    if (r != nullptr) {
        Peer* next = peers_.find_by_id(r->next_hop);
        if (next != nullptr && (next->path.state == PathState::Direct ||
                                next->path.state == PathState::Relayed)) {
            send_via_peer(*next, data, len, is_data);
            return true;
        }
    }
    // Punching：DATA 丢弃等打洞结果（控制消息照常走中继）
    if (peer.path.state == PathState::Punching && is_data) return false;
    // 优先级 3：supernode 中继
    if (is_data) udp_tx_.borrow(data, len, sn_addr());
    else udp_tx_.push(data, len, sn_addr());
    return true;
}

void Edge::send_via_peer(Peer& next, const uint8_t* data, size_t len, bool borrow) {
    if (!cfg_.relay_only && next.path.state == PathState::Direct) {
        peer_xmit(next, data, len, borrow);
        next.path.last_tx = std::chrono::steady_clock::now();
    } else {
        // 下一跳 Relayed：经 supernode 转给它（supernode 按其注册地址转发）
        if (borrow) udp_tx_.borrow(data, len, sn_addr());
        else udp_tx_.push(data, len, sn_addr());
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

void Edge::on_route_tick() {
    auto now = std::chrono::steady_clock::now();
    // 级联删除：下一跳退出路由平面（不再是 Direct 一跳）的路径记录全部删除
    // （最优消失时次优回填，该目的记录全部消失才判不可达并毒化传播）
    {
        std::set<NodeId> dead_nh;
        routes_.for_each_next_hop([&](const NodeId& nh) {
            const Peer* p = peers_.find_by_id(nh);
            if (!p || !routing_plane_peer(p->path.state)) dead_nh.insert(nh);
        });
        for (const auto& nh : dead_nh) {
            std::vector<NodeId> gone, changed;
            routes_.remove_via(nh, &gone, &changed);
            for (const auto& d : gone) {
                poison_route(d);  // 失效立即毒化传播（触发更新，不等 60s 过期）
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
    // 网段簿中级联删除——通告者退出路由平面（不再是 Direct 一跳）的记录全部删除，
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
    for (const auto& d : expired) poison_route(d);  // 过期同样毒化传播
    for (const auto& d : exp_changed) {
        const Route* nr = routes_.find(d);
        routes_dirty_ = true;  // 最优过期、次优回填，重新通告
        log(LogLevel::Info, "route to %s: best expired, backup via %s hops=%d",
            node_id_hex(d).c_str(),
            nr != nullptr ? node_id_hex(nr->next_hop).c_str() : "?",
            nr != nullptr ? nr->hops : 0);
    }

    auto prune = [now](auto& entries) {
        for (auto it = entries.begin(); it != entries.end();) {
            if (now >= it->second)
                it = entries.erase(it);
            else
                ++it;
        }
    };
    prune(poisoned_routes_);
    prune(poisoned_exits_);
    prune(echo_dead_exits_);
    prune(poisoned_subnets_);
    // 网段簿过期清理（origin 记录全空 => 传播撤回 + 重选最优）+ 撤回窗口清理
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
    }
    if (cfg_.exit_node) exit_probe_tick();  // 出口连通性自测
    select_exit();        // M6：出口自动选择（含候选过期）
    send_echo_probes();   // 出口与子网路由器的存活探测
    // 路径可达性可能随本 tick 的路由维护变化（影响 has_path(origin)），重选网段最优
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
    // 持有窗口内的失效目的（触发更新：随本次通告发不可达条目）
    std::set<NodeId> poisoned;
    for (const auto& [d, until] : poisoned_routes_) {
        if (until > now) poisoned.insert(d);
    }
    for (Peer* x : reachable) {
        // 毒化逆转：下一跳为 X 的路由以 kMaxHops（不可达）回告（替代水平分割省略）
        auto entries = route_build_advertisement(identity_.id, x->id, one_hop, routes_, poisoned);
        // 出口条目（M6）：自己是出口则宣告 {self, 0}；学到的出口条目继续传播
        std::vector<RouteEntry> exits;
        if (cfg_.exit_node) {
            // 连通性自测通过才宣告出口；未通过则以 kMaxHops 主动宣告不可达（撤回），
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
            // 跳数取该 origin 各通告者记录的最优（最小）值
            exits.push_back({xid, nh == x->id ? kMaxHops : c.paths.best_hops()});
        }
        // 出口撤回在持有窗口内随通告传播不可达（触发更新，不等 60s 过期）
        for (const auto& [xid, until] : poisoned_exits_) {
            if (until <= now || xid == x->id || xid == identity_.id) continue;
            if (exit_cands_.count(xid) > 0) continue;  // 已重新学到有效路径（一致性兜底）
            exits.push_back({xid, kMaxHops});
        }
        // 子网路由条目：自己宣告的网段（--route）记 {self, 0}；学到的继续传播
        std::vector<SubnetEntry> subnets;
        for (const auto& sk : local_subnets_)
            subnets.push_back({identity_.id, sk.is_v6, sk.net, sk.prefix, 0});
        for (const auto& [sk, origins] : subnet_routes_.all()) {
            for (const auto& [origin, book] : origins) {
                if (origin == x->id) continue;
                NodeId nh{};
                const Peer* p = peers_.find_by_id(origin);
                // 严格路径：Relayed 的 origin 不传播（子网转发流量不应占用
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
        // 时间戳改墙钟毫秒（8B，签名覆盖同步更新）；保证单调（接收方据此防重放）
        uint64_t ts = timestamp_ms();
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

// 路由/可达性失效 => 持有不可达通告窗口，下一个 tick 内随通告向所有 peer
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
        // hops>=kMaxHops 为不可达通告（毒化逆转/触发更新），只删经通告者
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
    // 不可达宣告（撤回/毒化逆转）只删经该通告者的记录，全部消失则继续传播撤回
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
    // 子网路由条目：簿内按（网段, origin, 通告者）记录；撤回（hops>=kMaxHops）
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
    if (changed || subnet_changed) refresh_subnet_routes();
    if (changed) routes_dirty_ = true;
}

} // namespace pvpn
