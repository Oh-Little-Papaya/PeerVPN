#include "routing.h"

namespace pvpn {

const Route* RouteTable::best_of(const std::map<NodeId, Route>& paths) {
    const Route* best = nullptr;
    for (const auto& [nh, r] : paths) {
        (void)nh;
        if (best == nullptr || r.hops < best->hops) best = &r;
    }
    return best;
}

bool RouteTable::learn(const NodeId& dest, const NodeId& next_hop, uint8_t hops) {
    if (hops >= kMaxHops) return false;  // >= 上限即不可达，不学（改进 8 收紧，原为 >）
    auto now = std::chrono::steady_clock::now();
    auto& paths = routes_[dest];
    // 记录更新前的最优，更新后对比判断"最优路由是否变化"（触发式通告依据）
    const Route* old_best = best_of(paths);
    Route before{};
    bool had_best = old_best != nullptr;
    if (had_best) before = *old_best;
    // 改进 11：各下一跳的记录分别保存、权威更新（同一下一跳跳数变差也接受）；
    // 更差的其他下一跳不再拒绝，作为备用路径保留（最优消失时回填）
    paths[next_hop] = Route{dest, next_hop, hops, now};
    const Route* nb = best_of(paths);
    return !had_best || nb->next_hop != before.next_hop || nb->hops != before.hops;
}

const Route* RouteTable::find(const NodeId& dest) const {
    auto it = routes_.find(dest);
    if (it == routes_.end()) return nullptr;
    return best_of(it->second);
}

bool RouteTable::remove(const NodeId& dest) {
    return routes_.erase(dest) > 0;
}

bool RouteTable::remove_path(const NodeId& dest, const NodeId& next_hop, bool& dest_gone) {
    dest_gone = false;
    auto it = routes_.find(dest);
    if (it == routes_.end()) return false;
    const Route* old_best = best_of(it->second);
    bool was_best = old_best != nullptr && old_best->next_hop == next_hop;
    if (it->second.erase(next_hop) == 0) return false;
    if (it->second.empty()) {
        routes_.erase(it);
        dest_gone = true;
        return true;
    }
    return was_best;  // 最优被删 => 次优回填（改进 11），最优路由变化
}

size_t RouteTable::remove_via(const NodeId& next_hop, std::vector<NodeId>* fully_removed,
                              std::vector<NodeId>* changed) {
    size_t n = 0;
    for (auto it = routes_.begin(); it != routes_.end();) {
        auto& paths = it->second;
        const Route* old_best = best_of(paths);
        bool was_best = old_best != nullptr && old_best->next_hop == next_hop;
        if (paths.erase(next_hop) == 0) {
            ++it;
            continue;
        }
        n++;
        if (paths.empty()) {
            if (fully_removed != nullptr) fully_removed->push_back(it->first);
            it = routes_.erase(it);
        } else {
            if (was_best && changed != nullptr) changed->push_back(it->first);
            ++it;
        }
    }
    return n;
}

size_t RouteTable::expire(std::chrono::milliseconds timeout, std::vector<NodeId>* removed,
                          std::vector<NodeId>* changed) {
    auto now = std::chrono::steady_clock::now();
    size_t n = 0;
    for (auto it = routes_.begin(); it != routes_.end();) {
        auto& paths = it->second;
        const Route* old_best = best_of(paths);
        Route before{};
        bool had_best = old_best != nullptr;
        if (had_best) before = *old_best;
        // 各路径记录按自身刷新时间分别过期（改进 11）
        for (auto pit = paths.begin(); pit != paths.end();) {
            if (now - pit->second.updated > timeout) {
                pit = paths.erase(pit);
                n++;
            } else {
                ++pit;
            }
        }
        if (paths.empty()) {
            if (removed != nullptr) removed->push_back(it->first);
            it = routes_.erase(it);
        } else {
            const Route* nb = best_of(paths);
            if (changed != nullptr &&
                (!had_best || nb->next_hop != before.next_hop || nb->hops != before.hops))
                changed->push_back(it->first);
            ++it;
        }
    }
    return n;
}

std::vector<Route> RouteTable::list() const {
    std::vector<Route> out;
    out.reserve(routes_.size());
    for (const auto& [dest, paths] : routes_) {
        (void)dest;
        const Route* best = best_of(paths);
        if (best != nullptr) out.push_back(*best);
    }
    return out;
}

std::vector<Route> RouteTable::list_all() const {
    std::vector<Route> out;
    for (const auto& [dest, paths] : routes_) {
        (void)dest;
        for (const auto& [nh, r] : paths) {
            (void)nh;
            out.push_back(r);
        }
    }
    return out;
}

// ---------- 改进 8：毒化逆转 + 触发更新 ----------

RouteApply route_apply_entry(RouteTable& t, const NodeId& self, const NodeId& adv,
                             const RouteEntry& e,
                             const std::function<bool(const NodeId&)>& is_direct) {
    RouteApply res;
    if (e.dest == self || e.dest == adv) return res;  // 自己/通告者自身的条目不学
    // 已是 Direct 直连的目的不需要多跳路由；
    // Relayed（经 supernode 中继）不算——多跳路由优先级高于中继，照样学
    if (is_direct(e.dest)) return res;
    if (e.hops >= kMaxHops) {
        // 不可达通告（毒化逆转/触发更新）：只删经通告者学到的记录（改进 11，防误伤其他路径）；
        // 记录全部消失才算目的不可达（removed），最优被删但有次优则回填（backup）
        bool gone = false;
        if (t.remove_path(e.dest, adv, gone)) {
            res.changed = true;
            res.removed = gone;
            res.backup = !gone;
            if (res.backup) res.hops = t.find(e.dest)->hops;
        }
        return res;
    }
    res.hops = e.hops + 1;  // 跳数随传播 +1
    res.changed = t.learn(e.dest, adv, res.hops);
    return res;
}

std::vector<RouteEntry> route_build_advertisement(const NodeId& self, const NodeId& x,
                                                  const std::vector<NodeId>& one_hop,
                                                  const RouteTable& routes,
                                                  const std::set<NodeId>& poisoned) {
    std::vector<RouteEntry> entries;
    // 一跳可达的 peer 记 1 跳（X 自身与本节点省略）
    for (const auto& id : one_hop) {
        if (id == x || id == self) continue;
        entries.push_back({id, 1});
    }
    // 学到的多跳路由（最优条目）；毒化逆转：下一跳为 X 的以 kMaxHops（不可达）回告，
    // X 便永远不会把经本节点的路径当作去往这些目的的可行路由（防计数到无穷大）
    for (const auto& r : routes.list()) {
        if (r.dest == x || r.dest == self) continue;
        if (r.next_hop == x)
            entries.push_back({r.dest, kMaxHops});
        else
            entries.push_back({r.dest, r.hops});
    }
    // 触发更新：失效目的在持有窗口内向所有 peer 发不可达通告（不等 60s 过期自然消失）
    for (const auto& d : poisoned) {
        if (d == x || d == self) continue;
        if (routes.find(d) != nullptr) continue;  // 已重新学到路由（一致性兜底）
        bool is_one_hop = false;
        for (const auto& id : one_hop) {
            if (id == d) {
                is_one_hop = true;
                break;
            }
        }
        if (is_one_hop) continue;  // 又一跳可达（一致性兜底）
        entries.push_back({d, kMaxHops});
    }
    return entries;
}

// ---------- 改进 11：出口候选的按通告者路径记录 ----------

void ExitPathBook::update(const NodeId& adv, uint8_t hops) {
    paths_[adv] = Path{hops, std::chrono::steady_clock::now()};
}

bool ExitPathBook::remove_via(const NodeId& adv) {
    return paths_.erase(adv) > 0;
}

size_t ExitPathBook::expire(std::chrono::milliseconds timeout) {
    auto now = std::chrono::steady_clock::now();
    size_t n = 0;
    for (auto it = paths_.begin(); it != paths_.end();) {
        if (now - it->second.updated > timeout) {
            it = paths_.erase(it);
            n++;
        } else {
            ++it;
        }
    }
    return n;
}

uint8_t ExitPathBook::best_hops() const {
    uint8_t best = kMaxHops;
    for (const auto& [adv, p] : paths_) {
        (void)adv;
        if (p.hops < best) best = p.hops;
    }
    return best;
}

NodeId select_best_exit(const std::map<NodeId, ExitScore>& cands) {
    NodeId best{};
    uint8_t best_hops = 255;
    float best_rtt = 0;
    bool first = true;
    for (const auto& [xid, s] : cands) {
        if (!s.reachable) continue;
        float rtt = s.rtt_valid ? s.rtt_ms : 1e8f;  // 无 RTT 的同跳数候选排后
        // map 按 node_id 升序迭代：严格更优才替换，跳数/RTT 并列时自然取 id 小者（确定性）
        if (first || s.hops < best_hops || (s.hops == best_hops && rtt < best_rtt)) {
            best = xid;
            best_hops = s.hops;
            best_rtt = rtt;
            first = false;
        }
    }
    return best;
}

} // namespace pvpn
