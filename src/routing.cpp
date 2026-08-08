#include "routing.h"

namespace pvpn {

bool RouteTable::learn(const NodeId& dest, const NodeId& next_hop, uint8_t hops) {
    if (hops >= kMaxHops) return false;  // >= 上限即不可达，不学（改进 8 收紧，原为 >）
    auto now = std::chrono::steady_clock::now();
    auto it = routes_.find(dest);
    if (it == routes_.end()) {
        routes_[dest] = Route{dest, next_hop, hops, now};
        return true;
    }
    Route& r = it->second;
    if (r.next_hop == next_hop) {
        bool changed = r.hops != hops;
        r.hops = hops;
        r.updated = now;
        return changed;
    }
    if (hops < r.hops) {
        r.next_hop = next_hop;
        r.hops = hops;
        r.updated = now;
        return true;
    }
    return false;
}

const Route* RouteTable::find(const NodeId& dest) const {
    auto it = routes_.find(dest);
    return it == routes_.end() ? nullptr : &it->second;
}

bool RouteTable::remove(const NodeId& dest) {
    return routes_.erase(dest) > 0;
}

size_t RouteTable::remove_via(const NodeId& next_hop) {
    size_t removed = 0;
    for (auto it = routes_.begin(); it != routes_.end();) {
        if (it->second.next_hop == next_hop) {
            it = routes_.erase(it);
            removed++;
        } else {
            ++it;
        }
    }
    return removed;
}

size_t RouteTable::expire(std::chrono::seconds timeout, std::vector<NodeId>* removed) {
    auto now = std::chrono::steady_clock::now();
    size_t n = 0;
    for (auto it = routes_.begin(); it != routes_.end();) {
        if (now - it->second.updated > timeout) {
            if (removed != nullptr) removed->push_back(it->first);
            it = routes_.erase(it);
            n++;
        } else {
            ++it;
        }
    }
    return n;
}

std::vector<Route> RouteTable::list() const {
    std::vector<Route> out;
    out.reserve(routes_.size());
    for (const auto& [dest, r] : routes_) {
        (void)dest;
        out.push_back(r);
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
        // 不可达通告（毒化逆转/触发更新）：当前路由正是经通告者学到才删除
        const Route* r = t.find(e.dest);
        if (r != nullptr && r->next_hop == adv) {
            t.remove(e.dest);
            res.changed = true;
            res.removed = true;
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
    // 学到的多跳路由；毒化逆转：下一跳为 X 的以 kMaxHops（不可达）回告，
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

} // namespace pvpn
