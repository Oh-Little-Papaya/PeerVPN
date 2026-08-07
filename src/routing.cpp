#include "routing.h"

namespace pvpn {

bool RouteTable::learn(const NodeId& dest, const NodeId& next_hop, uint8_t hops) {
    if (hops > kMaxHops) return false;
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

size_t RouteTable::expire(std::chrono::seconds timeout) {
    auto now = std::chrono::steady_clock::now();
    size_t removed = 0;
    for (auto it = routes_.begin(); it != routes_.end();) {
        if (now - it->second.updated > timeout) {
            it = routes_.erase(it);
            removed++;
        } else {
            ++it;
        }
    }
    return removed;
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

} // namespace pvpn
