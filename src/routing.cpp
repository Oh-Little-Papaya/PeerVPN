#include "routing.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <iterator>

namespace pvpn {

Route RouteTable::select_best(const NodeId& dest, const Paths& paths) {
    // paths 按下一跳升序，min_element 保留同跳数中第一个。
    auto it = std::min_element(paths.begin(), paths.end(), [](const auto& a, const auto& b) {
        return a.second.hops < b.second.hops;
    });
    return {dest, it->first, it->second.hops, it->second.updated};
}

bool RouteTable::learn(const NodeId& dest, const NodeId& next_hop, uint8_t hops) {
    if (hops >= kMaxHops) return false;
    auto now = std::chrono::steady_clock::now();
    auto& paths = routes_[dest];
    paths[next_hop] = {hops, now};
    auto [it, inserted] = best_.try_emplace(dest);
    auto& best = it->second;
    if (inserted || hops < best.hops || (hops == best.hops && next_hop < best.next_hop)) {
        best = {dest, next_hop, hops, now};
        return true;
    }
    if (next_hop != best.next_hop) return false;
    if (hops == best.hops) {
        best.updated = now;  // 同一路径刷新，不触发通告
        return false;
    }
    best = select_best(dest, paths);  // 当前最优跳数变差，可能由备用路径接替
    return true;
}

const Route* RouteTable::find(const NodeId& dest) const {
    auto it = best_.find(dest);
    return it == best_.end() ? nullptr : &it->second;
}

bool RouteTable::remove(const NodeId& dest) {
    if (!routes_.erase(dest)) return false;
    best_.erase(dest);
    return true;
}

bool RouteTable::remove_path(const NodeId& dest, const NodeId& next_hop, bool& dest_gone) {
    dest_gone = false;
    auto it = routes_.find(dest);
    if (it == routes_.end()) return false;
    auto& paths = it->second;
    if (!paths.erase(next_hop)) return false;
    auto best = best_.find(dest);
    if (best->second.next_hop != next_hop) return false;
    if (paths.empty()) {
        best_.erase(best);
        routes_.erase(it);
        dest_gone = true;
    } else {
        best->second = select_best(dest, paths);
    }
    return true;
}

size_t RouteTable::remove_via(const NodeId& next_hop, std::vector<NodeId>* fully_removed,
                              std::vector<NodeId>* changed) {
    size_t n = 0;
    const auto hop = next_hop;  // 调用方可能传入 find() 返回的记录中的 next_hop
    for (auto it = routes_.begin(); it != routes_.end();) {
        auto& paths = it->second;
        if (!paths.erase(hop)) {
            ++it;
            continue;
        }
        n++;
        if (paths.empty()) {
            if (fully_removed) fully_removed->push_back(it->first);
            best_.erase(it->first);
            it = routes_.erase(it);
            continue;
        }
        auto& best = best_.at(it->first);
        if (best.next_hop == hop) {
            best = select_best(it->first, paths);
            if (changed) changed->push_back(it->first);
        }
        ++it;
    }
    return n;
}

size_t RouteTable::expire(std::chrono::milliseconds timeout, std::vector<NodeId>* removed,
                          std::vector<NodeId>* changed) {
    auto now = std::chrono::steady_clock::now();
    size_t n = 0;
    for (auto it = routes_.begin(); it != routes_.end();) {
        auto& paths = it->second;
        for (auto pit = paths.begin(); pit != paths.end();) {
            if (now - pit->second.updated > timeout) {
                pit = paths.erase(pit);
                n++;
            } else {
                ++pit;
            }
        }
        if (paths.empty()) {
            if (removed) removed->push_back(it->first);
            best_.erase(it->first);
            it = routes_.erase(it);
            continue;
        }
        auto& best = best_.at(it->first);
        if (now - best.updated > timeout) {
            best = select_best(it->first, paths);
            if (changed) changed->push_back(it->first);
        }
        ++it;
    }
    return n;
}

std::vector<Route> RouteTable::list() const {
    std::vector<Route> out;
    out.reserve(routes_.size());
    for_each_best([&](const Route& r) { out.push_back(r); });
    return out;
}

std::vector<Route> RouteTable::list_all() const {
    std::vector<Route> out;
    out.reserve(routes_.size());
    for (const auto& [dest, paths] : routes_)
        for (const auto& [hop, path] : paths)
            out.push_back({dest, hop, path.hops, path.updated});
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
    entries.reserve(one_hop.size() + routes.size() + poisoned.size());
    // 一跳可达的 peer 记 1 跳（X 自身与本节点省略）
    for (const auto& id : one_hop) {
        if (id == x || id == self) continue;
        entries.push_back({id, 1});
    }
    // 学到的多跳路由（最优条目）；毒化逆转：下一跳为 X 的以 kMaxHops（不可达）回告，
    // X 便永远不会把经本节点的路径当作去往这些目的的可行路由（防计数到无穷大）
    routes.for_each_best([&](const Route& r) {
        if (r.dest == x || r.dest == self) return;
        if (r.next_hop == x)
            entries.push_back({r.dest, kMaxHops});
        else
            entries.push_back({r.dest, r.hops});
    });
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

std::vector<NodeId> ExitPathBook::advertisers() const {
    std::vector<NodeId> out;
    out.reserve(paths_.size());
    for (const auto& [adv, p] : paths_) {
        (void)p;
        out.push_back(adv);
    }
    return out;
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

// ---------- 改进 23：子网路由簿 ----------

bool subnet_key_of(const SubnetEntry& e, SubnetKey& out) {
    if (e.prefix == 0) return false;  // /0 留给出口节点（0.0.0.0/0）语义，子网路由不收
    out.is_v6 = e.is_v6;
    out.prefix = e.prefix;
    out.net.fill(0);
    if (e.is_v6) {
        if (e.prefix > 128) return false;
        out.net = ip6_mask_prefix(e.net, e.prefix);
    } else {
        if (e.prefix > 32) return false;
        uint32_t be;
        std::memcpy(&be, e.net.data(), 4);
        uint32_t masked = ntohl(be) & (~0u << (32 - e.prefix));
        be = htonl(masked);
        std::memcpy(out.net.data(), &be, 4);
    }
    return true;
}

// 只有一个网段的最后一条记录消失时才删除索引，长度为空则不再参与匹配。
SubnetRouteTable::Routes::iterator SubnetRouteTable::erase_if_empty(Routes::iterator it) {
    if (!it->second.empty()) return std::next(it);
    const auto& sk = it->first;
    auto& groups = sk.is_v6 ? v6_ : v4_;
    auto group = groups.find(sk.prefix);
    group->second.erase(sk.net);
    if (group->second.empty()) groups.erase(group);
    return routes_.erase(it);
}

SubnetApply SubnetRouteTable::apply(const NodeId& self, const NodeId& adv, const SubnetEntry& e) {
    SubnetKey sk;
    if (e.origin == self || !subnet_key_of(e, sk)) return {};
    if (e.hops >= kMaxHops) {
        // 撤回只作用于该通告者。未知网段不得生成占位条目，避免遮挡实际可达的短前缀。
        auto sit = routes_.find(sk);
        if (sit == routes_.end()) return {};
        auto& origins = sit->second;
        auto it = origins.find(e.origin);
        if (it == origins.end() || !it->second.remove_via(adv)) return {};
        if (!it->second.empty()) return {true, false};
        origins.erase(it);
        erase_if_empty(sit);
        return {true, true};
    }
    if (e.hops + 1 >= kMaxHops) return {};
    auto [it, inserted] = routes_.try_emplace(sk);
    if (inserted) (sk.is_v6 ? v6_ : v4_)[sk.prefix].insert(sk.net);
    it->second[e.origin].update(adv, e.hops + 1);
    return {true, false};
}

size_t SubnetRouteTable::expire(std::chrono::milliseconds timeout,
                                std::vector<std::pair<SubnetKey, NodeId>>* gone) {
    size_t n = 0;
    for (auto sit = routes_.begin(); sit != routes_.end();) {
        auto& origins = sit->second;
        for (auto oit = origins.begin(); oit != origins.end();) {
            oit->second.expire(timeout);  // 各通告者记录按自身刷新时间分别过期
            if (oit->second.empty()) {
                if (gone != nullptr) gone->push_back({sit->first, oit->first});
                oit = origins.erase(oit);
                n++;
            } else {
                ++oit;
            }
        }
        sit = erase_if_empty(sit);
    }
    return n;
}

size_t SubnetRouteTable::remove_via(const NodeId& adv,
                                    std::vector<std::pair<SubnetKey, NodeId>>* gone) {
    size_t n = 0;
    for (auto sit = routes_.begin(); sit != routes_.end();) {
        auto& origins = sit->second;
        for (auto oit = origins.begin(); oit != origins.end();) {
            if (oit->second.remove_via(adv)) {
                n++;
                if (oit->second.empty()) {
                    if (gone != nullptr) gone->push_back({sit->first, oit->first});
                    oit = origins.erase(oit);
                    continue;
                }
            }
            ++oit;
        }
        sit = erase_if_empty(sit);
    }
    return n;
}

// 删除某 origin 在全部网段下的记录（探测判死）；affected 回填该 origin 有记录的网段
size_t SubnetRouteTable::remove_origin(const NodeId& origin, std::vector<SubnetKey>* affected) {
    size_t n = 0;
    for (auto sit = routes_.begin(); sit != routes_.end();) {
        auto& origins = sit->second;
        if (origins.erase(origin) > 0) {
            n++;
            if (affected != nullptr) affected->push_back(sit->first);
        }
        sit = erase_if_empty(sit);
    }
    return n;
}

// 全部通告者 node_id（去重；edge 的下一跳失联级联用）
std::vector<NodeId> SubnetRouteTable::advertisers() const {
    std::set<NodeId> out;
    for (const auto& [sk, origins] : routes_) {
        (void)sk;
        for (const auto& [origin, book] : origins) {
            (void)origin;
            for (const auto& adv : book.advertisers()) out.insert(adv);
        }
    }
    return {out.begin(), out.end()};
}

NodeId SubnetRouteTable::best_origin(const SubnetKey& s,
                                     const std::function<bool(const NodeId&)>& has_path) const {
    NodeId best{};
    uint8_t best_hops = 255;
    bool first = true;
    auto it = routes_.find(s);
    if (it == routes_.end()) return best;
    // map 按 node_id 升序迭代：严格更优才替换，跳数并列时自然取 id 小者（确定性）
    for (const auto& [origin, book] : it->second) {
        if (!has_path(origin)) continue;  // 无通往 origin 的路径不参选
        uint8_t hops = book.best_hops();
        if (first || hops < best_hops) {
            best = origin;
            best_hops = hops;
            first = false;
        }
    }
    return first ? NodeId{} : best;
}

bool SubnetRouteTable::match_v4(uint32_t ip_host_order, SubnetKey& out) const {
    std::array<uint8_t, 16> net{};
    for (const auto& [prefix, networks] : v4_) {
        const auto be = htonl(ip_host_order & (~0u << (32 - prefix)));
        std::memcpy(net.data(), &be, sizeof(be));
        if (networks.contains(net)) {
            out = {false, net, prefix};
            return true;
        }
    }
    return false;
}

bool SubnetRouteTable::match_v6(const std::array<uint8_t, 16>& ip, SubnetKey& out) const {
    for (const auto& [prefix, networks] : v6_) {
        const auto net = ip6_mask_prefix(ip, prefix);
        if (networks.contains(net)) {
            out = {true, net, prefix};
            return true;
        }
    }
    return false;
}

} // namespace pvpn
