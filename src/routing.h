#pragma once

// M5 overlay 距离矢量路由表：以目的 node_id 为键。
// 直连 peer（Direct/Relayed 路径）隐式视为 1 跳可达，不进本表；
// 本表只存经通告学到的多跳路由（dest -> 下一跳 node_id, 跳数, 刷新时间）。

#include <chrono>
#include <cstdint>
#include <map>
#include <vector>

#include "proto.h"

namespace pvpn {

constexpr uint8_t kMaxHops = 16;  // 跳数上限，防环（>= 此值视为不可达）

struct Route {
    NodeId dest{};
    NodeId next_hop{};
    uint8_t hops = 0;
    std::chrono::steady_clock::time_point updated{};
};

class RouteTable {
public:
    // 学习路由 dest via next_hop（hops 跳）。规则：新目的收下；同一下一跳总是刷新
    // （跳数变差也接受，视为该下一跳的权威更新）；不同下一跳只在更优（跳数更少）时替换。
    // 返回 true 表示表有变化（触发式通告用）。
    bool learn(const NodeId& dest, const NodeId& next_hop, uint8_t hops);
    const Route* find(const NodeId& dest) const;
    bool remove(const NodeId& dest);
    // 删除下一跳为 next_hop 的全部路由（级联删除），返回删除数
    size_t remove_via(const NodeId& next_hop);
    // 删除超过 timeout 未刷新的路由，返回删除数
    size_t expire(std::chrono::seconds timeout);
    std::vector<Route> list() const;
    size_t size() const { return routes_.size(); }

private:
    std::map<NodeId, Route> routes_;
};

} // namespace pvpn
