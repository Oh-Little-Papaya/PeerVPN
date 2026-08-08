#pragma once

// M5 overlay 距离矢量路由表：以目的 node_id 为键。
// 直连 peer（Direct/Relayed 路径）隐式视为 1 跳可达，不进本表；
// 本表只存经通告学到的多跳路由（dest -> 下一跳 node_id, 跳数, 刷新时间）。
//
// 改进 8：毒化逆转（poison reverse）+ 触发更新，加速故障收敛、防计数到无穷大：
// - 向 peer X 通告时，下一跳为 X 的路由以跳数=kMaxHops（不可达）回告（替代水平分割省略）；
// - 本地路由失效（删除/过期/下一跳失联）立即以不可达通告向所有 peer 传播，不等 60s 过期；
// - 收到 hops>=kMaxHops 的条目视为不可达：当前路由若正是经通告者学到则删除并继续传播。

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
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
    // 删除超过 timeout 未刷新的路由，返回删除数；removed 非空时回填被删目的（毒化传播用）
    size_t expire(std::chrono::seconds timeout, std::vector<NodeId>* removed = nullptr);
    std::vector<Route> list() const;
    size_t size() const { return routes_.size(); }

private:
    std::map<NodeId, Route> routes_;
};

// 一条通告条目的应用结果（改进 8）
struct RouteApply {
    bool changed = false;  // 路由表有变化（触发式通告用）
    bool removed = false;  // 因不可达通告删除了路由（调用方应继续传播毒化）
    uint8_t hops = 0;      // 学习成功时的本地跳数（removed 时无意义）
};

// 处理来自通告者 adv 的单条通告条目（改进 8）。
// dest==self / dest==adv / is_direct(dest)（已 Direct 直连）的条目忽略；
// hops>=kMaxHops 为不可达通告：仅当现有路由正是经 adv 学到才删除（防误伤等价路径）。
RouteApply route_apply_entry(RouteTable& t, const NodeId& self, const NodeId& adv,
                             const RouteEntry& e,
                             const std::function<bool(const NodeId&)>& is_direct);

// 构造发给 peer X 的路由通告条目（改进 8，毒化逆转）：
// one_hop 中一跳可达节点记 1 跳；路由表条目照常通告、但下一跳为 X 的以 kMaxHops 毒化回告；
// poisoned 中的失效目的以 kMaxHops 通告给所有人（触发更新）。X 自身与 self 省略。
std::vector<RouteEntry> route_build_advertisement(const NodeId& self, const NodeId& x,
                                                  const std::vector<NodeId>& one_hop,
                                                  const RouteTable& routes,
                                                  const std::set<NodeId>& poisoned);

} // namespace pvpn
