#pragma once

// M5 overlay 距离矢量路由表：以目的 node_id 为键。
// 直连 peer（Direct 路径）隐式视为 1 跳可达，不进本表；
// 本表只存经通告学到的多跳路由（dest -> 下一跳 node_id, 跳数, 刷新时间）。
// 批次 9：路由平面只用 Direct 链路（routing_plane_peer，见 peer.h）——通告只发 Direct
// peer、只有 Direct 算一跳可达，Relayed 链路不进路由平面（幻影路径构造性消除 + 防 DV 环）。
//
// 改进 8：毒化逆转（poison reverse）+ 触发更新，加速故障收敛、防计数到无穷大：
// - 向 peer X 通告时，下一跳为 X 的路由以跳数=kMaxHops（不可达）回告（替代水平分割省略）；
// - 本地路由失效（删除/过期/下一跳失联）立即以不可达通告向所有 peer 传播，不等 60s 过期；
// - 收到 hops>=kMaxHops 的条目视为不可达：仅删除经该通告者学到的记录。
//
// 改进 11：同一目的的多路径记录全部保留（按下一跳分别记录），对外生效跳数最小者
// （不再 last-writer-wins）；最优记录消失（撤回/过期/下一跳失联）时次优自动回填，
// 不可达通告只影响经该通告者的记录，全部消失才算目的不可达（才继续传播毒化）。

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "node_hash.h"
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
    // 学习路由 dest via next_hop（hops 跳）。规则：各下一跳的记录分别保存、权威更新
    // （同一下一跳跳数变差也接受）；对外生效的是跳数最小的记录。
    // 返回 true 表示最优路由有变化（触发式通告用）。
    bool learn(const NodeId& dest, const NodeId& next_hop, uint8_t hops);
    const Route* find(const NodeId& dest) const;  // 当前最优（最小跳数，并列取下一跳小者）
    bool remove(const NodeId& dest);              // 删除该目的的全部路径记录
    // 删除经 next_hop 的该目的路径记录；dest_gone 返回该目的是否因此完全不可达。
    // 返回 true 表示最优路由有变化（次优回填或目的消失）
    bool remove_path(const NodeId& dest, const NodeId& next_hop, bool& dest_gone);
    // 删除下一跳为 next_hop 的全部记录（级联删除），返回删除记录数；
    // fully_removed 回填因此完全不可达的目的，changed 回填最优变化（次优回填）的目的
    size_t remove_via(const NodeId& next_hop, std::vector<NodeId>* fully_removed = nullptr,
                      std::vector<NodeId>* changed = nullptr);
    // 删除超过 timeout 未刷新的记录，返回删除记录数；
    // removed 回填完全不可达的目的（毒化传播用），changed 回填最优变化（次优回填）的目的
    size_t expire(std::chrono::milliseconds timeout, std::vector<NodeId>* removed = nullptr,
                  std::vector<NodeId>* changed = nullptr);
    std::vector<Route> list() const;      // 每个目的的最优路由快照
    std::vector<Route> list_all() const;  // 全部路径快照
    size_t size() const { return routes_.size(); }

    // 只读遍历，回调期间不修改路由表。级联检查不需要复制整张表。
    template <typename F>
    void for_each_next_hop(F&& f) const {
        for (const auto& [dest, paths] : routes_)
            for (const auto& [hop, path] : paths) f(hop);
    }
    template <typename F>
    void for_each_best(F&& f) const {
        for (const auto& [dest, paths] : routes_) f(best_.at(dest));
    }

private:
    struct Path {
        uint8_t hops;
        std::chrono::steady_clock::time_point updated;
    };
    using Paths = std::map<NodeId, Path>;
    std::map<NodeId, Paths> routes_;  // 控制面按目的、下一跳排序，保证通告和撤回顺序
    // 数据面只访问最优路径。按值保存，无跨容器指针，支持独立复制和移动。
    std::unordered_map<NodeId, Route, NodeHash> best_;
    static Route select_best(const NodeId& dest, const Paths& paths);  // paths 必须非空
};

// 一条通告条目的应用结果（改进 8/11）
struct RouteApply {
    bool changed = false;  // 最优路由有变化（触发式通告用）
    bool removed = false;  // 目的完全不可达（调用方应继续传播毒化）
    bool backup = false;   // 最优被撤回但次优回填（重通告即可，勿毒化）
    uint8_t hops = 0;      // 当前最优跳数（学习成功或 backup 时有效）
};

// 处理来自通告者 adv 的单条通告条目（改进 8/11）。
// dest==self / dest==adv / is_direct(dest)（已 Direct 直连）的条目忽略；
// hops>=kMaxHops 为不可达通告：只删除经 adv 学到的记录（改进 11，防误伤其他路径），
// 该目的记录全部消失才算不可达（removed=true，调用方继续传播毒化）；最优被删但有
// 次优时 backup=true（次优回填）。
RouteApply route_apply_entry(RouteTable& t, const NodeId& self, const NodeId& adv,
                             const RouteEntry& e,
                             const std::function<bool(const NodeId&)>& is_direct);

// 构造发给 peer X 的路由通告条目（改进 8，毒化逆转）：
// one_hop 中一跳可达节点记 1 跳；路由表最优条目照常通告、但下一跳为 X 的以 kMaxHops 毒化回告；
// poisoned 中的失效目的以 kMaxHops 通告给所有人（触发更新）。X 自身与 self 省略。
std::vector<RouteEntry> route_build_advertisement(const NodeId& self, const NodeId& x,
                                                  const std::vector<NodeId>& one_hop,
                                                  const RouteTable& routes,
                                                  const std::set<NodeId>& poisoned);

// 改进 11：某个出口候选（按 origin）的按通告者路径记录。
// 多路径通告下取各通告者跳数最小值为有效跳数（不再 last-writer-wins）；
// 某通告者撤回（不可达宣告）/过期只影响其自身记录。
class ExitPathBook {
public:
    void update(const NodeId& adv, uint8_t hops);  // 学到/刷新经 adv 的记录
    bool remove_via(const NodeId& adv);            // 删除经 adv 的记录，返回是否有删除
    size_t expire(std::chrono::milliseconds timeout);  // 过期清理，返回删除记录数
    uint8_t best_hops() const;                     // 有效跳数（无记录返回 kMaxHops）
    bool empty() const { return paths_.empty(); }
    size_t size() const { return paths_.size(); }
    // 全部通告者 node_id（改进 23：子网路由簿的下一跳失联级联用）
    std::vector<NodeId> advertisers() const;

private:
    struct Path {
        uint8_t hops = 0;
        std::chrono::steady_clock::time_point updated{};
    };
    std::map<NodeId, Path> paths_;  // key = 通告者 node_id
};

// 改进 14：出口选择比较（从 edge 抽出的纯逻辑，无 socket/系统调用依赖，可单测）。
// 输入各候选出口的得分；reachable = 调用方判定有通往该出口的路径（Direct/Relayed peer
// 或多跳路由）。返回选中的出口 node_id；无可选返回全零。
struct ExitScore {
    uint8_t hops = kMaxHops;  // 到该出口的最优跳数（各通告者记录取最小，改进 11）
    float rtt_ms = 0;
    bool rtt_valid = false;   // 无 RTT 的候选同跳数时排后
    bool reachable = false;
};
// 选择规则：可达候选中跳数最少优先，同跳数比 RTT（无 RTT 视为极大值），
// 再按 node_id 小者优先（cands 按 id 升序迭代 + 严格更优才替换，保证确定性）。
NodeId select_best_exit(const std::map<NodeId, ExitScore>& cands);

// ---------- 改进 23：子网路由（subnet router）----------
//
// 节点用 --route <cidr> 把自己所在的内网网段宣告进 overlay（ROUTE_UPDATE 的
// SUBNET_ENTRY："经 origin 可访问 net/prefix"），随距离矢量传播。学习侧按
// （网段, origin, 通告者）三级记录路径（与出口候选同构，复用 ExitPathBook 的
// 改进 11 多路径语义）；生效路由取最优 origin（跳数最小、并列取 node_id 小者）。

// 宣告网段的键：v4 网段仅存前 4 字节（网络序，已掩码），其余字节为 0
struct SubnetKey {
    bool is_v6 = false;
    std::array<uint8_t, 16> net{};
    uint8_t prefix = 0;
    bool operator<(const SubnetKey& o) const {
        if (is_v6 != o.is_v6) return is_v6 < o.is_v6;
        if (net != o.net) return net < o.net;
        return prefix < o.prefix;
    }
    bool operator==(const SubnetKey& o) const {
        return is_v6 == o.is_v6 && net == o.net && prefix == o.prefix;
    }
};

// 通告条目 -> 网段键（net 按 prefix 掩码规范化；v4 高字节清零）。
// 前缀非法（v4>32 / v6>128 / 为 0——/0 留给出口节点语义）返回 false，调用方忽略该条目。
bool subnet_key_of(const SubnetEntry& e, SubnetKey& out);

// 某网段各 origin 的按通告者路径记录：origin node_id -> ExitPathBook
using SubnetOriginBook = std::map<NodeId, ExitPathBook>;

// 一条网段通告的应用结果
struct SubnetApply {
    bool changed = false;      // 有学习或删除发生
    bool origin_gone = false;  // 该 origin 的全部路径记录消失（调用方传播撤回 + 重选最优）
};

// 子网路由簿：网段 -> (origin -> 各通告者路径记录)
class SubnetRouteTable {
public:
    // 应用来自通告者 adv 的单条网段通告：origin==self / 前缀非法忽略；
    // hops>=kMaxHops 为撤回——只删经 adv 学到的记录（防误伤其他通告者的记录），
    // 该 origin 记录全空则 origin_gone=true；否则学习 hops+1
    SubnetApply apply(const NodeId& self, const NodeId& adv, const SubnetEntry& e);
    // 过期清理；gone 回填因此完全消失的 (网段, origin)
    size_t expire(std::chrono::milliseconds timeout,
                  std::vector<std::pair<SubnetKey, NodeId>>* gone = nullptr);
    // 删除经通告者 adv 学到的全部记录（下一跳失联级联）；gone 同上
    size_t remove_via(const NodeId& adv, std::vector<std::pair<SubnetKey, NodeId>>* gone = nullptr);
    // 删除某 origin 的全部宣告（改进 23：ECHO 探测判死用），affected 回填受影响的网段
    size_t remove_origin(const NodeId& origin, std::vector<SubnetKey>* gone = nullptr);
    // 网段的最优 origin：有效跳数（各通告者记录取最小）最小优先，并列取 node_id 小者；
    // has_path 判定到 origin 有可达路径（Direct/Relayed peer 或多跳路由），不可达不参选。
    // 无可选返回全零
    NodeId best_origin(const SubnetKey& s,
                       const std::function<bool(const NodeId&)>& has_path) const;
    // 目的地址的最长前缀匹配网段；未命中返回 false
    bool match_v4(uint32_t ip_host_order, SubnetKey& out) const;
    bool match_v6(const std::array<uint8_t, 16>& ip, SubnetKey& out) const;
    const std::map<SubnetKey, SubnetOriginBook>& all() const { return routes_; }
    // 全部通告者 node_id（edge 据此做下一跳失联级联）
    std::vector<NodeId> advertisers() const;
    size_t size() const { return routes_.size(); }

private:
    using Routes = std::map<SubnetKey, SubnetOriginBook>;
    Routes routes_;  // 保持通告与撤回的确定性顺序
    // 只索引活跃前缀，按长度降序查询。IPv4 键沿用 SubnetKey 的尾部补零格式。
    using PrefixGroups = std::map<uint8_t, std::unordered_set<std::array<uint8_t, 16>, NodeHash>,
                                  std::greater<>>;
    PrefixGroups v4_, v6_;
    Routes::iterator erase_if_empty(Routes::iterator it);
};

} // namespace pvpn
