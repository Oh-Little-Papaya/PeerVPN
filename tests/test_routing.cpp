// M5 路由单元测试：距离矢量路由表学习/替换/过期/级联 + ROUTE_UPDATE 签名校验。
// 改进 8：毒化逆转通告内容、不可达通告删除路由、断链后防环收敛模拟。
// 改进 9：ROUTE_UPDATE 时间戳毫秒级——同秒不同毫秒都接受、回退拒绝。
// 改进 11：多路径记录——最优消失回填次优、撤回只影响该通告者的记录、ExitPathBook。

#include <cassert>
#include <cstdio>
#include <set>
#include <thread>
#include <vector>

#include "../src/crypto.h"
#include "../src/routing.h"

using namespace pvpn;

static NodeId make_id(uint8_t seed) {
    NodeId id{};
    for (size_t i = 0; i < id.size(); i++) id[i] = static_cast<uint8_t>(seed + i);
    return id;
}

static bool has_entry(const std::vector<RouteEntry>& es, const NodeId& dest, uint8_t hops) {
    for (const auto& e : es) {
        if (e.dest == dest && e.hops == hops) return true;
    }
    return false;
}

static void test_route_learn() {
    RouteTable t;
    NodeId a = make_id(0x0a), b = make_id(0x0b), c = make_id(0x0c), d = make_id(0x0d);

    // 新路由
    assert(t.learn(c, b, 2));
    const Route* r = t.find(c);
    assert(r != nullptr && r->next_hop == b && r->hops == 2);
    // 相同内容重复学习：无变化
    assert(!t.learn(c, b, 2));
    // 同一下一跳跳数变化：接受（视为该下一跳的权威更新）
    assert(t.learn(c, b, 3));
    assert(t.find(c)->hops == 3);
    // 不同下一跳但更差：拒绝
    assert(!t.learn(c, d, 5));
    assert(t.find(c)->next_hop == b);
    // 不同下一跳且更优：替换
    assert(t.learn(c, d, 1));
    assert(t.find(c)->next_hop == d && t.find(c)->hops == 1);
    // 跳数达到/超过上限：拒绝（改进 8：>= kMaxHops 即不可达）
    assert(!t.learn(a, b, kMaxHops));
    assert(!t.learn(a, b, kMaxHops + 1));
    assert(t.find(a) == nullptr);
}

// 改进 11：多路径记录——同一目的从不同下一跳学到的记录全部保留，
// 最优生效；最优消失（撤回/级联/过期）时次优自动回填
static void test_route_backup_backfill() {
    RouteTable t;
    NodeId b = make_id(0x0b), c = make_id(0x0c), d = make_id(0x0d);

    // 同一目的从两个下一跳学到：最优生效，次优保留（最优不变 => 无变化）
    assert(t.learn(d, b, 2));
    assert(!t.learn(d, c, 5));
    assert(t.find(d)->next_hop == b && t.find(d)->hops == 2);
    assert(!t.learn(d, c, 5));  // 次优刷新：最优不变 => 无变化
    // 最优下一跳撤回 => 次优回填（最优变化、目的未消失）
    bool gone = true;
    assert(t.remove_path(d, b, gone) && !gone);
    assert(t.find(d)->next_hop == c && t.find(d)->hops == 5);
    // 再撤回 => 目的完全不可达
    assert(t.remove_path(d, c, gone) && gone);
    assert(t.find(d) == nullptr);
    // remove_path 不存在的记录：无变化
    assert(!t.remove_path(d, b, gone) && !gone);

    // 级联删除：最优经 b、次优经 c，b 失联只回填不判死
    assert(t.learn(d, b, 2));
    assert(!t.learn(d, c, 5));  // 次优学习：最优不变 => 无变化
    std::vector<NodeId> removed, changed;
    assert(t.remove_via(b, &removed, &changed) == 1);
    assert(removed.empty() && changed.size() == 1 && changed[0] == d);
    assert(t.find(d)->next_hop == c && t.find(d)->hops == 5);

    // 过期：最优记录过期后次优回填（各记录按自身刷新时间分别过期）
    RouteTable t2;
    assert(t2.learn(d, b, 2));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    assert(!t2.learn(d, c, 5));  // 刷新次优（时间戳更新）
    std::vector<NodeId> removed2, changed2;
    t2.expire(std::chrono::milliseconds(10), &removed2, &changed2);
    assert(removed2.empty() && changed2.size() == 1 && changed2[0] == d);
    assert(t2.find(d)->next_hop == c && t2.find(d)->hops == 5);
}

static void test_route_remove_and_expire() {
    RouteTable t;
    NodeId a = make_id(0x0a), b = make_id(0x0b), c = make_id(0x0c), d = make_id(0x0d);
    assert(t.learn(c, b, 2));
    assert(t.learn(d, b, 3));
    assert(t.learn(a, d, 2));
    // 级联删除：b 失联，经 b 的两条路由删除
    assert(t.remove_via(b) == 2);
    assert(t.find(c) == nullptr && t.find(d) == nullptr);
    assert(t.find(a) != nullptr);
    // 过期（改进 8：回填被删目的，毒化传播用）
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    std::vector<NodeId> removed;
    assert(t.expire(std::chrono::seconds(0), &removed) == 1);
    assert(removed.size() == 1 && removed[0] == a);
    assert(t.find(a) == nullptr);
    assert(t.size() == 0);
}

static void test_route_update_sign() {
    Identity adv = generate_identity();
    Identity other = generate_identity();
    std::vector<RouteEntry> entries = {{make_id(0x11), 1}, {make_id(0x22), 2}};
    std::vector<RouteEntry> exits = {{make_id(0xee), 0}};

    // 改进 9：时间戳毫秒级
    const uint64_t base = 1700000000000ULL;  // 某秒起点（毫秒）
    auto payload = build_route_update(adv, base, entries, exits);
    uint64_t ts = 0;
    std::vector<RouteEntry> out, xout;
    // 正常验签
    assert(verify_route_update(payload.data(), payload.size(), adv.pk, adv.id, 0, ts, out, xout));
    assert(ts == base);
    assert(out.size() == 2 && out[0].dest == entries[0].dest && out[0].hops == 1 &&
           out[1].hops == 2);
    assert(xout.size() == 1 && xout[0].dest == exits[0].dest && xout[0].hops == 0);
    // 同秒不同毫秒的两条通告：后者也被接受（旧秒级格式会误拒）
    auto payload2 = build_route_update(adv, base + 500, entries, exits);
    assert(verify_route_update(payload2.data(), payload2.size(), adv.pk, adv.id, base, ts, out,
                               xout));
    assert(ts == base + 500);
    // 时间戳回退（重放旧通告）：拒绝
    assert(!verify_route_update(payload.data(), payload.size(), adv.pk, adv.id, base + 500, ts,
                                out, xout));
    assert(!verify_route_update(payload2.data(), payload2.size(), adv.pk, adv.id, base + 500,
                                ts, out, xout));
    // 错误公钥：拒绝
    assert(!verify_route_update(payload.data(), payload.size(), other.pk, adv.id, 0, ts, out, xout));
    // 通告者 id 不符：拒绝
    assert(!verify_route_update(payload.data(), payload.size(), adv.pk, other.id, 0, ts, out, xout));
    // 篡改条目：拒绝
    auto bad = payload;
    for (size_t i = 0; i < bad.size(); i++) {
        if (bad[i] == 0x11) { bad[i] ^= 0xff; break; }
    }
    assert(!verify_route_update(bad.data(), bad.size(), adv.pk, adv.id, 0, ts, out, xout));
    // 截断：拒绝
    assert(!verify_route_update(payload.data(), payload.size() - 10, adv.pk, adv.id, 0, ts, out, xout));
    // 空 entries 合法
    auto empty = build_route_update(adv, base + 600, {}, {});
    assert(verify_route_update(empty.data(), empty.size(), adv.pk, adv.id, base + 500, ts, out, xout));
    assert(ts == base + 600 && out.empty() && xout.empty());
}

// 改进 8：毒化逆转通告内容
static void test_poison_reverse_advertisement() {
    NodeId self = make_id(0x01), x = make_id(0x0b), y = make_id(0x0c), d = make_id(0x0d);
    RouteTable t;
    assert(t.learn(d, x, 3));  // d 经 x 学到，3 跳
    std::vector<NodeId> one_hop = {x, y};

    // 向 x 通告：下一跳为 x 的路由以 kMaxHops 毒化回告；x 与 self 省略
    auto adv_x = route_build_advertisement(self, x, one_hop, t, {});
    assert(has_entry(adv_x, d, kMaxHops));
    assert(has_entry(adv_x, y, 1));
    assert(!has_entry(adv_x, x, 1) && !has_entry(adv_x, self, 1));
    assert(!has_entry(adv_x, d, 3));  // 不再以真实跳数回告（水平分割的替代）

    // 向 y 通告：正常跳数；x 记 1 跳
    auto adv_y = route_build_advertisement(self, y, one_hop, t, {});
    assert(has_entry(adv_y, d, 3));
    assert(has_entry(adv_y, x, 1));

    // 触发更新：poisoned 中的失效目的以 kMaxHops 通告给所有人
    std::set<NodeId> poisoned = {d};
    RouteTable empty_t;
    auto adv_p = route_build_advertisement(self, y, one_hop, empty_t, poisoned);
    assert(has_entry(adv_p, d, kMaxHops));

    // 一致性兜底：poisoned 目的已重新学到路由/又一跳可达 => 不发不可达
    auto adv_r = route_build_advertisement(self, y, one_hop, t, poisoned);
    assert(!has_entry(adv_r, d, kMaxHops));
    assert(has_entry(adv_r, d, 3));
    std::set<NodeId> poisoned2 = {x};
    auto adv_o = route_build_advertisement(self, y, one_hop, t, poisoned2);
    assert(!has_entry(adv_o, x, kMaxHops));
}

// 改进 8：收到不可达通告删除路由（仅当路由正是经通告者学到）
static void test_unreachable_withdrawal() {
    NodeId self = make_id(0x01), b = make_id(0x0b), c = make_id(0x0c), d = make_id(0x0d);
    RouteTable t;
    assert(t.learn(d, b, 2));
    auto no_direct = [](const NodeId&) { return false; };

    // 非学习来源的不可达通告：不删（防误伤）
    auto r1 = route_apply_entry(t, self, c, {d, kMaxHops}, no_direct);
    assert(!r1.changed && !r1.removed && t.find(d) != nullptr);
    // 学习来源的不可达通告：删除
    auto r2 = route_apply_entry(t, self, b, {d, kMaxHops}, no_direct);
    assert(r2.changed && r2.removed && t.find(d) == nullptr);
    // 对不存在的目的发不可达：无变化
    auto r3 = route_apply_entry(t, self, b, {d, kMaxHops}, no_direct);
    assert(!r3.changed && !r3.removed);
    // 普通条目：跳数 +1 学习
    auto r4 = route_apply_entry(t, self, b, {d, 2}, no_direct);
    assert(r4.changed && !r4.removed && r4.hops == 3 && t.find(d)->hops == 3);
    // Direct 直连目的：忽略
    auto direct_d = [&](const NodeId& id) { return id == d; };
    auto r5 = route_apply_entry(t, self, b, {d, 1}, direct_d);
    assert(!r5.changed && t.find(d)->hops == 3);
    // dest == self / dest == adv：忽略
    assert(!route_apply_entry(t, self, b, {self, 1}, no_direct).changed);
    assert(!route_apply_entry(t, self, b, {b, 1}, no_direct).changed);

    // 改进 11：最优被撤回但存在次优 => 次优回填（backup），不判死不传播毒化
    RouteTable t2;
    assert(t2.learn(d, b, 2));
    assert(!t2.learn(d, c, 5));
    auto r6 = route_apply_entry(t2, self, b, {d, kMaxHops}, no_direct);
    assert(r6.changed && !r6.removed && r6.backup && r6.hops == 5);
    assert(t2.find(d)->next_hop == c && t2.find(d)->hops == 5);
    // 非最优下一跳的撤回：最优不受影响（无变化）
    assert(t2.learn(d, b, 2));
    auto r7 = route_apply_entry(t2, self, c, {d, kMaxHops}, no_direct);
    assert(!r7.changed && !r7.removed && !r7.backup);
    assert(t2.find(d)->next_hop == b && t2.find(d)->hops == 2);
}

// 改进 11：ExitPathBook——出口候选按通告者分别记录跳数，有效跳数取最小
static void test_exit_path_book() {
    NodeId x = make_id(0x0b), y = make_id(0x0c);
    ExitPathBook book;
    assert(book.empty() && book.best_hops() == kMaxHops);
    book.update(x, 3);
    book.update(y, 5);
    assert(book.best_hops() == 3 && book.size() == 2);
    // 后到的更差宣告不覆盖更优（修复 last-writer-wins）
    book.update(y, 5);
    assert(book.best_hops() == 3);
    // 最优通告者撤回 => 次优回填；重复撤回返回 false
    assert(book.remove_via(x));
    assert(book.best_hops() == 5);
    assert(!book.remove_via(x));
    // 过期：只清超时记录
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    book.update(y, 4);
    assert(book.expire(std::chrono::milliseconds(10)) == 0);
    assert(book.best_hops() == 4);
    assert(book.expire(std::chrono::milliseconds(0)) == 1);
    assert(book.empty() && book.best_hops() == kMaxHops);
}

// 改进 8：防环收敛模拟——链式拓扑 A-B-C-X，C 失去 X 后毒化逆转 + 触发更新
// 使全网快速删除到 X 的路由，且无计数到无穷大（X 的跳数永不增长）
namespace {
struct SimNode {
    NodeId self;
    RouteTable rt;
    std::vector<NodeId> one_hop;  // 一跳邻接（对应 Direct/Relayed peer）
    std::set<NodeId> poisoned;    // 毒化持有集（对应 edge 的 poisoned_routes_）
};

// src 向 dst 发一轮通告，dst 逐条应用（镜像 edge 的处理逻辑）
void sim_advertise(const SimNode& src, SimNode& dst) {
    auto entries = route_build_advertisement(src.self, dst.self, src.one_hop, src.rt,
                                             src.poisoned);
    for (const auto& e : entries) {
        auto res = route_apply_entry(dst.rt, dst.self, src.self, e,
                                     [&](const NodeId& id) {
                                         for (const auto& o : dst.one_hop) {
                                             if (o == id) return true;
                                         }
                                         return false;
                                     });
        if (res.removed)
            dst.poisoned.insert(e.dest);  // 不可达继续传播（触发更新）
        else if (res.changed)
            dst.poisoned.erase(e.dest);   // 重新学到，停止毒化
    }
}
} // namespace

static void test_loop_convergence() {
    NodeId a = make_id(0x0a), b = make_id(0x0b), c = make_id(0x0c), x = make_id(0x0e);
    SimNode A{a, {}, {b}, {}}, B{b, {}, {a, c}, {}}, C{c, {}, {b, x}, {}};

    // 初始收敛（C 把一跳的 X 通告给 B，B 再通告给 A）
    for (int i = 0; i < 5; i++) {
        sim_advertise(C, B);
        sim_advertise(B, A);
        sim_advertise(A, B);
        sim_advertise(B, C);
    }
    assert(B.rt.find(x) != nullptr && B.rt.find(x)->next_hop == c && B.rt.find(x)->hops == 2);
    assert(A.rt.find(x) != nullptr && A.rt.find(x)->next_hop == b && A.rt.find(x)->hops == 3);

    // 毒化逆转：A 到 X 的路由经 B，A 回告 B 的通告里 X 必为不可达
    auto adv_ab = route_build_advertisement(A.self, B.self, A.one_hop, A.rt, A.poisoned);
    assert(has_entry(adv_ab, x, kMaxHops));

    // 断链：C 失去 X（一跳邻接失效 => 本地毒化持有，对应 edge 的 poison_route）
    C.one_hop = {b};
    C.poisoned.insert(x);

    // 断链后逐轮交换；记录每轮结束时的收敛状态
    int converged_round = -1;
    for (int round = 1; round <= 6; round++) {
        sim_advertise(C, B);
        sim_advertise(B, A);
        sim_advertise(A, B);
        sim_advertise(B, C);
        if (converged_round < 0 && A.rt.find(x) == nullptr && B.rt.find(x) == nullptr &&
            C.rt.find(x) == nullptr)
            converged_round = round;
    }
    // 快速收敛（2 轮内全清，远小于 60s 过期），且之后不再复活（无计数到无穷大）
    assert(converged_round > 0 && converged_round <= 2);
    assert(A.rt.find(x) == nullptr && B.rt.find(x) == nullptr && C.rt.find(x) == nullptr);
    // A/C 之间经 B 的路由不受影响（X 的失效不误伤其他目的）
    assert(A.rt.find(c) != nullptr && C.rt.find(a) != nullptr);
}

int main() {
    test_route_learn();
    test_route_backup_backfill();
    test_route_remove_and_expire();
    test_route_update_sign();
    test_poison_reverse_advertisement();
    test_unreachable_withdrawal();
    test_exit_path_book();
    test_loop_convergence();
    std::printf("all routing tests passed\n");
    return 0;
}
