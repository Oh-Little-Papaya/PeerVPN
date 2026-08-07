// M5 路由单元测试：距离矢量路由表学习/替换/过期/级联 + ROUTE_UPDATE 签名校验。

#include <cassert>
#include <cstdio>
#include <thread>

#include "../src/crypto.h"
#include "../src/routing.h"

using namespace pvpn;

static NodeId make_id(uint8_t seed) {
    NodeId id{};
    for (size_t i = 0; i < id.size(); i++) id[i] = static_cast<uint8_t>(seed + i);
    return id;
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
    // 同一下一跳跳数变化：接受（视为下一跳的权威更新）
    assert(t.learn(c, b, 3));
    assert(t.find(c)->hops == 3);
    // 不同下一跳但更差：拒绝
    assert(!t.learn(c, d, 5));
    assert(t.find(c)->next_hop == b);
    // 不同下一跳且更优：替换
    assert(t.learn(c, d, 1));
    assert(t.find(c)->next_hop == d && t.find(c)->hops == 1);
    // 跳数超限：拒绝
    assert(!t.learn(a, b, kMaxHops + 1));
    assert(t.find(a) == nullptr);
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
    // 过期
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    assert(t.expire(std::chrono::seconds(0)) == 1);
    assert(t.find(a) == nullptr);
    assert(t.size() == 0);
}

static void test_route_update_sign() {
    Identity adv = generate_identity();
    Identity other = generate_identity();
    std::vector<RouteEntry> entries = {{make_id(0x11), 1}, {make_id(0x22), 2}};
    std::vector<RouteEntry> exits = {{make_id(0xee), 0}};

    auto payload = build_route_update(adv, 1000, entries, exits);
    uint32_t ts = 0;
    std::vector<RouteEntry> out, xout;
    // 正常验签
    assert(verify_route_update(payload.data(), payload.size(), adv.pk, adv.id, 0, ts, out, xout));
    assert(ts == 1000);
    assert(out.size() == 2 && out[0].dest == entries[0].dest && out[0].hops == 1 &&
           out[1].hops == 2);
    assert(xout.size() == 1 && xout[0].dest == exits[0].dest && xout[0].hops == 0);
    // 时间戳不单调（重放旧通告）：拒绝
    assert(!verify_route_update(payload.data(), payload.size(), adv.pk, adv.id, 1000, ts, out, xout));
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
    auto empty = build_route_update(adv, 1001, {}, {});
    assert(verify_route_update(empty.data(), empty.size(), adv.pk, adv.id, 1000, ts, out, xout));
    assert(ts == 1001 && out.empty() && xout.empty());
}

int main() {
    test_route_learn();
    test_route_remove_and_expire();
    test_route_update_sign();
    std::printf("all routing tests passed\n");
    return 0;
}
