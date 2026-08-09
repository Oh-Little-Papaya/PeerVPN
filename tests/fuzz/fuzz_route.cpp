// fuzz 目标：ROUTE_UPDATE 解析（crypto::verify_route_update）——TLV 条目解析 +
// 时间戳防重放判断；验签通过时顺带把条目喂给路由表（覆盖 learn 的边界 hops 值）。

#include "fuzz_common.h"

#include "crypto.h"
#include "routing.h"

using namespace pvpn;

struct Ctx {
    Identity adv;  // 通告者
    Ctx() { adv = generate_identity(); }
};

static Ctx& ctx() {
    static Ctx c;
    return c;
}

static void fn(const uint8_t* d, size_t n) {
    Ctx& c = ctx();
    uint64_t ts = 0;
    std::vector<RouteEntry> entries, exits;
    std::vector<SubnetEntry> subnets;
    // last_accepted_ts 分别取 0 与接近上限值，覆盖时间戳比较两条路径
    if (verify_route_update(d, n, c.adv.pk, c.adv.id, 0, ts, entries, exits, subnets)) {
        RouteTable rt;
        NodeId next_hop{};
        next_hop.fill(0x77);
        for (const auto& e : entries) rt.learn(e.dest, next_hop, e.hops);
        for (const auto& e : exits) rt.learn(e.dest, next_hop, e.hops);
    }
    uint64_t ts2 = 0;
    std::vector<RouteEntry> e2, x2;
    std::vector<SubnetEntry> s2;
    verify_route_update(d, n, c.adv.pk, c.adv.id, 0xffffffffffffff00ull, ts2, e2, x2, s2);
}

static std::vector<std::vector<uint8_t>> make_seeds() {
    Ctx& c = ctx();
    std::vector<RouteEntry> entries(3), exits(1);
    for (auto& e : entries) {
        e.dest.fill(0x44);
        e.dest[15] = e.hops;
    }
    entries[0].hops = 1;
    entries[1].hops = 15;
    entries[2].hops = 16;  // 毒化逆转的不可达标记
    exits[0].dest.fill(0x55);
    exits[0].hops = 2;

    std::vector<SubnetEntry> subnets(2);
    subnets[0].origin.fill(0x66);
    subnets[0].is_v6 = false;
    subnets[0].net = {192, 168, 50, 0};
    subnets[0].prefix = 24;
    subnets[0].hops = 1;
    subnets[1].origin.fill(0x66);
    subnets[1].is_v6 = true;
    subnets[1].net = {0xfd, 0x00, 0x50};
    subnets[1].prefix = 64;
    subnets[1].hops = 3;

    std::vector<std::vector<uint8_t>> seeds;
    seeds.push_back(build_route_update(c.adv, 1700000000000ull, entries, exits, subnets));
    seeds.push_back(build_route_update(c.adv, 1, {}, {}, {}));  // 空通告（撤销全部）
    return seeds;
}

int main(int argc, char** argv) {
    return fuzz::run(argc, argv, "route", make_seeds(), fn);
}
