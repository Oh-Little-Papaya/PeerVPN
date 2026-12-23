// M5 路由单元测试：距离矢量路由表学习/替换/过期/级联 + ROUTE_UPDATE 签名校验。
// 改进 8：毒化逆转通告内容、不可达通告删除路由、断链后防环收敛模拟。
// 改进 9：ROUTE_UPDATE 时间戳毫秒级——同秒不同毫秒都接受、回退拒绝。
// 改进 11：多路径记录——最优消失回填次优、撤回只影响该通告者的记录、ExitPathBook。
// 改进 23：子网路由簿（学习/撤销/冲突选择/最长前缀匹配/级联/过期）+ 网段条目签名覆盖。

#include <algorithm>
#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <map>
#include <random>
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

// 改进 23：构造 v4 网段通告条目（net 主机序）
static SubnetEntry make_subnet(const NodeId& origin, uint32_t net_host, int prefix, uint8_t hops) {
    SubnetEntry e;
    e.origin = origin;
    e.is_v6 = false;
    uint32_t be = htonl(net_host);
    std::memcpy(e.net.data(), &be, 4);
    e.prefix = static_cast<uint8_t>(prefix);
    e.hops = hops;
    return e;
}

// 改进 23：构造 v6 网段通告条目（net = seed 00::，如 0xfd -> fd00::/64）
static SubnetEntry make_subnet6(const NodeId& origin, uint8_t seed, int prefix, uint8_t hops) {
    SubnetEntry e;
    e.origin = origin;
    e.is_v6 = true;
    e.net[0] = seed;
    e.prefix = static_cast<uint8_t>(prefix);
    e.hops = hops;
    return e;
}

// 改进 23：子网路由簿——学习/跳数传播/撤销（分通告者）/多 origin 冲突选择/
// 最长前缀匹配/下一跳失联级联/过期
static void test_subnet_routes() {
    NodeId self = make_id(0x01);
    NodeId b = make_id(0x0b), c = make_id(0x0c);    // 通告者（下一跳）
    NodeId r1 = make_id(0x31), r2 = make_id(0x32);  // 两个 origin（宣告同一网段，冲突场景）
    SubnetRouteTable t;
    auto all_reachable = [](const NodeId&) { return true; };

    // 学习：b 通告"经 r1 可到 192.168.50.0/24，hops=1" => 簿中记 hops+1=2
    auto res = t.apply(self, b, make_subnet(r1, 0xc0a83200, 24, 1));
    assert(res.changed && !res.origin_gone);
    SubnetKey sk;
    assert(subnet_key_of(make_subnet(r1, 0xc0a83200, 24, 1), sk));
    assert(t.size() == 1);
    assert(t.best_origin(sk, all_reachable) == r1);
    assert(t.all().at(sk).at(r1).best_hops() == 2);
    // 通告者集合（级联用）
    assert(t.advertisers().size() == 1 && t.advertisers()[0] == b);

    // 自己宣告的条目忽略；/0（留给出口语义）与非法前缀忽略
    assert(!t.apply(self, b, make_subnet(self, 0xc0a83200, 24, 1)).changed);
    assert(!t.apply(self, b, make_subnet(r1, 0xc0a83200, 0, 1)).changed);
    assert(!t.apply(self, b, make_subnet(r1, 0xc0a83200, 33, 1)).changed);
    // 网段地址带主机位：按键掩码规范化（同键刷新）
    assert(t.apply(self, b, make_subnet(r1, 0xc0a83299, 24, 1)).changed);
    assert(t.size() == 1);

    // 冲突：c 通告"经 r2 可到同网段，hops=3" => 两 origin 并存，跳数小者（r1，2 跳）生效
    assert(t.apply(self, c, make_subnet(r2, 0xc0a83200, 24, 3)).changed);
    assert(t.all().at(sk).size() == 2);
    assert(t.best_origin(sk, all_reachable) == r1);
    // 跳数并列取 node_id 小者（r1 < r2，确定性）
    assert(t.apply(self, c, make_subnet(r2, 0xc0a83200, 24, 1)).changed);
    assert(t.best_origin(sk, all_reachable) == r1);
    // 不可达的 origin 不参选：r1 无路径 => 切 r2
    auto r1_down = [&](const NodeId& id) { return id != r1; };
    assert(t.best_origin(sk, r1_down) == r2);

    // 撤销只影响经该通告者的记录：c 撤回 r1 但 r1 只有经 b 的记录 => 无效果
    res = t.apply(self, c, make_subnet(r1, 0xc0a83200, 24, kMaxHops));
    assert(!res.changed && !res.origin_gone);
    // b 撤回 r1 => r1 记录全空消失；r2 不受影响
    res = t.apply(self, b, make_subnet(r1, 0xc0a83200, 24, kMaxHops));
    assert(res.changed && res.origin_gone);
    assert(t.all().at(sk).count(r1) == 0);
    assert(t.best_origin(sk, all_reachable) == r2);
    // c 再撤 r2 => 网段整体消失
    res = t.apply(self, c, make_subnet(r2, 0xc0a83200, 24, kMaxHops));
    assert(res.changed && res.origin_gone);
    assert(t.size() == 0);

    // 多通告者记录同一 origin：最优通告者撤回，次优回填（origin 不消失）
    assert(t.apply(self, b, make_subnet(r1, 0xc0a83200, 24, 1)).changed);
    assert(t.apply(self, c, make_subnet(r1, 0xc0a83200, 24, 5)).changed);
    res = t.apply(self, b, make_subnet(r1, 0xc0a83200, 24, kMaxHops));
    assert(res.changed && !res.origin_gone);
    assert(t.all().at(sk).at(r1).best_hops() == 6);

    // 最长前缀匹配：/24 与 /16 并存时命中更具体的
    assert(t.apply(self, b, make_subnet(r2, 0xc0a80000, 16, 1)).changed);
    SubnetKey m;
    assert(t.match_v4(0xc0a83207, m) && m.prefix == 24);
    assert(t.match_v4(0xc0a80107, m) && m.prefix == 16);
    assert(!t.match_v4(0xc0a90007, m));
    // v6 网段匹配
    assert(t.apply(self, b, make_subnet6(r1, 0xfd, 64, 1)).changed);
    std::array<uint8_t, 16> ip6{};
    ip6[0] = 0xfd;
    ip6[15] = 0x07;
    assert(t.match_v6(ip6, m) && m.is_v6 && m.prefix == 64);
    ip6[0] = 0xfe;
    assert(!t.match_v6(ip6, m));

    // 级联：b 失联 => 经 b 的记录删除（r2/16 与 fd00::/64 仅经 b => origin 消失；
    // r1/24 经 b 的记录已在上面撤回，仅剩经 c 的记录不受影响）
    std::vector<std::pair<SubnetKey, NodeId>> gone;
    assert(t.remove_via(b, &gone) == 2);
    assert(gone.size() == 2);
    assert(t.all().at(sk).at(r1).best_hops() == 6);
    assert(t.size() == 1);

    // origin 判死删除（edge 的 ECHO 存活探测判死时用）：r1 的全部宣告移除
    std::vector<SubnetKey> affected;
    assert(t.remove_origin(r1, &affected) == 1);
    assert(affected.size() == 1 && affected[0] == sk);
    assert(t.size() == 0);

    // 过期：重学一条，超时后 origin 与网段消失
    assert(t.apply(self, c, make_subnet(r2, 0xc0a83200, 24, 1)).changed);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    gone.clear();
    assert(t.expire(std::chrono::milliseconds(10), &gone) == 1);
    assert(gone.size() == 1 && gone[0].second == r2);
    assert(t.size() == 0);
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

// 用独立的逐条比较核对缓存，覆盖乱序到达、同跳数、原最优变差、删除和刷新。
static void test_route_cache() {
    RouteTable t;
    const NodeId dest = make_id(0x80);
    std::map<NodeId, uint8_t> paths;
    auto best = [&] {
        std::pair<uint8_t, NodeId> result{kMaxHops, {}};
        for (const auto& [nh, hops] : paths) result = std::min(result, std::pair{hops, nh});
        return result;
    };
    std::mt19937 rng(42);
    for (int i = 0; i < 2048; ++i) {
        const auto nh = make_id(rng() % 32);
        const auto before = best();
        if (i % 257 == 256) {
            assert(t.expire(std::chrono::milliseconds(-1)) == paths.size());
            paths.clear();
        } else if (rng() % 3 == 0) {
            bool gone = false;
            const bool erased = paths.erase(nh) != 0;
            assert(t.remove_path(dest, nh, gone) == (before != best()));
            assert(gone == (erased && paths.empty()));
        } else {
            uint8_t hops = rng() % (kMaxHops + 1);
            if (hops < kMaxHops) paths[nh] = hops;
            assert(t.learn(dest, nh, hops) == (before != best()));
        }
        auto* r = t.find(dest);
        assert((r == nullptr) == paths.empty());
        if (!r) continue;
        assert(r->dest == dest && std::make_pair(r->hops, r->next_hop) == best());
        auto snapshot = t.list_all();
        size_t j = 0;
        t.for_each_next_hop([&](const NodeId& hop) {
            assert(snapshot.at(j).next_hop == hop && snapshot[j].hops == paths.at(hop));
            if (hop == r->next_hop) assert(snapshot[j].updated == r->updated);
            ++j;
        });
        assert(j == paths.size() && j == snapshot.size());
    }

    // 级联删除的参数可以引用缓存，第一条被清除后仍须正确处理其余目的。
    const auto a = make_id(1), b = make_id(2), c = make_id(3), d = make_id(4);
    RouteTable cascade;
    cascade.learn(c, b, 2);
    cascade.learn(c, a, 2);
    cascade.learn(d, a, 1);
    std::vector<NodeId> gone, changed;
    assert(cascade.remove_via(cascade.find(c)->next_hop, &gone, &changed) == 2);
    assert(gone == std::vector<NodeId>{d} && changed == std::vector<NodeId>{c});
    assert(cascade.find(c)->next_hop == b && !cascade.find(d));
    RouteTable copied = cascade;
    assert(cascade.remove(c) && !cascade.find(c));
    RouteTable moved = std::move(copied);
    assert(moved.find(c)->next_hop == b && moved.list().size() == 1);
    assert(!moved.remove(d) && moved.remove(c) && moved.size() == 0);

    // 乱序学习触发哈希扩容，快照、通告、回填和过期报告仍按目的升序排列。
    RouteTable many;
    std::vector<NodeId> ordered;
    for (unsigned i = 0; i < 64; ++i) {
        auto id = make_id(32 + (i * 37) % 64);
        many.learn(id, b, 4);
        many.learn(id, a, 4);
        ordered.push_back(make_id(32 + i));
    }
    auto snapshot = many.list();
    auto ads = route_build_advertisement(c, a, {}, many, {});
    assert(snapshot.size() == ordered.size() && ads.size() == ordered.size());
    for (size_t i = 0; i < ordered.size(); ++i) {
        assert(snapshot[i].dest == ordered[i] && snapshot[i].next_hop == a);
        assert(ads[i].dest == ordered[i] && ads[i].hops == kMaxHops);
    }
    gone.clear();
    changed.clear();
    assert(many.remove_via(a, &gone, &changed) == ordered.size());
    assert(gone.empty() && changed == ordered);
    assert(many.expire(std::chrono::milliseconds(-1), &gone) == ordered.size());
    assert(gone == ordered && many.size() == 0);
    for (const auto& id : ordered) assert(!many.find(id));
}

// 线性扫描有序路由簿，逐位核对独立的最长前缀索引。未命中时输出参数保持原值。
static void check_lpm(const SubnetRouteTable& t, const SubnetEntry& query) {
    SubnetKey expected{true, {}, 0};
    for (const auto& [sk, origins] : t.all()) {
        assert(!origins.empty());
        if (sk.is_v6 != query.is_v6 || sk.prefix <= expected.prefix) continue;
        int bit = 0;
        while (bit < sk.prefix &&
               !((sk.net[bit / 8] ^ query.net[bit / 8]) & (0x80 >> (bit % 8)))) ++bit;
        if (bit == sk.prefix) expected = sk;
    }
    SubnetKey got{true, {}, 0};
    uint32_t be;
    std::memcpy(&be, query.net.data(), sizeof(be));
    bool found = query.is_v6 ? t.match_v6(query.net, got) : t.match_v4(ntohl(be), got);
    assert(found == (expected.prefix != 0) && got == expected);
}

static void test_subnet_index() {
    const auto self = make_id(1), adv = make_id(2), origin = make_id(3);
    SubnetRouteTable t;
    auto specific = make_subnet(origin, 0x0a0000ff, 32, kMaxHops);
    assert(t.apply(self, adv, make_subnet(origin, 0x0a000000, 8, 1)).changed);
    assert(!t.apply(self, adv, specific).changed);  // 未学习即撤回
    specific.hops = kMaxHops - 1;                    // 传播后超限
    assert(!t.apply(self, adv, specific).changed && t.size() == 1);
    check_lpm(t, specific);
    assert(!t.apply(self, adv, make_subnet6(origin, 0xfd, 129, 1)).changed);

    // 同一长度下的不同网段、非整字节前缀、两种地址族同键以及单主机前缀。
    std::mt19937 rng(123);
    const int lengths[] = {1, 7, 8, 9, 24, 24, 31, 32, 63, 64, 64, 65, 127, 128};
    std::vector<SubnetEntry> samples;
    for (int i = 0; i < 512; ++i) {
        SubnetEntry e;
        e.origin = make_id(10 + rng() % 4);
        e.is_v6 = i % 2;
        e.prefix = lengths[rng() % (e.is_v6 ? 14 : 8)];
        for (auto& byte : e.net) byte = static_cast<uint8_t>(rng());
        if (i < 2) {
            e.net.fill(0);
            e.prefix = 32;
        }
        auto via = make_id(20 + rng() % 4);
        assert(t.apply(self, via, e).changed);
        check_lpm(t, e);
        if (i % 5 == 2) {
            e.hops = kMaxHops;
            assert(t.apply(self, via, e).changed);
            check_lpm(t, e);
        }
        samples.push_back(e);
    }
    auto check_all = [&] {
        for (auto probe : samples) {
            check_lpm(t, probe);
            probe.net[probe.is_v6 ? 15 : 3] ^= 1;
            check_lpm(t, probe);
        }
    };
    check_all();
    assert(t.remove_via(make_id(20)) > 0);
    check_all();
    assert(t.remove_origin(make_id(10)) > 0);
    check_all();
    assert(t.expire(std::chrono::milliseconds(-1)) > 0 && t.size() == 0);
    check_all();
}

static void test_route_update_sign() {
    Identity adv = generate_identity();
    Identity other = generate_identity();
    std::vector<RouteEntry> entries = {{make_id(0x11), 1}, {make_id(0x22), 2}};
    std::vector<RouteEntry> exits = {{make_id(0xee), 0}};
    // 改进 23：网段条目（v4 + v6 各一）
    std::vector<SubnetEntry> subnets = {make_subnet(make_id(0x33), 0xc0a80100, 24, 0),
                                        make_subnet6(make_id(0x44), 0xfd, 64, 2)};

    // 改进 9：时间戳毫秒级
    const uint64_t base = 1700000000000ULL;  // 某秒起点（毫秒）
    auto payload = build_route_update(adv, base, entries, exits, subnets);
    uint64_t ts = 0;
    std::vector<RouteEntry> out, xout;
    std::vector<SubnetEntry> sout;
    // 正常验签
    assert(
        verify_route_update(payload.data(), payload.size(), adv.pk, adv.id, 0, ts, out, xout, sout));
    assert(ts == base);
    assert(out.size() == 2 && out[0].dest == entries[0].dest && out[0].hops == 1 &&
           out[1].hops == 2);
    assert(xout.size() == 1 && xout[0].dest == exits[0].dest && xout[0].hops == 0);
    // 网段条目往返一致（v4/v6 线格式不同，解码后内容不变）
    assert(sout.size() == 2);
    assert(sout[0].origin == subnets[0].origin && !sout[0].is_v6 && sout[0].prefix == 24 &&
           sout[0].hops == 0 && sout[0].net == subnets[0].net);
    assert(sout[1].origin == subnets[1].origin && sout[1].is_v6 && sout[1].prefix == 64 &&
           sout[1].hops == 2 && sout[1].net == subnets[1].net);
    // 同秒不同毫秒的两条通告：后者也被接受（旧秒级格式会误拒）
    auto payload2 = build_route_update(adv, base + 500, entries, exits, subnets);
    assert(verify_route_update(payload2.data(), payload2.size(), adv.pk, adv.id, base, ts, out,
                               xout, sout));
    assert(ts == base + 500);
    // 时间戳回退（重放旧通告）：拒绝
    assert(!verify_route_update(payload.data(), payload.size(), adv.pk, adv.id, base + 500, ts,
                                out, xout, sout));
    assert(!verify_route_update(payload2.data(), payload2.size(), adv.pk, adv.id, base + 500,
                                ts, out, xout, sout));
    // 错误公钥：拒绝
    assert(!verify_route_update(payload.data(), payload.size(), other.pk, adv.id, 0, ts, out,
                                xout, sout));
    // 通告者 id 不符：拒绝
    assert(!verify_route_update(payload.data(), payload.size(), adv.pk, other.id, 0, ts, out,
                                xout, sout));
    // 篡改条目：拒绝
    auto bad = payload;
    for (size_t i = 0; i < bad.size(); i++) {
        if (bad[i] == 0x11) { bad[i] ^= 0xff; break; }
    }
    assert(!verify_route_update(bad.data(), bad.size(), adv.pk, adv.id, 0, ts, out, xout, sout));
    // 篡改网段条目（签名覆盖网段）：拒绝——找到 v4 网段首字节 0xc0 翻转
    auto bad2 = payload;
    for (size_t i = 0; i + 1 < bad2.size(); i++) {
        if (bad2[i] == 0xc0 && bad2[i + 1] == 0xa8) { bad2[i] ^= 0xff; break; }
    }
    assert(!verify_route_update(bad2.data(), bad2.size(), adv.pk, adv.id, 0, ts, out, xout, sout));
    // 截断：拒绝
    assert(!verify_route_update(payload.data(), payload.size() - 10, adv.pk, adv.id, 0, ts, out,
                                xout, sout));
    // 空 entries 合法
    auto empty = build_route_update(adv, base + 600, {}, {}, {});
    assert(verify_route_update(empty.data(), empty.size(), adv.pk, adv.id, base + 500, ts, out,
                               xout, sout));
    assert(ts == base + 600 && out.empty() && xout.empty() && sout.empty());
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
    test_route_cache();
    test_subnet_index();
    test_route_update_sign();
    test_poison_reverse_advertisement();
    test_unreachable_withdrawal();
    test_exit_path_book();
    test_loop_convergence();
    test_subnet_routes();  // 改进 23
    std::printf("all routing tests passed\n");
    return 0;
}
