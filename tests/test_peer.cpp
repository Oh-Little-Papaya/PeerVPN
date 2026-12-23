// 改进 5+6 单元测试：打洞候选地址合并（去重/上限/置顶）与端口预测喷扫端口生成逻辑。

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <random>
#include <set>

#include "../src/peer.h"
#include "../src/transport.h"

using namespace pvpn;

static sockaddr_storage test_addr(const char* ip, uint16_t port) {
    uint32_t v4 = 0;
    assert(ip_from_string(ip, v4));
    return make_addr(v4, port);
}

// v6 地址（改进 16：候选地址支持 v6）
static sockaddr_storage test_addr6(const char* ip, uint16_t port) {
    std::array<uint8_t, 16> v6{};
    assert(ip6_from_string(ip, v6));
    return make_addr6(v6, port);
}

// 改进 6：候选地址合并——primary 置顶、去重、上限
static void test_merge_candidate_addrs() {
    auto pub = test_addr("203.0.113.5", 40000);
    auto lan1 = test_addr("192.168.1.11", 40000);
    auto lan2 = test_addr("192.168.2.11", 40000);

    // 基本合并：primary 置顶，extra 按序追加
    auto m = merge_candidate_addrs(pub, {lan1, lan2});
    assert(m.size() == 3);
    assert(addr_equal(m[0], pub));
    assert(addr_equal(m[1], lan1));
    assert(addr_equal(m[2], lan2));

    // 去重：extra 与 primary 相同、extra 内部重复都只保留一份
    m = merge_candidate_addrs(pub, {pub, lan1, lan1});
    assert(m.size() == 2);
    assert(addr_equal(m[0], pub));
    assert(addr_equal(m[1], lan1));

    // 无效地址（0.0.0.0）跳过
    m = merge_candidate_addrs(pub, {test_addr("0.0.0.0", 40000), lan1});
    assert(m.size() == 2);
    assert(addr_equal(m[1], lan1));

    // 上限：超出 kMaxCandidateAddrs 的候选被截断
    std::vector<sockaddr_storage> many;
    for (size_t i = 0; i < kMaxCandidateAddrs + 5; i++)
        many.push_back(test_addr("192.168.3.11", static_cast<uint16_t>(50000 + i)));
    m = merge_candidate_addrs(pub, many);
    assert(m.size() == kMaxCandidateAddrs);
    assert(addr_equal(m[0], pub));

    // 无 extra：只剩 primary
    m = merge_candidate_addrs(pub, {});
    assert(m.size() == 1);
    assert(addr_equal(m[0], pub));

    // 改进 16：v6 候选地址参与合并（v4/v6 混合、各自去重；:: 为无效地址被跳过）
    auto pub6 = test_addr6("2001:db8::5", 40000);
    auto lan6 = test_addr6("fd00:1::11", 40000);
    m = merge_candidate_addrs(pub6, {lan6, lan6, lan1, test_addr6("::", 40000)});
    assert(m.size() == 3);
    assert(addr_equal(m[0], pub6));
    assert(addr_equal(m[1], lan6));
    assert(addr_equal(m[2], lan1));
    // v4/v6 不同 family 即使端口相同也不算重复
    m = merge_candidate_addrs(pub, {pub6});
    assert(m.size() == 2);
}

// 改进 5：喷扫端口生成——round 0 为 base 附近窗口，后续轮确定性伪随机
static void test_spray_ports() {
    // round 0：恰好 base±1..±32 共 64 个端口，不含 base 本身
    auto r0 = spray_ports(40000, 0, 12345);
    assert(r0.size() == kSprayPortsPerRound);
    std::set<uint16_t> s0(r0.begin(), r0.end());
    assert(s0.size() == r0.size());  // 无重复
    assert(s0.count(40000) == 0);
    for (uint32_t d = 1; d <= 32; d++) {
        assert(s0.count(40000 + d) == 1);
        assert(s0.count(40000 - d) == 1);
    }

    // round 0 边界：base 靠近下限时低端越界端口被跳过（不环绕、不产生保留端口）
    // base=1025：低端仅 d=1（1024）合法，d>=2 的低端端口全部跳过；高端正常
    auto r0b = spray_ports(1025, 0, 12345);
    for (uint16_t p : r0b) assert(p >= 1024);
    std::set<uint16_t> s0b(r0b.begin(), r0b.end());
    assert(s0b.size() == r0b.size());
    assert(s0b.count(1024) == 1);   // base-1，恰好还在合法段内
    assert(s0b.count(1023) == 0);   // 越界，不得出现
    assert(s0b.count(1026) == 1);   // base+1 正常

    // 伪随机轮：确定性——同 (base, round, seed) 输出完全相同
    auto r1a = spray_ports(40000, 1, 0xdeadbeef);
    auto r1b = spray_ports(40000, 1, 0xdeadbeef);
    assert(r1a == r1b);
    assert(r1a.size() == kSprayPortsPerRound);
    std::set<uint16_t> s1(r1a.begin(), r1a.end());
    assert(s1.size() == r1a.size());  // 无重复
    assert(s1.count(40000) == 0);     // 不含 base
    for (uint16_t p : r1a) assert(p >= 1024);

    // 不同 seed / 不同 round 输出不同（各 peer / 各轮喷不同端口段）
    auto r1c = spray_ports(40000, 1, 0x12345678);
    auto r2 = spray_ports(40000, 2, 0xdeadbeef);
    assert(r1a != r1c);
    assert(r1a != r2);
}

// 改进 6：find_by_addr 也匹配候选地址（识别"包来自已知 peer 而非第三方转发"）
static void test_find_by_addr_candidates() {
    PeerTable peers;
    NodeId id{};
    for (size_t i = 0; i < id.size(); i++) id[i] = static_cast<uint8_t>(0xa0 + i);
    Ed25519Pk pk{};
    auto pub = test_addr("203.0.113.9", 40000);
    peers.upsert(id, 0x0a000002, pub, pk);
    auto lan = test_addr("192.168.5.11", 40000);
    peers.update_candidates(*peers.find_by_id(id), merge_candidate_addrs(pub, {lan}));

    assert(peers.find_by_addr(pub) != nullptr);  // 主地址
    assert(peers.find_by_addr(lan) != nullptr);  // 候选地址
    assert(peers.find_by_addr(test_addr("192.168.5.12", 40000)) == nullptr);
    assert(peers.find_by_addr(test_addr("192.168.5.11", 40001)) == nullptr);
}

// 改进 14：supernode 注册过期——60s 未注册（last_seen 超时）从注册表删除
static void test_peer_expire() {
    PeerTable peers;
    NodeId a{};
    for (size_t i = 0; i < a.size(); i++) a[i] = static_cast<uint8_t>(0xa0 + i);
    NodeId b{};
    for (size_t i = 0; i < b.size(); i++) b[i] = static_cast<uint8_t>(0xb0 + i);
    Ed25519Pk pk{};
    peers.upsert(a, 0x0a000002, test_addr("192.0.2.1", 40000), pk);
    peers.upsert(b, 0x0a000003, test_addr("192.0.2.2", 40000), pk);
    assert(peers.size() == 2);

    // 都在 60s 内注册过：不过期
    assert(peers.expire(std::chrono::seconds(60)) == 0);
    assert(peers.size() == 2);

    // b 的 last_seen 拨回 61s 前：只删 b，a 保留；再次 expire 幂等
    peers.find_by_id(b)->last_seen =
        std::chrono::steady_clock::now() - std::chrono::seconds(61);
    assert(peers.expire(std::chrono::seconds(60)) == 1);
    assert(peers.size() == 1);
    assert(peers.find_by_id(a) != nullptr);
    assert(peers.find_by_id(b) == nullptr);
    assert(peers.expire(std::chrono::seconds(60)) == 0);
}

// 改进 14：PEER_QUERY 查找——按 node_id / vip 两种索引，查不到返回空
static void test_peer_lookup() {
    PeerTable peers;
    NodeId id{};
    for (size_t i = 0; i < id.size(); i++) id[i] = static_cast<uint8_t>(0xc0 + i);
    Ed25519Pk pk{};
    auto addr = test_addr("192.0.2.9", 40000);
    peers.upsert(id, 0x0a000007, addr, pk);

    // 按 node_id 查（PEER_QUERY 的 NODE_ID 分支）
    const Peer* p = peers.find_by_id(id);
    assert(p != nullptr && p->vip == 0x0a000007);
    assert(addr_equal(p->addr, addr));
    // 按 vip 查（PEER_QUERY 的 VIRTUAL_IP 分支）
    const Peer* q = peers.find_by_vip(0x0a000007);
    assert(q != nullptr && q->id == id);
    // 查不到：node_id / vip 均返回空（supernode 回 0 条 PEER_INFO）
    NodeId other{};
    assert(peers.find_by_id(other) == nullptr);
    assert(peers.find_by_vip(0x0a000099) == nullptr);
}

// 改进 14：中继源端认证边界——候选地址不算注册通道（补充 test_ctrlsec 的基本边界）：
// 包来自 peer 的打洞候选地址（非注册主地址）时，中继认证必须拒绝
static void test_relay_source_ok_candidates() {
    PeerTable peers;
    NodeId id{};
    for (size_t i = 0; i < id.size(); i++) id[i] = static_cast<uint8_t>(0xd0 + i);
    Ed25519Pk pk{};
    auto pub = test_addr("203.0.113.20", 40000);
    peers.upsert(id, 0x0a000008, pub, pk);
    auto lan = test_addr("192.168.8.20", 40000);
    peers.update_candidates(*peers.find_by_id(id), merge_candidate_addrs(pub, {lan}));

    // find_by_addr 认候选地址（识别转发来源），但中继认证只认注册主地址
    assert(peers.find_by_addr(lan) != nullptr);
    assert(relay_source_ok(peers, id, pub));    // 注册主地址：放行
    assert(!relay_source_ok(peers, id, lan));   // 候选地址：拒绝（不是注册通道）
}

// 改进 16：地址字符串解析——v4 "ip:port" 与 v6 "[ip]:port" 两种格式、往返与非法输入
static void test_parse_addr_v6() {
    sockaddr_storage a{};
    assert(parse_addr("1.2.3.4:9000", a));
    assert(!addr_is_v6(a) && addr_port(a) == 9000);
    assert(addr_to_string(a) == "1.2.3.4:9000");

    assert(parse_addr("[::]:9000", a));
    assert(addr_is_v6(a) && addr_port(a) == 9000);
    assert(addr_to_string(a) == "[::]:9000");

    assert(parse_addr("[2001:db8::1]:9000", a));
    assert(addr_is_v6(a));
    assert(addr_to_string(a) == "[2001:db8::1]:9000");
    // 与 make_addr6 构造的同一地址相等
    std::array<uint8_t, 16> v6{};
    assert(ip6_from_string("2001:db8::1", v6));
    assert(addr_equal(a, make_addr6(v6, 9000)));

    // 非法输入全部拒绝
    assert(!parse_addr("2001:db8::1:9000", a));   // 不带方括号无法区分端口
    assert(!parse_addr("[2001:db8::1]", a));      // 缺端口
    assert(!parse_addr("[2001:db8::1]:99999", a));
    assert(!parse_addr("1.2.3.4:0x10", a));
    assert(!parse_addr("", a));
    assert(!parse_addr("1.2.3.4: 9000", a));
    assert(!parse_addr("1.2.3.4:+9000", a));
    assert(!parse_addr(std::string("1.2.3.4:9\0x", 11), a));

    // AddrCand 互转往返（v4/v6）
    auto c4 = addr_to_cand(make_addr(0x0a000002, 40000));
    assert(!c4.is_v6 && c4.port == 40000);
    assert(addr_equal(addr_from_cand(c4), make_addr(0x0a000002, 40000)));
    auto c6 = addr_to_cand(make_addr6(v6, 40000));
    assert(c6.is_v6 && c6.port == 40000);
    assert(addr_equal(addr_from_cand(c6), make_addr6(v6, 40000)));
}

// 改进 16：v6 路由查找——TUN 读出 v6 包后按低 32 位反推 v4 vip，走既有 find_by_vip 索引
static void test_v6_route_lookup() {
    PeerTable peers;
    NodeId id{};
    for (size_t i = 0; i < id.size(); i++) id[i] = static_cast<uint8_t>(0xe0 + i);
    Ed25519Pk pk{};
    peers.upsert(id, 0x0a000203, test_addr("203.0.113.30", 40000), pk);  // vip = 10.0.2.3

    std::array<uint8_t, 16> pool{};
    assert(ip6_from_string("fd00:10::", pool));
    pool = ip6_mask_prefix(pool, 64);
    // peer 的 v6 虚拟地址 -> 低 32 位 -> v4 vip -> find_by_vip 命中同一 peer
    auto vip6 = vip6_from_vip4(pool, 0x0a000203);
    assert(ip6_in_pool(vip6, pool, 64));
    uint32_t vip4 = vip4_from_vip6(vip6);
    const Peer* p = peers.find_by_vip(vip4);
    assert(p != nullptr && p->id == id);
    // 池外 v6 地址（出访流量）不做 vip 反查——调用方按出口节点处理
    std::array<uint8_t, 16> ext{};
    assert(ip6_from_string("2001:db8::1", ext));
    assert(!ip6_in_pool(ext, pool, 64));
}

// 重注册、漫游换址和过期后，VIP 索引必须始终与主表一致。
static void test_vip_index() {
    PeerTable peers;
    const PeerTable& view = peers;
    auto addr = test_addr("192.0.2.1", 9000);
    NodeId a{1}, b{2};
    auto& second = peers.upsert(b, 7, addr, {});
    auto& first = peers.upsert(a, 7, addr, {});
    assert(view.find_by_vip(7) == &first);
    peers.upsert(a, 8, addr, {});
    assert(peers.find_by_vip(7) == &second);
    assert(peers.find_by_vip(8) == &first);
    peers.update_vip(first, 9);
    assert(view.find_by_vip(8) == nullptr);
    assert(view.find_by_vip(9) == &first);
    first.last_seen -= std::chrono::seconds(61);
    assert(peers.expire(std::chrono::seconds(60)) == 1);
    assert(peers.find_by_vip(9) == nullptr);
    assert(peers.find_by_vip(7) == &second);
}

// 有序主表作为独立参照。覆盖扩容、重复地址、主地址与候选互换，以及批量过期。
static void test_peer_indexes() {
    PeerTable table;
    std::mt19937 rng(9);
    auto endpoint = [](unsigned i) {
        if (i % 2) return make_addr(0xc0000200 + i, 9000 + i);
        std::array<uint8_t, 16> v6{0xfd, 0xab};
        v6.back() = uint8_t(i);
        return make_addr6(v6, 9000 + i);
    };
    std::array<NodeId, 128> ids{};
    for (auto& id : ids) {
        for (auto& b : id) b = uint8_t(rng());
        table.upsert(id, rng() % 64, endpoint(rng() % 64), {});
    }
    for (unsigned step = 0; step < 1200; ++step) {
        const auto& id = ids[rng() % ids.size()];
        Peer* p = table.find_by_id(id);
        if (!p) p = &table.upsert(id, rng() % 64, endpoint(rng() % 64), {});
        assert(p->id == id);
        switch (rng() % 5) {
            case 0: table.update_vip(*p, rng() % 64); break;
            case 1: table.update_addr(*p, endpoint(rng() % 64)); break;
            case 2: table.update_candidates(*p, {p->addr, endpoint(rng() % 64)}); break;
            case 3: table.update_candidates(*p, {}); break;
            default:
                p->last_seen -= std::chrono::seconds(120);
                assert(table.expire(std::chrono::seconds(60)) == 1);
                assert(table.find_by_id(id) == nullptr);
        }
        if (step % 10 != 0) continue;
        for (unsigned i = 0; i < 65; ++i) {
            auto addr = endpoint(i);
            const Peer* by_vip = nullptr;
            const Peer* by_addr = nullptr;
            for (const auto& [key, item] : table.entries()) {
                if (!by_vip && item.vip == i) by_vip = &item;
                if (by_addr) continue;
                if (addr_equal(item.addr, addr)) by_addr = &item;
                for (const auto& candidate : item.cand_addrs)
                    if (addr_equal(candidate, addr)) by_addr = &item;
            }
            assert(table.find_by_vip(i) == by_vip);
            assert(table.find_by_addr(addr) == by_addr);
        }
    }
    const auto count = table.size();
    assert(table.expire(std::chrono::seconds(-1)) == count);
    for (unsigned i = 0; i < 64; ++i) {
        assert(!table.find_by_vip(i));
        assert(!table.find_by_addr(endpoint(i)));
    }
}

int main() {
    test_peer_indexes();
    test_merge_candidate_addrs();
    test_spray_ports();
    test_find_by_addr_candidates();
    test_peer_expire();
    test_peer_lookup();
    test_vip_index();
    test_relay_source_ok_candidates();
    test_parse_addr_v6();
    test_v6_route_lookup();
    std::printf("all peer tests passed\n");
    return 0;
}
