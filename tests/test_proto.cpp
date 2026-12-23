// proto 编解码单元测试（assert，ctest 集成）

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>

#include "../src/proto.h"

using namespace pvpn;

static NodeId make_id(uint8_t seed) {
    NodeId id{};
    for (size_t i = 0; i < id.size(); i++) id[i] = static_cast<uint8_t>(seed + i);
    return id;
}

// v4 候选地址（ip 主机序）
static AddrCand cand4(uint32_t ip_host, uint16_t port) {
    AddrCand c;
    c.port = port;
    uint32_t be = htonl(ip_host);
    std::memcpy(c.ip.data(), &be, 4);
    return c;
}

// v6 候选地址（字符串字面量）
static AddrCand cand6(const char* ip, uint16_t port) {
    AddrCand c;
    c.is_v6 = true;
    c.port = port;
    bool ok = ip6_from_string(ip, c.ip);
    assert(ok);
    (void)ok;
    return c;
}

static void test_header_roundtrip() {
    Header h;
    h.type = kMsgData;
    h.dst = make_id(0x10);
    h.src = make_id(0xa0);
    h.ttl = 7;
    std::vector<uint8_t> payload = {1, 2, 3, 4, 5};
    auto pkt = encode_packet(h, payload);
    assert(pkt.size() == kHeaderLen + payload.size());
    auto header = encode_header(h);
    assert(header[0] == kMsgData && header[33] == 7);
    assert(std::memcmp(header.data() + 1, h.dst.data(), 16) == 0);
    assert(std::memcmp(header.data() + 17, h.src.data(), 16) == 0);
    assert(std::memcmp(header.data(), pkt.data(), header.size()) == 0);

    Header h2;
    assert(decode_header(pkt.data(), pkt.size(), h2));
    assert(h2.type == kMsgData);
    assert(h2.dst == h.dst);
    assert(h2.src == h.src);
    assert(h2.ttl == 7);
    assert(std::memcmp(pkt.data() + kHeaderLen, payload.data(), payload.size()) == 0);

    // 短包必须拒绝
    assert(!decode_header(pkt.data(), kHeaderLen - 1, h2));
}

static void test_register_roundtrip() {
    NodeId id = make_id(0x01);
    Ed25519Pk pk{};
    for (size_t i = 0; i < pk.size(); i++) pk[i] = static_cast<uint8_t>(0x30 + i);
    std::vector<AddrCand> addrs;

    // 不带 WANT_IP、不带候选地址
    auto p1 = build_register(id, pk, std::nullopt, {});
    NodeId id2{};
    Ed25519Pk pk2{};
    std::optional<uint32_t> want;
    assert(parse_register(p1.data(), p1.size(), id2, pk2, want, addrs));
    assert(id2 == id);
    assert(pk2 == pk);
    assert(!want.has_value());
    assert(addrs.empty());

    // 带 WANT_IP + 两个局域网候选地址（改进 6）+ 一个 v6 候选地址（改进 16）
    uint32_t vip, lan1, lan2;
    assert(ip_from_string("10.0.0.42", vip));
    assert(ip_from_string("192.168.1.11", lan1));
    assert(ip_from_string("192.168.2.11", lan2));
    auto p2 = build_register(id, pk, vip,
                             {cand4(lan1, 40000), cand4(lan2, 40000), cand6("fd00:1::11", 40000)});
    assert(parse_register(p2.data(), p2.size(), id2, pk2, want, addrs));
    assert(id2 == id);
    assert(pk2 == pk);
    assert(want.has_value() && *want == vip);
    assert(addrs.size() == 3);
    assert(addrs[0] == cand4(lan1, 40000));
    assert(addrs[1] == cand4(lan2, 40000));
    assert(addrs[2] == cand6("fd00:1::11", 40000));  // v6 候选经 ADDR6 TLV 往返

    // 空 payload 必须失败
    assert(!parse_register(p1.data(), 0, id2, pk2, want, addrs));
}

static void test_register_ack_roundtrip() {
    uint32_t vip, ip1, ip2;
    assert(ip_from_string("10.0.0.3", vip));
    assert(ip_from_string("172.30.0.11", ip1));
    assert(ip_from_string("172.30.0.12", ip2));

    // supernode 长期公钥（改进 3 起随 ACK 下发，TOFU 用）
    Ed25519Pk sn_pk{};
    for (size_t i = 0; i < sn_pk.size(); i++) sn_pk[i] = static_cast<uint8_t>(0x70 + i);

    std::vector<PeerInfo> peers;
    PeerInfo a;
    a.node_id = make_id(0x11);
    a.vip = vip;
    a.addr = cand4(ip1, 9000);
    for (size_t i = 0; i < a.pk.size(); i++) a.pk[i] = static_cast<uint8_t>(0x40 + i);
    // 改进 6/16：peer a 附带额外候选地址（v4 局域网地址 + v6 地址）
    uint32_t lan;
    assert(ip_from_string("192.168.9.11", lan));
    a.addrs = {cand4(lan, 9000), cand4(ip2, 12345), cand6("fd00:1::12", 23456)};
    PeerInfo b;
    b.node_id = make_id(0x22);
    b.vip = vip + 1;
    b.addr = cand4(ip2, 54321);
    for (size_t i = 0; i < b.pk.size(); i++) b.pk[i] = static_cast<uint8_t>(0x60 + i);
    // 改进 16：peer c 的主地址是 v6（经 PEER_ENTRY6 TLV 往返）
    PeerInfo c;
    c.node_id = make_id(0x33);
    c.vip = vip + 2;
    c.addr = cand6("fd00:1::13", 9000);
    for (size_t i = 0; i < c.pk.size(); i++) c.pk[i] = static_cast<uint8_t>(0x50 + i);
    peers.push_back(a);
    peers.push_back(b);
    peers.push_back(c);

    // 改进 12：ACK 携带地址池网段（非默认网段 + 非 /24 前缀）；
    // 改进 16：ACK 携带 v6 地址池（POOL_CIDR6）
    uint32_t pool_net;
    assert(ip_from_string("10.99.0.0", pool_net));
    PoolV6 pool6;
    assert(ip6_from_string("fd00:10::", pool6.prefix));
    pool6.len = 64;
    auto payload = build_register_ack(vip, sn_pk, pool_net, 16, pool6, peers);

    uint32_t vip2 = 0;
    Ed25519Pk sn_pk2{};
    uint32_t pool_net2 = 0;
    uint8_t pool_prefix2 = 0;
    std::optional<PoolV6> pool6_2;
    std::vector<PeerInfo> peers2;
    assert(parse_register_ack(payload.data(), payload.size(), vip2, sn_pk2, pool_net2,
                              pool_prefix2, pool6_2, peers2));
    assert(vip2 == vip);
    assert(sn_pk2 == sn_pk);
    assert(pool_net2 == pool_net && pool_prefix2 == 16);  // 网段随 ACK 往返
    assert(pool6_2.has_value() && pool6_2->len == 64 &&   // v6 池随 ACK 往返
           pool6_2->prefix == pool6.prefix);
    assert(peers2.size() == 3);
    assert(peers2[0].node_id == a.node_id && peers2[0].vip == a.vip &&
           peers2[0].addr == a.addr && peers2[0].pk == a.pk);
    assert(peers2[0].addrs.size() == 3);
    assert(peers2[0].addrs[0] == cand4(lan, 9000));
    assert(peers2[0].addrs[1] == cand4(ip2, 12345));
    assert(peers2[0].addrs[2] == cand6("fd00:1::12", 23456));
    assert(peers2[1].node_id == b.node_id && peers2[1].vip == b.vip &&
           peers2[1].addr == b.addr && peers2[1].pk == b.pk);
    assert(peers2[1].addrs.empty());  // b 无候选地址
    assert(peers2[2].node_id == c.node_id && peers2[2].vip == c.vip &&
           peers2[2].addr == c.addr && peers2[2].pk == c.pk);

    // 不带 v6 池（旧行为）：pool6 解析结果为空
    auto payload4 = build_register_ack(vip, sn_pk, pool_net, 16, std::nullopt, peers);
    pool6_2.reset();
    assert(parse_register_ack(payload4.data(), payload4.size(), vip2, sn_pk2, pool_net2,
                              pool_prefix2, pool6_2, peers2));
    assert(!pool6_2.has_value());
}

static void test_tlv_reader_robustness() {
    // 截断的 TLV（声明长度 10 但只有 2 字节 value）必须拒绝
    uint8_t bad[] = {kTagNodeId, 0x00, 0x0a, 0x01, 0x02};
    TlvReader r(bad, sizeof(bad));
    uint8_t tag;
    const uint8_t* value;
    uint16_t len;
    assert(!r.next(tag, value, len));

    // 未知 tag 应能被跳过（向后兼容）
    TlvWriter w;
    w.put(0x7f, "xyz", 3);  // 未知 tag
    w.put_u32(kTagVirtualIp, 0x0a000005);
    auto buf = w.buf();
    TlvReader r2(buf.data(), buf.size());
    int seen = 0;
    while (r2.next(tag, value, len)) {
        seen++;
        if (tag == kTagVirtualIp) {
            assert(len == 4);
            uint32_t be;
            std::memcpy(&be, value, 4);
            assert(ntohl(be) == 0x0a000005);
        }
    }
    assert(seen == 2);
}

static void test_peer_query_info_roundtrip() {
    NodeId id = make_id(0x33);
    uint32_t vip;
    assert(ip_from_string("10.0.0.7", vip));

    // 按 node_id 查询
    auto q1 = build_peer_query(id);
    std::optional<NodeId> qid;
    std::optional<uint32_t> qvip;
    assert(parse_peer_query(q1.data(), q1.size(), qid, qvip));
    assert(qid.has_value() && *qid == id);
    assert(!qvip.has_value());

    // 按 vip 查询
    auto q2 = build_peer_query(vip);
    assert(parse_peer_query(q2.data(), q2.size(), qid, qvip));
    assert(qvip.has_value() && *qvip == vip);
    assert(!qid.has_value());

    // 空 payload 必须失败
    assert(!parse_peer_query(q1.data(), 0, qid, qvip));

    // PEER_INFO：空列表合法（未找到）
    Ed25519Pk sn_pk{};
    for (size_t i = 0; i < sn_pk.size(); i++) sn_pk[i] = static_cast<uint8_t>(0x70 + i);
    Ed25519Pk sn_pk2{};
    std::vector<PeerInfo> out;
    auto i0 = build_peer_info(sn_pk, {});
    assert(parse_peer_info(i0.data(), i0.size(), sn_pk2, out));
    assert(sn_pk2 == sn_pk);
    assert(out.empty());

    // 带一条记录（含额外候选地址，改进 6）
    PeerInfo p;
    p.node_id = id;
    p.vip = vip;
    uint32_t ip;
    assert(ip_from_string("172.31.0.11", ip));
    p.addr = cand4(ip, 40000);
    for (size_t i = 0; i < p.pk.size(); i++) p.pk[i] = static_cast<uint8_t>(0x50 + i);
    uint32_t lan;
    assert(ip_from_string("192.168.7.11", lan));
    p.addrs = {cand4(lan, 40000)};
    auto i1 = build_peer_info(sn_pk, {p});
    assert(parse_peer_info(i1.data(), i1.size(), sn_pk2, out));
    assert(sn_pk2 == sn_pk);
    assert(out.size() == 1);
    assert(out[0].node_id == p.node_id && out[0].vip == p.vip && out[0].addr == p.addr &&
           out[0].pk == p.pk);
    assert(out[0].addrs.size() == 1 && out[0].addrs[0] == cand4(lan, 40000));
}

// TLV 畸形输入鲁棒性（改进 14，fuzz 风格手写用例）：截断、长度溢出、零长度、
// 畸形定长字段、未知 node_id 引用，以及对完整报文的穷举单字节翻转/逐长度截断
static void test_tlv_malformed() {
    uint8_t tag;
    const uint8_t* value;
    uint16_t len;

    // TLV 头本身截断（只有 tag / tag+半个 length）
    {
        uint8_t t1[] = {kTagNodeId};
        TlvReader r1(t1, sizeof(t1));
        assert(!r1.next(tag, value, len));
        uint8_t t2[] = {kTagNodeId, 0x00};
        TlvReader r2(t2, sizeof(t2));
        assert(!r2.next(tag, value, len));
    }
    // 声明长度 0xFFFF 但缓冲区只有 2 字节 value
    {
        uint8_t t3[] = {0x7f, 0xff, 0xff, 0x01, 0x02};
        TlvReader r3(t3, sizeof(t3));
        assert(!r3.next(tag, value, len));
    }
    // 零长度 value 合法，游标正常前进，后续 TLV 不受影响
    {
        TlvWriter w;
        w.put(0x7f, "", 0);
        w.put_u32(kTagVirtualIp, 0x0a000005);
        auto buf = w.buf();
        TlvReader r(buf.data(), buf.size());
        assert(r.next(tag, value, len));
        assert(tag == 0x7f && len == 0);
        assert(r.next(tag, value, len));
        assert(tag == kTagVirtualIp && len == 4);
        assert(!r.next(tag, value, len));
    }
    // 畸形 PEER_ENTRY（57B，差一字节）被跳过，VIP/PUBKEY 照常解析
    {
        TlvWriter w;
        w.put_u32(kTagVirtualIp, 0x0a000003);
        uint8_t pk[32] = {0x55};
        w.put(kTagPubkey, pk, sizeof(pk));
        uint8_t entry57[57] = {0xaa};
        w.put(kTagPeerEntry, entry57, sizeof(entry57));
        auto buf = w.buf();
        uint32_t vip = 0, pool_net = 0;
        uint8_t pool_prefix = 0;
        Ed25519Pk sn_pk{};
        std::optional<PoolV6> pool6;
        std::vector<PeerInfo> peers;
        assert(parse_register_ack(buf.data(), buf.size(), vip, sn_pk, pool_net, pool_prefix,
                                  pool6, peers));
        assert(vip == 0x0a000003);
        assert(peers.empty());  // 畸形条目不得半解析出垃圾
    }
    // 畸形 PEER_ADDRS：vlen < 16 / (vlen-16) % 6 != 0 / 引用未知 node_id，全部忽略不崩
    {
        NodeId id = make_id(0x44);
        uint32_t vip, ip;
        assert(ip_from_string("10.0.0.9", vip));
        assert(ip_from_string("172.30.1.9", ip));
        PeerInfo p;
        p.node_id = id;
        p.vip = vip;
        p.addr = cand4(ip, 9000);
        Ed25519Pk sn_pk{};
        sn_pk[0] = 0x66;
        auto buf = build_peer_info(sn_pk, {p});
        // 附加三种畸形 PEER_ADDRS（手工拼接 TLV 头，不借助 writer 的定长封装）
        auto append_tlv = [&buf](uint8_t t, const uint8_t* v, uint16_t vlen) {
            buf.push_back(t);
            buf.push_back(static_cast<uint8_t>(vlen >> 8));
            buf.push_back(static_cast<uint8_t>(vlen & 0xff));
            buf.insert(buf.end(), v, v + vlen);
        };
        uint8_t short_addrs[10] = {0};     // vlen < 16
        append_tlv(kTagPeerAddrs, short_addrs, sizeof(short_addrs));
        uint8_t odd_addrs[20] = {0};       // (20-16) % 6 != 0
        append_tlv(kTagPeerAddrs, odd_addrs, sizeof(odd_addrs));
        // 引用未知 node_id 的合法形状 PEER_ADDRS
        TlvWriter w2;
        w2.put_peer_addrs(make_id(0x99), {cand4(ip, 1234)});
        const auto& extra = w2.buf();
        buf.insert(buf.end(), extra.begin(), extra.end());
        Ed25519Pk sn_pk2{};
        std::vector<PeerInfo> out;
        assert(parse_peer_info(buf.data(), buf.size(), sn_pk2, out));
        assert(out.size() == 1);
        assert(out[0].node_id == id);
        assert(out[0].addrs.empty());  // 畸形候选地址一条都不许挂上来
    }
    // 全垃圾 payload：parse 失败但不崩
    {
        uint8_t garbage[37];
        for (size_t i = 0; i < sizeof(garbage); i++) garbage[i] = static_cast<uint8_t>(i * 7);
        NodeId id{};
        Ed25519Pk pk{};
        std::optional<uint32_t> want;
        std::vector<AddrCand> addrs;
        assert(!parse_register(garbage, sizeof(garbage), id, pk, want, addrs));
        std::optional<NodeId> qid;
        std::optional<uint32_t> qvip;
        assert(!parse_peer_query(garbage, sizeof(garbage), qid, qvip));
    }
    // fuzz 风格：对一份完整 REGISTER_ACK 穷举单字节翻转 + 逐长度截断，
    // 解析结果不论（可能成功可能失败），但绝不能崩溃/越界
    {
        NodeId id = make_id(0x77);
        uint32_t vip, ip, lan;
        assert(ip_from_string("10.0.0.21", vip));
        assert(ip_from_string("172.30.2.21", ip));
        assert(ip_from_string("192.168.21.21", lan));
        PeerInfo p;
        p.node_id = id;
        p.vip = vip;
        p.addr = cand4(ip, 9000);
        p.addrs = {cand4(lan, 9000), cand6("fd00:2::21", 9000)};
        Ed25519Pk sn_pk{};
        for (size_t i = 0; i < sn_pk.size(); i++) sn_pk[i] = static_cast<uint8_t>(0x30 + i);
        PoolV6 pool6;
        assert(ip6_from_string("fd00:10::", pool6.prefix));
        pool6.len = 64;
        auto good = build_register_ack(vip, sn_pk, 0x0a000000, 24, pool6, {p});
        for (size_t i = 0; i < good.size(); i++) {
            auto bad = good;
            bad[i] ^= 0xff;
            uint32_t v2 = 0, pn = 0;
            uint8_t pp = 0;
            Ed25519Pk pk2{};
            std::optional<PoolV6> p6;
            std::vector<PeerInfo> ps;
            parse_register_ack(bad.data(), bad.size(), v2, pk2, pn, pp, p6, ps);  // 结果不论
        }
        for (size_t l = 0; l <= good.size(); l++) {
            uint32_t v2 = 0, pn = 0;
            uint8_t pp = 0;
            Ed25519Pk pk2{};
            std::optional<PoolV6> p6;
            std::vector<PeerInfo> ps;
            parse_register_ack(good.data(), l, v2, pk2, pn, pp, p6, ps);  // 结果不论
        }
    }
}

static void test_ip_and_id_utils() {
    uint32_t ip;
    assert(ip_from_string("10.0.0.1", ip));
    assert(ip_to_string(ip) == "10.0.0.1");
    assert(ip_from_string("255.255.255.255", ip));
    assert(ip == 0xffffffffu);
    assert(!ip_from_string("999.1.1.1", ip));
    assert(!ip_from_string("not-an-ip", ip));

    NodeId id = make_id(0x00);
    std::string hex = node_id_hex(id);
    assert(hex.size() == 32);
    NodeId id2{};
    assert(node_id_from_hex(hex, id2));
    assert(id2 == id);
    assert(!node_id_from_hex("zz", id2));
    assert(!node_id_from_hex("0011", id2));
}

// 改进 16：v6 overlay 地址工具——字符串编解码、前缀掩码、网段包含判断、v6 虚拟地址派生
static void test_v6_addr_utils() {
    std::array<uint8_t, 16> ip{};
    assert(ip6_from_string("fd00:10::1", ip));
    assert(ip6_to_string(ip) == "fd00:10::1");
    assert(ip6_from_string("::", ip));
    assert(ip6_to_string(ip) == "::");
    assert(!ip6_from_string("not-an-ip6", ip));
    assert(!ip6_from_string("10.0.0.1", ip));

    // 前缀掩码：/64 保留前 8 字节
    std::array<uint8_t, 16> a{};
    assert(ip6_from_string("fd00:10:dead:beef:1111:2222:3333:4444", a));
    auto m = ip6_mask_prefix(a, 64);
    assert(ip6_to_string(m) == "fd00:10:dead:beef::");
    // 非整字节前缀：/68 保留 8.5 字节（第 9 字节高 4 位）
    m = ip6_mask_prefix(a, 68);
    assert(m[8] == 0x10 && m[9] == 0);
    // /0 与 /128 边界
    std::array<uint8_t, 16> zero6{};
    assert(ip6_mask_prefix(a, 0) == zero6);
    assert(ip6_mask_prefix(a, 128) == a);

    // 网段包含判断
    std::array<uint8_t, 16> pool{};
    assert(ip6_from_string("fd00:10::", pool));
    pool = ip6_mask_prefix(pool, 64);
    std::array<uint8_t, 16> in{}, out{};
    assert(ip6_from_string("fd00:10::a0a:0203", in));
    assert(ip6_from_string("fd00:20::1", out));
    assert(ip6_in_pool(in, pool, 64));
    assert(!ip6_in_pool(out, pool, 64));

    // v6 虚拟地址派生：池前缀 | v4 vip 低 32 位；vip4 可逆回推（路由查找用）
    uint32_t vip4;
    assert(ip_from_string("10.0.2.3", vip4));
    auto vip6 = vip6_from_vip4(pool, vip4);
    assert(ip6_to_string(vip6) == "fd00:10::a00:203");
    assert(vip4_from_vip6(vip6) == vip4);
    // 不同 v4 vip 派生不同 v6 地址（唯一性）
    uint32_t vip4b;
    assert(ip_from_string("10.0.2.4", vip4b));
    assert(vip6_from_vip4(pool, vip4b) != vip6);
    // 派生地址落在池内
    assert(ip6_in_pool(vip6, pool, 64));
}

int main() {
    test_header_roundtrip();
    test_register_roundtrip();
    test_register_ack_roundtrip();
    test_peer_query_info_roundtrip();
    test_tlv_reader_robustness();
    test_tlv_malformed();
    test_ip_and_id_utils();
    test_v6_addr_utils();
    std::printf("all proto tests passed\n");
    return 0;
}
