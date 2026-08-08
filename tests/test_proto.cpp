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

static void test_header_roundtrip() {
    Header h;
    h.type = kMsgData;
    h.dst = make_id(0x10);
    h.src = make_id(0xa0);
    h.ttl = 7;
    std::vector<uint8_t> payload = {1, 2, 3, 4, 5};
    auto pkt = encode_packet(h, payload);
    assert(pkt.size() == kHeaderLen + payload.size());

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

    // 带 WANT_IP + 两个局域网候选地址（改进 6）
    uint32_t vip, lan1, lan2;
    assert(ip_from_string("10.0.0.42", vip));
    assert(ip_from_string("192.168.1.11", lan1));
    assert(ip_from_string("192.168.2.11", lan2));
    auto p2 = build_register(id, pk, vip, {{lan1, 40000}, {lan2, 40000}});
    assert(parse_register(p2.data(), p2.size(), id2, pk2, want, addrs));
    assert(id2 == id);
    assert(pk2 == pk);
    assert(want.has_value() && *want == vip);
    assert(addrs.size() == 2);
    assert(addrs[0].ip == lan1 && addrs[0].port == 40000);
    assert(addrs[1].ip == lan2 && addrs[1].port == 40000);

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
    a.ip = ip1;
    a.port = 9000;
    for (size_t i = 0; i < a.pk.size(); i++) a.pk[i] = static_cast<uint8_t>(0x40 + i);
    // 改进 6：peer a 附带两个额外候选地址（局域网地址）
    uint32_t lan;
    assert(ip_from_string("192.168.9.11", lan));
    a.addrs = {{lan, 9000}, {ip2, 12345}};
    PeerInfo b;
    b.node_id = make_id(0x22);
    b.vip = vip + 1;
    b.ip = ip2;
    b.port = 54321;
    for (size_t i = 0; i < b.pk.size(); i++) b.pk[i] = static_cast<uint8_t>(0x60 + i);
    peers.push_back(a);
    peers.push_back(b);

    // 改进 12：ACK 携带地址池网段（非默认网段 + 非 /24 前缀）
    uint32_t pool_net;
    assert(ip_from_string("10.99.0.0", pool_net));
    auto payload = build_register_ack(vip, sn_pk, pool_net, 16, peers);

    uint32_t vip2 = 0;
    Ed25519Pk sn_pk2{};
    uint32_t pool_net2 = 0;
    uint8_t pool_prefix2 = 0;
    std::vector<PeerInfo> peers2;
    assert(parse_register_ack(payload.data(), payload.size(), vip2, sn_pk2, pool_net2,
                              pool_prefix2, peers2));
    assert(vip2 == vip);
    assert(sn_pk2 == sn_pk);
    assert(pool_net2 == pool_net && pool_prefix2 == 16);  // 网段随 ACK 往返
    assert(peers2.size() == 2);
    assert(peers2[0].node_id == a.node_id && peers2[0].vip == a.vip && peers2[0].ip == a.ip &&
           peers2[0].port == a.port && peers2[0].pk == a.pk);
    assert(peers2[0].addrs.size() == 2);
    assert(peers2[0].addrs[0].ip == lan && peers2[0].addrs[0].port == 9000);
    assert(peers2[0].addrs[1].ip == ip2 && peers2[0].addrs[1].port == 12345);
    assert(peers2[1].node_id == b.node_id && peers2[1].vip == b.vip && peers2[1].ip == b.ip &&
           peers2[1].port == b.port && peers2[1].pk == b.pk);
    assert(peers2[1].addrs.empty());  // b 无候选地址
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
    p.ip = ip;
    p.port = 40000;
    for (size_t i = 0; i < p.pk.size(); i++) p.pk[i] = static_cast<uint8_t>(0x50 + i);
    uint32_t lan;
    assert(ip_from_string("192.168.7.11", lan));
    p.addrs = {{lan, 40000}};
    auto i1 = build_peer_info(sn_pk, {p});
    assert(parse_peer_info(i1.data(), i1.size(), sn_pk2, out));
    assert(sn_pk2 == sn_pk);
    assert(out.size() == 1);
    assert(out[0].node_id == p.node_id && out[0].vip == p.vip && out[0].ip == p.ip &&
           out[0].port == p.port && out[0].pk == p.pk);
    assert(out[0].addrs.size() == 1 && out[0].addrs[0].ip == lan &&
           out[0].addrs[0].port == 40000);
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

int main() {
    test_header_roundtrip();
    test_register_roundtrip();
    test_register_ack_roundtrip();
    test_peer_query_info_roundtrip();
    test_tlv_reader_robustness();
    test_ip_and_id_utils();
    std::printf("all proto tests passed\n");
    return 0;
}
