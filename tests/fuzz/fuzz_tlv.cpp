// fuzz 目标：外层头部 + TLV 解析（proto）——REGISTER / REGISTER_ACK / PEER_QUERY / PEER_INFO
// 四种控制消息的 TLV 解析器全部喂同一份输入（它们各自只认自己的 tag，互喂无害）。

#include "fuzz_common.h"

#include "proto.h"

using namespace pvpn;

static void fn(const uint8_t* data, size_t len) {
    Header h;
    const uint8_t* p = data;
    size_t n = len;
    if (decode_header(data, len, h)) {  // 头部合法时 payload 从头部后开始
        p = data + kHeaderLen;
        n = len - kHeaderLen;
    }
    // 通用 TLV 游标直接扫一遍
    TlvReader r(p, n);
    uint8_t tag;
    const uint8_t* value;
    uint16_t vlen;
    while (r.next(tag, value, vlen)) {
    }
    // 各消息解析器
    NodeId id;
    Ed25519Pk pk;
    std::optional<uint32_t> want_ip;
    std::vector<AddrCand> addrs;
    parse_register(p, n, id, pk, want_ip, addrs);

    uint32_t vip = 0, pool_net = 0;
    uint8_t pool_prefix = 0;
    std::optional<PoolV6> pool6;
    std::vector<PeerInfo> peers;
    parse_register_ack(p, n, vip, pk, pool_net, pool_prefix, pool6, peers);

    std::optional<NodeId> qid;
    std::optional<uint32_t> qvip;
    parse_peer_query(p, n, qid, qvip);

    parse_peer_info(p, n, pk, peers);
}

// 造两个 peer 条目（v4/v6 各一，带候选地址），让种子的 TLV 结构尽量全
static std::vector<PeerInfo> seed_peers() {
    PeerInfo p4;
    p4.node_id.fill(0x11);
    p4.vip = 0x0a000002;
    p4.addr.is_v6 = false;
    p4.addr.ip = {192, 168, 1, 2};
    p4.addr.port = 9000;
    for (int i = 0; i < 32; i++) p4.pk[i] = static_cast<uint8_t>(i);
    AddrCand extra;
    extra.ip = {10, 0, 0, 9};
    extra.port = 9001;
    p4.addrs.push_back(extra);

    PeerInfo p6;
    p6.node_id.fill(0x22);
    p6.vip = 0x0a000003;
    p6.addr.is_v6 = true;
    p6.addr.ip = {0x20, 0x01, 0x0d, 0xb8};
    p6.addr.port = 9002;
    for (int i = 0; i < 32; i++) p6.pk[i] = static_cast<uint8_t>(0xa0 + i);
    AddrCand extra6;
    extra6.is_v6 = true;
    extra6.ip = {0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5};
    extra6.port = 9003;
    p6.addrs.push_back(extra6);
    return {p4, p6};
}

static std::vector<std::vector<uint8_t>> make_seeds() {
    std::vector<std::vector<uint8_t>> seeds;
    Header h;
    h.src.fill(0x01);
    h.dst.fill(0x02);

    NodeId self{};
    self.fill(0x33);
    Ed25519Pk pk{};
    for (int i = 0; i < 32; i++) pk[i] = static_cast<uint8_t>(i);

    std::vector<AddrCand> local;
    AddrCand a4;
    a4.ip = {192, 168, 1, 10};
    a4.port = 9000;
    local.push_back(a4);
    AddrCand a6;
    a6.is_v6 = true;
    a6.ip = {0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    a6.port = 9000;
    local.push_back(a6);

    h.type = kMsgRegister;
    seeds.push_back(encode_packet(h, build_register(self, pk, 0x0a000005, local)));

    PoolV6 pool6;
    pool6.prefix = {0xfd, 0x00, 0x10};
    pool6.len = 64;
    h.type = kMsgRegisterAck;
    seeds.push_back(encode_packet(
        h, build_register_ack(0x0a000005, pk, 0x0a000000, 24, pool6, seed_peers())));

    h.type = kMsgPeerQuery;
    seeds.push_back(encode_packet(h, build_peer_query(self)));
    seeds.push_back(encode_packet(h, build_peer_query(static_cast<uint32_t>(0x0a000007))));

    h.type = kMsgPeerInfo;
    seeds.push_back(encode_packet(h, build_peer_info(pk, seed_peers())));
    seeds.push_back(encode_packet(h, build_peer_info(pk, {})));  // 空结果
    return seeds;
}

int main(int argc, char** argv) {
    return fuzz::run(argc, argv, "tlv", make_seeds(), fn);
}
