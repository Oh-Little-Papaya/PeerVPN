// 改进 3+4 单元测试：控制面签名/验签往返、篡改拒绝、时间戳重放拒绝、PSK 匹配/不匹配、
// supernode 公钥 TOFU 一致性、中继源端认证（注册表匹配逻辑）。

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>

#include "../src/crypto.h"
#include "../src/peer.h"

using namespace pvpn;

static sockaddr_in test_addr(const char* ip, uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    assert(inet_pton(AF_INET, ip, &a.sin_addr) == 1);
    return a;
}

// 签名 -> 验签往返（REGISTER 与 REGISTER_ACK 两个方向）
static void test_control_sign_roundtrip() {
    Identity edge = generate_identity();
    Identity sn = generate_identity();
    NodeId zero{};

    // edge -> supernode：REGISTER
    auto reg = build_register(edge.id, edge.pk, std::nullopt, {});
    uint32_t ts = 1700000000;
    control_sign(edge, "PVPN-REG", kMsgRegister, zero, ts, nullptr, reg);
    uint32_t ts_out = 0;
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, reg.data(),
                          reg.size(), ts + 10, ts_out) == CtrlAuth::Ok);
    assert(ts_out == ts);
    // 验签后原字段仍可解析（TIMESTAMP/SIGNATURE 作为未知 tag 被跳过）
    NodeId id2{};
    Ed25519Pk pk2{};
    std::optional<uint32_t> want;
    std::vector<AddrCand> addrs;
    assert(parse_register(reg.data(), reg.size(), id2, pk2, want, addrs));
    assert(id2 == edge.id && pk2 == edge.pk);

    // supernode -> edge：REGISTER_ACK（改进 12 起携带地址池网段）
    auto ack = build_register_ack(0x0a000003, sn.pk, 0x0a000000, 24, {});
    control_sign(sn, "PVPN-REGACK", kMsgRegisterAck, edge.id, ts, nullptr, ack);
    assert(control_verify("PVPN-REGACK", kMsgRegisterAck, edge.id, sn.id, sn.pk, nullptr,
                          ack.data(), ack.size(), ts, ts_out) == CtrlAuth::Ok);
}

// 篡改 / 无签名 / 错密钥 / 错消息类型 都必须拒绝
static void test_control_tamper_reject() {
    Identity edge = generate_identity();
    Identity other = generate_identity();
    NodeId zero{};
    uint32_t ts = 1700000000;
    uint32_t ts_out = 0;

    auto reg = build_register(edge.id, edge.pk, std::nullopt, {});
    control_sign(edge, "PVPN-REG", kMsgRegister, zero, ts, nullptr, reg);

    // 篡改消息体一个字节（NODE_ID 的值）=> 签名失效
    auto bad = reg;
    bad[3] ^= 0x01;
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, bad.data(),
                          bad.size(), ts, ts_out) == CtrlAuth::BadSig);
    // 篡改签名本身
    bad = reg;
    bad[bad.size() - 1] ^= 0x80;
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, bad.data(),
                          bad.size(), ts, ts_out) == CtrlAuth::BadSig);
    // 无签名的旧版明文消息 => BadFormat
    auto plain = build_register(edge.id, edge.pk, std::nullopt, {});
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr,
                          plain.data(), plain.size(), ts, ts_out) == CtrlAuth::BadFormat);
    // 用别人的公钥验签 => BadSig
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, other.pk, nullptr, reg.data(),
                          reg.size(), ts, ts_out) == CtrlAuth::BadSig);
    // 消息类型不匹配（签名覆盖 msg_type）=> BadSig
    assert(control_verify("PVPN-PQUERY", kMsgPeerQuery, zero, edge.id, edge.pk, nullptr,
                          reg.data(), reg.size(), ts, ts_out) == CtrlAuth::BadSig);
    // dst 不匹配（签名覆盖 dst）=> BadSig
    assert(control_verify("PVPN-REG", kMsgRegister, other.id, edge.id, edge.pk, nullptr,
                          reg.data(), reg.size(), ts, ts_out) == CtrlAuth::BadSig);
}

// 时间戳偏差超窗（旧消息重放）必须拒绝
static void test_control_stale_ts() {
    Identity edge = generate_identity();
    NodeId zero{};
    uint32_t ts = 1700000000;
    uint32_t ts_out = 0;

    auto reg = build_register(edge.id, edge.pk, std::nullopt, {});
    control_sign(edge, "PVPN-REG", kMsgRegister, zero, ts, nullptr, reg);
    // 窗口边界内放行
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, reg.data(),
                          reg.size(), ts + kControlTsSkew, ts_out) == CtrlAuth::Ok);
    // 超出窗口（过旧的重放、或过未来的伪造）都拒绝
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, reg.data(),
                          reg.size(), ts + kControlTsSkew + 1, ts_out) == CtrlAuth::StaleTs);
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, reg.data(),
                          reg.size(), ts - kControlTsSkew - 1, ts_out) == CtrlAuth::StaleTs);
}

// PSK 准入门：匹配放行 / 不匹配拒绝 / 缺门拒绝 / 双方不配保持开放
static void test_control_psk() {
    Identity edge = generate_identity();
    NodeId zero{};
    uint32_t ts = 1700000000;
    uint32_t ts_out = 0;
    std::array<uint8_t, 32> psk{}, psk2{};
    for (size_t i = 0; i < psk.size(); i++) {
        psk[i] = static_cast<uint8_t>(i);
        psk2[i] = static_cast<uint8_t>(i + 1);
    }

    auto reg = build_register(edge.id, edge.pk, std::nullopt, {});
    control_sign(edge, "PVPN-REG", kMsgRegister, zero, ts, psk.data(), reg);
    // PSK 匹配 => 放行
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, psk.data(),
                          reg.data(), reg.size(), ts, ts_out) == CtrlAuth::Ok);
    // PSK 不匹配 => PskMismatch
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, psk2.data(),
                          reg.data(), reg.size(), ts, ts_out) == CtrlAuth::PskMismatch);
    // 本端配了 PSK 但消息没门 => PskMissing
    auto reg2 = build_register(edge.id, edge.pk, std::nullopt, {});
    control_sign(edge, "PVPN-REG", kMsgRegister, zero, ts, nullptr, reg2);
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, psk.data(),
                          reg2.data(), reg2.size(), ts, ts_out) == CtrlAuth::PskMissing);
    // 双方都不配 PSK => 开放（同现状）
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr,
                          reg2.data(), reg2.size(), ts, ts_out) == CtrlAuth::Ok);
}

// TOFU：首次信任并持久化；之后公钥不一致拒绝；重载后仍记得
static void test_tofu_store() {
    char dir[] = "/tmp/pvpn_test_tofu_XXXXXX";
    assert(mkdtemp(dir) != nullptr);
    Identity sn1 = generate_identity();
    Identity sn2 = generate_identity();

    {
        TofuStore t(dir);
        assert(t.check("1.2.3.4:9000", sn1.pk));   // 首次：信任
        assert(t.check("1.2.3.4:9000", sn1.pk));   // 一致：放行
        assert(!t.check("1.2.3.4:9000", sn2.pk));  // 不一致：拒绝
        assert(t.check("5.6.7.8:9000", sn2.pk));   // 另一个地址：各自独立
    }
    {
        TofuStore t2(dir);  // 重新加载持久化文件
        assert(t2.check("1.2.3.4:9000", sn1.pk));
        assert(!t2.check("1.2.3.4:9000", sn2.pk));
        assert(t2.check("5.6.7.8:9000", sn2.pk));
    }

    std::string cmd = std::string("rm -rf ") + dir;
    assert(system(cmd.c_str()) == 0);
}

// 改进 4：中继源端认证——src 已注册且注册地址 == 包来源地址
static void test_relay_source_ok() {
    PeerTable peers;
    Identity a = generate_identity();
    Identity b = generate_identity();
    auto a_addr = test_addr("192.0.2.1", 40000);
    peers.upsert(a.id, 0x0a000002, a_addr, a.pk);

    // 注册地址与来源一致 => 放行
    assert(relay_source_ok(peers, a.id, a_addr));
    // 未注册的 node_id => 拒绝
    assert(!relay_source_ok(peers, b.id, test_addr("192.0.2.2", 40000)));
    // 已注册但来源地址不同（伪造外层头部）=> 拒绝
    assert(!relay_source_ok(peers, a.id, test_addr("192.0.2.1", 40001)));  // 端口不符
    assert(!relay_source_ok(peers, a.id, test_addr("192.0.2.9", 40000)));  // IP 不符
    // 重新注册（漫游换地址）后按最新注册地址校验
    auto a_new = test_addr("198.51.100.7", 50000);
    peers.upsert(a.id, 0x0a000002, a_new, a.pk);
    assert(relay_source_ok(peers, a.id, a_new));
    assert(!relay_source_ok(peers, a.id, a_addr));
}

int main() {
    test_control_sign_roundtrip();
    test_control_tamper_reject();
    test_control_stale_ts();
    test_control_psk();
    test_tofu_store();
    test_relay_source_ok();
    std::printf("all ctrlsec tests passed\n");
    return 0;
}
