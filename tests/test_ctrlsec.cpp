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
#include "../src/transport.h"

using namespace pvpn;

static sockaddr_storage test_addr(const char* ip, uint16_t port) {
    uint32_t v4 = 0;
    assert(ip_from_string(ip, v4));
    return make_addr(v4, port);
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
    auto ack = build_register_ack(0x0a000003, sn.pk, 0x0a000000, 24, std::nullopt, {});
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

// 改进 20：ECHO 出口探测认证——合法往返正常；伪造/篡改/方向混淆/节点对混淆全部拒绝
static void test_echo_auth() {
    Identity prober = generate_identity();
    Identity exit_node = generate_identity();
    Identity other = generate_identity();
    // 模拟两端 E2E 会话密钥：prober->exit 方向 p2x（prober tx == exit rx），反向 x2p
    SessionKey p2x{}, x2p{}, wrong{};
    for (size_t i = 0; i < p2x.size(); i++) {
        p2x[i] = static_cast<uint8_t>(i + 1);
        x2p[i] = static_cast<uint8_t>(i + 0x40);
        wrong[i] = static_cast<uint8_t>(i + 0x80);
    }
    uint64_t cookie = 0x1122334455667788ULL;
    uint64_t out = 0;

    // 合法往返：prober 用 tx 方向密钥签 ECHO，exit 以对应 rx 密钥验；REPLY 反向同理
    auto echo = build_echo_payload(p2x, prober.id, exit_node.id, cookie, false);
    assert(echo.size() == kEchoPayloadLen);
    assert(verify_echo_payload(echo.data(), echo.size(), p2x, prober.id, exit_node.id, false, out));
    assert(out == cookie);
    auto reply = build_echo_payload(x2p, prober.id, exit_node.id, cookie, true);
    assert(verify_echo_payload(reply.data(), reply.size(), x2p, prober.id, exit_node.id, true, out));
    assert(out == cookie);

    // 篡改 cookie / MAC => 拒绝
    auto bad = reply;
    bad[0] ^= 0x01;
    assert(!verify_echo_payload(bad.data(), bad.size(), x2p, prober.id, exit_node.id, true, out));
    bad = reply;
    bad[kEchoCookieLen] ^= 0x80;
    assert(!verify_echo_payload(bad.data(), bad.size(), x2p, prober.id, exit_node.id, true, out));
    // 错密钥（无会话的伪造者）=> 拒绝
    assert(!verify_echo_payload(reply.data(), reply.size(), wrong, prober.id, exit_node.id, true, out));
    // 方向混淆：ECHO 的 MAC 不能当 REPLY 用（域前缀分离，防反射）
    assert(!verify_echo_payload(echo.data(), echo.size(), p2x, prober.id, exit_node.id, true, out));
    // 节点对混淆：冒充其他 prober / 发往其他 exit => 拒绝
    assert(!verify_echo_payload(echo.data(), echo.size(), p2x, other.id, exit_node.id, false, out));
    assert(!verify_echo_payload(echo.data(), echo.size(), p2x, prober.id, other.id, false, out));
    // 旧版 8B 明文 cookie / 截断 => 拒绝
    assert(!verify_echo_payload(echo.data(), 8, p2x, prober.id, exit_node.id, false, out));
}

// 改进 21：supernode 公钥指纹预置——配了指纹的地址只接受指定公钥（不走 TOFU、不落盘）；
// 未配的地址保持 TOFU 行为
static void test_sn_fingerprint_pin() {
    char dir[] = "/tmp/pvpn_test_pin_XXXXXX";
    assert(mkdtemp(dir) != nullptr);
    Identity sn1 = generate_identity();
    Identity sn2 = generate_identity();
    Identity evil = generate_identity();
    {
        TofuStore t(dir);
        t.pin("1.2.3.4:9000", sn1.pk);
        assert(t.check("1.2.3.4:9000", sn1.pk));    // 匹配指纹：放行
        assert(!t.check("1.2.3.4:9000", sn2.pk));   // 不匹配：拒绝（无首信窗口）
        assert(!t.check("1.2.3.4:9000", evil.pk));
        // 未预置的地址仍是 TOFU：首次信任、之后不一致拒绝
        assert(t.check("5.6.7.8:9000", sn2.pk));
        assert(!t.check("5.6.7.8:9000", sn1.pk));
    }
    {
        // 预置不落盘：重载后该地址在文件中不存在，回到 TOFU（首次见到即信任）
        TofuStore t2(dir);
        assert(t2.check("1.2.3.4:9000", sn2.pk));
        assert(t2.check("5.6.7.8:9000", sn2.pk));  // TOFU 条目已持久化
    }

    std::string cmd = std::string("rm -rf ") + dir;
    assert(system(cmd.c_str()) == 0);
}

// 改进 22：控制消息签名查重缓存——重放拒绝、过期淘汰、容量上限；control_verify 集成
static void test_seen_sig_cache() {
    Ed25519Sig s1{}, s2{}, s3{};
    s1[0] = 1;
    s2[0] = 2;
    s3[0] = 3;
    uint32_t t0 = 1700000000;
    {
        SeenSigCache c;
        assert(!c.seen_or_insert(s1, t0));        // 首见：记录
        assert(c.seen_or_insert(s1, t0 + 100));   // 窗口内重放：命中
        assert(!c.seen_or_insert(s2, t0 + 100));  // 不同签名：放行
        // 过期淘汰：ttl 后同一签名不再命中（此时其时间戳必已超窗，由时间戳校验兜底）
        assert(!c.seen_or_insert(s1, t0 + kSeenSigTtl + 1));
        // 过期后重新记录，窗口内再次重放仍命中
        assert(c.seen_or_insert(s1, t0 + kSeenSigTtl + 2));
    }
    {
        SeenSigCache c(2);  // 容量上限：满则淘汰最旧（宁可放过旧重放，不可拒真）
        assert(!c.seen_or_insert(s1, t0));
        assert(!c.seen_or_insert(s2, t0));
        assert(!c.seen_or_insert(s3, t0));        // 挤掉 s1
        assert(!c.seen_or_insert(s1, t0));        // s1 已被淘汰 => 不再命中
        assert(c.seen_or_insert(s3, t0));         // s3 仍在缓存
    }

    // control_verify 集成：窗口内的重放第二次被拒；新签名不受影响；超窗重放仍由 StaleTs 拦
    Identity edge = generate_identity();
    NodeId zero{};
    uint32_t ts_out = 0;
    SeenSigCache c;
    auto reg = build_register(edge.id, edge.pk, std::nullopt, {});
    control_sign(edge, "PVPN-REG", kMsgRegister, zero, t0, nullptr, reg);
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, reg.data(),
                          reg.size(), t0, ts_out, &c) == CtrlAuth::Ok);
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, reg.data(),
                          reg.size(), t0 + 10, ts_out, &c) == CtrlAuth::Replay);
    auto reg2 = build_register(edge.id, edge.pk, std::nullopt, {});
    control_sign(edge, "PVPN-REG", kMsgRegister, zero, t0 + 20, nullptr, reg2);
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, reg2.data(),
                          reg2.size(), t0 + 20, ts_out, &c) == CtrlAuth::Ok);
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, reg.data(),
                          reg.size(), t0 + kControlTsSkew + 1, ts_out, &c) == CtrlAuth::StaleTs);
    // 不传缓存（nullptr）保持旧行为：窗口内重放只被时间戳放行
    assert(control_verify("PVPN-REG", kMsgRegister, zero, edge.id, edge.pk, nullptr, reg.data(),
                          reg.size(), t0 + 10, ts_out) == CtrlAuth::Ok);
}

int main() {
    test_control_sign_roundtrip();
    test_control_tamper_reject();
    test_control_stale_ts();
    test_control_psk();
    test_tofu_store();
    test_sn_fingerprint_pin();
    test_seen_sig_cache();
    // 小容量下反复绕回、冲突和过期。满池时重复查询不能淘汰有效记录。
    for (size_t cap : {1u, 3u, 11u}) {
        SeenSigCache cache(cap);
        Ed25519Sig sig{};
        for (unsigned i = 0; i < 200; ++i) {
            sig.back() = i;
            assert(!cache.seen_or_insert(sig, 100));
            for (unsigned n = 0; n < cap && n <= i; ++n) {
                sig.back() = i - n;
                assert(cache.seen_or_insert(sig, 100));
            }
        }
        assert(!cache.seen_or_insert(sig, 100 + kSeenSigTtl));
    }
    test_echo_auth();
    test_relay_source_ok();
    std::printf("all ctrlsec tests passed\n");
    return 0;
}
