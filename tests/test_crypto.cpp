// M2 crypto 单元测试：身份密钥、握手导出相同会话密钥、AEAD 往返、篡改拒绝、防重放窗口。

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>

#include "../src/crypto.h"

using namespace pvpn;

static void test_identity_persist() {
    char dir[] = "/tmp/pvpn_test_crypto_XXXXXX";
    assert(mkdtemp(dir) != nullptr);
    std::string d = dir;

    Identity a = load_or_create_identity(d);
    Identity b = load_or_create_identity(d);  // 应加载同一密钥
    assert(a.id == b.id);
    assert(a.pk == b.pk);
    assert(a.sk == b.sk);
    // node_id == SHA-256(pk) 前 16B
    assert(node_id_from_pubkey(a.pk) == a.id);

    // 另一个目录生成不同身份
    char dir2[] = "/tmp/pvpn_test_crypto_XXXXXX";
    assert(mkdtemp(dir2) != nullptr);
    Identity c = load_or_create_identity(dir2);
    assert(c.id != a.id);

    std::string cmd = std::string("rm -rf ") + dir + " " + dir2;
    assert(system(cmd.c_str()) == 0);
}

// 完整握手：A 发起、B 响应，双方导出一致的 tx/rx 密钥
static void test_handshake_and_keys() {
    Identity a = generate_identity();
    Identity b = generate_identity();

    // A -> INIT
    X25519Pk a_eph_pk;
    X25519Sk a_eph_sk;
    HandshakeNonce a_nonce;
    auto init = build_handshake_init(a, b.id, a_eph_pk, a_eph_sk, a_nonce);
    assert(init.size() == kHandshakeInitLen);

    // B 验证 INIT
    HandshakeInitData di;
    assert(verify_handshake_init(init.data(), init.size(), a.id, b.id, di));
    assert(di.ed_pk == a.pk);
    // 负向用例用独立输出参数（失败的校验会部分覆写 out）
    HandshakeInitData dj;
    // 公钥哈希不匹配（用别人的 node_id）必须失败
    assert(!verify_handshake_init(init.data(), init.size(), b.id, b.id, dj));
    // 接收方 id 不匹配必须失败
    assert(!verify_handshake_init(init.data(), init.size(), a.id, a.id, dj));
    // 篡改签名必须失败
    auto bad = init;
    bad[bad.size() - 1] ^= 0x01;
    assert(!verify_handshake_init(bad.data(), bad.size(), a.id, b.id, dj));
    // 截断必须失败
    assert(!verify_handshake_init(init.data(), init.size() - 1, a.id, b.id, dj));

    // B -> RESP
    X25519Pk b_eph_pk;
    X25519Sk b_eph_sk;
    HandshakeNonce b_nonce;
    uint32_t session_index;
    auto resp =
        build_handshake_resp(b, a.id, di.eph_pk, b_eph_pk, b_eph_sk, b_nonce, session_index);
    assert(resp.size() == kHandshakeRespLen);

    // A 验证 RESP（回显的临时公钥必须是 A 当前的）
    HandshakeRespData dr;
    assert(verify_handshake_resp(resp.data(), resp.size(), b.id, a.id, a_eph_pk, dr));
    assert(dr.ed_pk == b.pk);
    assert(dr.session_index == session_index);
    // 负向用例用独立输出参数
    HandshakeRespData ds;
    // 回显不匹配（换成别的临时公钥）必须失败
    X25519Pk other_pk{};
    other_pk[0] = 0xff;
    assert(!verify_handshake_resp(resp.data(), resp.size(), b.id, a.id, other_pk, ds));
    // 篡改必须失败
    bad = resp;
    bad[10] ^= 0x80;
    assert(!verify_handshake_resp(bad.data(), bad.size(), b.id, a.id, a_eph_pk, ds));

    // 双方导出会话密钥：A.tx == B.rx，A.rx == B.tx
    SessionKey a_tx, a_rx, b_tx, b_rx;
    assert(derive_session_keys(a_eph_sk, dr.eph_pk, a.id, b.id, true, a_tx, a_rx));
    assert(derive_session_keys(b_eph_sk, di.eph_pk, a.id, b.id, false, b_tx, b_rx));
    assert(a_tx == b_rx);
    assert(a_rx == b_tx);
    assert(a_tx != a_rx);  // 双向密钥不同

    secure_zero(a_eph_sk.data(), a_eph_sk.size());
    secure_zero(b_eph_sk.data(), b_eph_sk.size());
}

static void test_data_aead() {
    Identity a = generate_identity();
    Identity b = generate_identity();
    X25519Pk a_eph_pk, b_eph_pk;
    X25519Sk a_eph_sk, b_eph_sk;
    HandshakeNonce n1, n2;
    auto init = build_handshake_init(a, b.id, a_eph_pk, a_eph_sk, n1);
    HandshakeInitData di;
    assert(verify_handshake_init(init.data(), init.size(), a.id, b.id, di));
    uint32_t si;
    auto resp = build_handshake_resp(b, a.id, di.eph_pk, b_eph_pk, b_eph_sk, n2, si);
    HandshakeRespData dr;
    assert(verify_handshake_resp(resp.data(), resp.size(), b.id, a.id, a_eph_pk, dr));
    SessionKey a_tx, a_rx, b_tx, b_rx;
    assert(derive_session_keys(a_eph_sk, dr.eph_pk, a.id, b.id, true, a_tx, a_rx));
    assert(derive_session_keys(b_eph_sk, di.eph_pk, a.id, b.id, false, b_tx, b_rx));

    Header h;
    h.type = kMsgData;
    h.dst = b.id;
    h.src = a.id;
    auto hdr = encode_packet(h, {});
    assert(hdr.size() == kHeaderLen);
    hdr[kHeaderTtlOffset] = 0;  // 与实际用法一致：TTL 不参与 AAD

    const char* msg = "hello encrypted peervpn";
    auto payload = build_data_payload(a_tx, si, 1, hdr.data(), hdr.size(),
                                      reinterpret_cast<const uint8_t*>(msg),
                                      std::strlen(msg));
    assert(payload.size() == kDataPrefixLen + std::strlen(msg) + kAeadTagLen);

    // 正常解密往返
    uint64_t counter = 0;
    std::vector<uint8_t> plain;
    assert(parse_data_payload(payload.data(), payload.size(), b_rx, si, hdr.data(), hdr.size(),
                              counter, plain));
    assert(counter == 1);
    assert(plain.size() == std::strlen(msg));
    assert(std::memcmp(plain.data(), msg, plain.size()) == 0);

    // 篡改密文必须解密失败
    auto bad = payload;
    bad[bad.size() - 3] ^= 0x01;
    assert(!parse_data_payload(bad.data(), bad.size(), b_rx, si, hdr.data(), hdr.size(),
                               counter, plain));

    // 篡改 AAD（外层头部 src node_id）必须解密失败
    auto bad_hdr = hdr;
    bad_hdr[20] ^= 0x01;
    assert(!parse_data_payload(payload.data(), payload.size(), b_rx, si, bad_hdr.data(),
                               bad_hdr.size(), counter, plain));

    // session_index 不匹配必须失败
    assert(!parse_data_payload(payload.data(), payload.size(), b_rx, si + 1, hdr.data(),
                               hdr.size(), counter, plain));

    // 错误的 counter（nonce 不一致）必须失败：改 payload 里的 counter 字段
    bad = payload;
    bad[11] ^= 0x01;  // counter 最低位
    assert(!parse_data_payload(bad.data(), bad.size(), b_rx, si, hdr.data(), hdr.size(),
                               counter, plain));

    // 截断必须失败
    assert(!parse_data_payload(payload.data(), kDataPrefixLen + kAeadTagLen - 1, b_rx, si,
                               hdr.data(), hdr.size(), counter, plain));
}

static void test_replay_window() {
    ReplayWindow w;
    assert(w.check_and_update(1));
    assert(w.check_and_update(2));
    assert(w.check_and_update(3));
    // 重复拒绝
    assert(!w.check_and_update(2));
    assert(!w.check_and_update(3));
    assert(!w.check_and_update(1));
    // 乱序但在窗口内
    assert(w.check_and_update(5));
    assert(w.check_and_update(4));
    assert(!w.check_and_update(4));
    // 大跳变：窗口滑动，旧值被逐出
    assert(w.check_and_update(100));
    assert(w.check_and_update(99));   // 窗口内（diff=1）
    assert(w.check_and_update(36));   // diff=64，窗口边界，仍接受
    assert(!w.check_and_update(35));  // diff=65，已滑出窗口
    assert(!w.check_and_update(2));   // 太旧
    // 跳变后重复最高值拒绝
    assert(!w.check_and_update(100));
    // 继续推进
    assert(w.check_and_update(101));
    assert(!w.check_and_update(101));
}

// M7 rekey：同一对节点二次握手导出不同密钥，旧 session_index 的包被拒绝
static void test_rekey() {
    Identity a = generate_identity();
    Identity b = generate_identity();

    auto do_handshake = [&](SessionKey& a_tx, SessionKey& a_rx, SessionKey& b_tx,
                            SessionKey& b_rx, uint32_t& si_out) {
        X25519Pk a_pk, b_pk;
        X25519Sk a_sk, b_sk;
        HandshakeNonce n1, n2;
        auto init = build_handshake_init(a, b.id, a_pk, a_sk, n1);
        HandshakeInitData di;
        assert(verify_handshake_init(init.data(), init.size(), a.id, b.id, di));
        auto resp = build_handshake_resp(b, a.id, di.eph_pk, b_pk, b_sk, n2, si_out);
        HandshakeRespData dr;
        assert(verify_handshake_resp(resp.data(), resp.size(), b.id, a.id, a_pk, dr));
        assert(derive_session_keys(a_sk, dr.eph_pk, a.id, b.id, true, a_tx, a_rx));
        assert(derive_session_keys(b_sk, di.eph_pk, a.id, b.id, false, b_tx, b_rx));
        secure_zero(a_sk.data(), a_sk.size());
        secure_zero(b_sk.data(), b_sk.size());
    };

    SessionKey a_tx1, a_rx1, b_tx1, b_rx1, a_tx2, a_rx2, b_tx2, b_rx2;
    uint32_t si1, si2;
    do_handshake(a_tx1, a_rx1, b_tx1, b_rx1, si1);
    do_handshake(a_tx2, a_rx2, b_tx2, b_rx2, si2);

    // 新会话密钥必须不同（临时密钥全新）
    assert(a_tx1 != a_tx2);
    assert(a_tx2 == b_rx2 && a_rx2 == b_tx2);
    assert(si1 != si2);  // 随机 4B，碰撞概率 2^-32

    // 旧会话（旧 session_index + 旧密钥）的包在新会话下必须被拒绝
    Header h;
    h.type = kMsgData;
    h.dst = b.id;
    h.src = a.id;
    auto hdr = encode_packet(h, {});
    hdr[kHeaderTtlOffset] = 0;
    const char* msg = "old session packet";
    auto payload = build_data_payload(a_tx1, si1, 1, hdr.data(), hdr.size(),
                                      reinterpret_cast<const uint8_t*>(msg),
                                      std::strlen(msg));
    uint64_t counter;
    std::vector<uint8_t> plain;
    // 新会话的 rx 期望 si2/新密钥 => 解密失败
    assert(!parse_data_payload(payload.data(), payload.size(), b_rx2, si2, hdr.data(),
                               hdr.size(), counter, plain));
}

int main() {
    test_identity_persist();
    test_handshake_and_keys();
    test_data_aead();
    test_replay_window();
    test_rekey();
    std::printf("all crypto tests passed\n");
    return 0;
}
