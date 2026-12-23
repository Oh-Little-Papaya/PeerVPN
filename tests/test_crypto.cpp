// M2 crypto 单元测试：身份密钥、握手导出相同会话密钥、AEAD 往返、篡改拒绝、防重放窗口。

#include <algorithm>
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
    auto init = build_handshake_init(a, b.id, 1000, a_eph_pk, a_eph_sk, a_nonce);
    assert(init.size() == kHandshakeInitLen);

    // B 验证 INIT（时间戳随签名一起校验）
    HandshakeInitData di;
    assert(verify_handshake_init(init.data(), init.size(), a.id, b.id, di));
    assert(di.ed_pk == a.pk);
    assert(di.ts == 1000);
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
    auto init = build_handshake_init(a, b.id, 1000, a_eph_pk, a_eph_sk, n1);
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

static void test_data_buffers() {
    SessionKey key{};
    for (size_t i = 0; i < key.size(); ++i) key[i] = static_cast<uint8_t>(i);
    constexpr uint32_t si = 0x12345678;
    constexpr uint64_t seq = 0x1122334455667788ULL;
    Header h{kMsgData};
    h.dst[0] = 0x11;
    h.src[15] = 0x22;
    h.ttl = 7;

    // 固定旧版输出，防止收发两端同步改错却仍能往返。
    const uint8_t msg[] = {0, 1, 128, 255};
    const uint8_t expected[] = {
        0x12, 0x34, 0x56, 0x78, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x29, 0x15, 0xd9, 0xb1, 0x6f, 0x24, 0xf1, 0x67, 0x3a, 0x6f,
        0x41, 0x6b, 0x19, 0xb4, 0xc5, 0x2d, 0x06, 0xea, 0x4d, 0xe6};
    std::array<uint8_t, kDataOverhead + sizeof(msg)> wire;
    assert(build_data_packet(h, key, si, seq, msg, wire) == wire.size());
    assert(std::ranges::equal(std::span(wire).first(kHeaderLen), encode_header(h)));
    assert(std::ranges::equal(std::span(wire).subspan(kHeaderLen), expected));

    uint64_t counter = 0;
    std::span<const uint8_t> plain;
    auto aad = encode_header(h);
    aad[kHeaderTtlOffset] = 0;
    for (size_t n : {0, 1, 64, 1200, 2048}) {
        std::vector<uint8_t> input(n, 0xab);
        std::vector<uint8_t> storage(kDataOverhead + n + 2, 0x5a);
        auto packet = std::span(storage).subspan(1, kDataOverhead + n);
        auto body = packet.subspan(kDataBodyOffset, n);
        std::ranges::copy(input, body.begin());
        auto too_short = packet.first(packet.size() - 1);
        assert(build_data_packet(h, key, si, n, body, too_short) == 0);
        assert(std::ranges::equal(input, body));
        assert(build_data_packet(h, key, si, n, body, packet) == packet.size());
        assert(storage.front() == 0x5a && storage.back() == 0x5a);

        // 新发送接口 -> 旧接收接口。
        auto payload = packet.subspan(kHeaderLen);
        std::vector<uint8_t> decoded;
        assert(parse_data_payload(payload.data(), payload.size(), key, si, aad.data(),
                                  aad.size(), counter, decoded));
        assert(counter == n && decoded == input);

        // 旧发送接口 -> 新接收接口；中继递减 TTL 后仍可原地解密。
        auto legacy = build_data_payload(key, si, n, aad.data(), aad.size(), input.data(), n);
        assert(std::ranges::equal(payload, legacy));
        packet[kHeaderTtlOffset]--;
        assert(decrypt_data_in_place(packet.first(kHeaderLen), legacy, key, si, counter, plain));
        assert(plain.data() == legacy.data() + kDataPrefixLen);
        assert(counter == n && std::ranges::equal(plain, input));
    }

    // 认证失败或长度不合法时，调用方看不到明文，counter 也不能用于推进防重放窗口。
    auto reject = [&](std::span<uint8_t> packet, size_t header_len = kHeaderLen) {
        plain = msg;
        counter = 99;
        assert(!decrypt_data_in_place(packet.first(header_len), packet.subspan(kHeaderLen),
                                      key, si, counter, plain));
        assert(plain.empty() && counter == 99);
    };
    reject(wire, kHeaderLen - 1);
    reject(std::span(wire).first(kDataOverhead - 1));
    reject(std::span(wire).first(wire.size() - 1));
    for (size_t pos : {size_t{0}, size_t{1}, kHeaderLen, kHeaderLen + kSessionIndexLen,
                       kDataBodyOffset, wire.size() - 1}) {
        auto bad = wire;
        bad[pos] ^= 1;
        reject(bad);
    }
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
    uint64_t hs_ts = 2000;

    auto do_handshake = [&](SessionKey& a_tx, SessionKey& a_rx, SessionKey& b_tx,
                            SessionKey& b_rx, uint32_t& si_out) {
        X25519Pk a_pk, b_pk;
        X25519Sk a_sk, b_sk;
        HandshakeNonce n1, n2;
        auto init = build_handshake_init(a, b.id, ++hs_ts, a_pk, a_sk, n1);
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

// 做一次完整握手并导出双方会话密钥（ts 由调用方递增），返回响应方生成的 session_index
static void full_handshake(const Identity& a, const Identity& b, uint64_t ts, SessionKey& a_tx,
                           SessionKey& a_rx, SessionKey& b_tx, SessionKey& b_rx, uint32_t& si_out,
                           std::vector<uint8_t>* init_out = nullptr) {
    X25519Pk a_pk, b_pk;
    X25519Sk a_sk, b_sk;
    HandshakeNonce n1, n2;
    auto init = build_handshake_init(a, b.id, ts, a_pk, a_sk, n1);
    HandshakeInitData di;
    assert(verify_handshake_init(init.data(), init.size(), a.id, b.id, di));
    assert(di.ts == ts);
    auto resp = build_handshake_resp(b, a.id, di.eph_pk, b_pk, b_sk, n2, si_out);
    HandshakeRespData dr;
    assert(verify_handshake_resp(resp.data(), resp.size(), b.id, a.id, a_pk, dr));
    assert(derive_session_keys(a_sk, dr.eph_pk, a.id, b.id, true, a_tx, a_rx));
    assert(derive_session_keys(b_sk, di.eph_pk, a.id, b.id, false, b_tx, b_rx));
    secure_zero(a_sk.data(), a_sk.size());
    secure_zero(b_sk.data(), b_sk.size());
    if (init_out != nullptr) *init_out = std::move(init);
}

static std::vector<uint8_t> data_header(const Identity& a, const Identity& b) {
    Header h;
    h.type = kMsgData;
    h.dst = b.id;
    h.src = a.id;
    auto hdr = encode_packet(h, {});
    hdr[kHeaderTtlOffset] = 0;  // TTL 不参与 AAD
    return hdr;
}

// 改进1：rekey 平滑切换——切钥后旧密钥加密的在途包宽限期内可解密、
// 宽限期后拒绝并被安全擦除；新包用新密钥正常
static void test_rekey_grace() {
    using Clock = std::chrono::steady_clock;
    Identity a = generate_identity();
    Identity b = generate_identity();
    const auto grace = std::chrono::seconds(15);
    const Clock::time_point t0{};

    SessionKey a_tx1, a_rx1, b_tx1, b_rx1, a_tx2, a_rx2, b_tx2, b_rx2;
    uint32_t si1, si2;
    full_handshake(a, b, 3000, a_tx1, a_rx1, b_tx1, b_rx1, si1);
    full_handshake(a, b, 3001, a_tx2, a_rx2, b_tx2, b_rx2, si2);
    assert(si1 != si2);

    // B 侧会话：先建立会话 1，再 rekey 到会话 2（旧接收密钥 b_rx1 转入宽限期）
    PeerSession sess;
    sess.rotate_session(b_tx1, b_rx1, si1, t0, grace);
    assert(!sess.has_old);
    sess.rotate_session(b_tx2, b_rx2, si2, t0, grace);
    assert(sess.has_old && sess.session_index == si2);
    assert(sess.tx_key == b_tx2);  // 发送立即用新密钥

    auto hdr = data_header(a, b);
    const char* old_msg = "in-flight packet before rekey";
    const char* new_msg = "packet after rekey";
    // A 在 rekey 前发出、切钥后才到达的在途包（旧密钥 + 旧 session_index）
    auto old_pkt = build_data_payload(a_tx1, si1, 1, hdr.data(), hdr.size(),
                                      reinterpret_cast<const uint8_t*>(old_msg),
                                      std::strlen(old_msg));
    auto new_pkt = build_data_payload(a_tx2, si2, 1, hdr.data(), hdr.size(),
                                      reinterpret_cast<const uint8_t*>(new_msg),
                                      std::strlen(new_msg));

    uint64_t counter = 0;
    std::vector<uint8_t> plain;
    const SessionKey* key = nullptr;
    ReplayWindow* win = nullptr;

    // 宽限期内：旧包按旧 session_index 选到旧密钥，可解密
    assert(sess.select_rx(si1, t0 + std::chrono::seconds(1), key, win));
    assert(key == &sess.old_rx_key);
    assert(parse_data_payload(old_pkt.data(), old_pkt.size(), *key, si1, hdr.data(), hdr.size(),
                              counter, plain));
    assert(plain.size() == std::strlen(old_msg) &&
           std::memcmp(plain.data(), old_msg, plain.size()) == 0);
    assert(win->check_and_update(counter));
    assert(!win->check_and_update(counter));  // 旧会话窗口同样防重放

    // 新包用新密钥正常
    assert(sess.select_rx(si2, t0 + std::chrono::seconds(1), key, win));
    assert(key == &sess.rx_key);
    assert(parse_data_payload(new_pkt.data(), new_pkt.size(), *key, si2, hdr.data(), hdr.size(),
                              counter, plain));
    assert(plain.size() == std::strlen(new_msg) &&
           std::memcmp(plain.data(), new_msg, plain.size()) == 0);

    // 宽限期过后：旧 index 拒绝；expire_old_rx 安全擦除旧密钥
    assert(!sess.select_rx(si1, t0 + grace + std::chrono::seconds(1), key, win));
    sess.expire_old_rx(t0 + grace + std::chrono::seconds(1));
    assert(!sess.has_old);
    SessionKey zero{};
    assert(sess.old_rx_key == zero);  // 已 sodium_memzero
    // 新会话不受影响
    assert(sess.select_rx(si2, t0 + grace + std::chrono::seconds(2), key, win));
    // 未到期清扫不清除
    PeerSession s2;
    s2.rotate_session(b_tx1, b_rx1, si1, t0, grace);
    s2.rotate_session(b_tx2, b_rx2, si2, t0, grace);
    s2.expire_old_rx(t0 + std::chrono::seconds(1));
    assert(s2.has_old);
    secure_zero(s2.old_rx_key.data(), s2.old_rx_key.size());
}

// 改进2：握手 DoS 收紧——INIT 带签名时间戳；已建会话时旧的不同 INIT 不重置会话
// （密钥不变、仍能解密），逐字节相同的 INIT 幂等，合法的新 INIT 正常完成 rekey
static void test_init_freshness() {
    Identity a = generate_identity();
    Identity b = generate_identity();

    SessionKey a_tx1, a_rx1, b_tx1, b_rx1;
    uint32_t si1;
    std::vector<uint8_t> init1;
    full_handshake(a, b, 4000, a_tx1, a_rx1, b_tx1, b_rx1, si1, &init1);

    // 篡改时间戳的 INIT 验签必须失败（ts 在签名覆盖内）
    auto bad = init1;
    bad[64 + kHandshakeNonceLen] ^= 0x01;  // ts 最高字节
    HandshakeInitData dx;
    assert(!verify_handshake_init(bad.data(), bad.size(), a.id, b.id, dx));

    // B 侧：会话 1 已建立，记录 INIT1 原文与时间戳（幂等缓存 + 防旧 INIT）
    PeerSession sess;
    sess.rotate_session(b_tx1, b_rx1, si1, std::chrono::steady_clock::time_point{},
                        std::chrono::seconds(15));
    sess.last_init = init1;
    sess.last_init_ts = 4000;

    // 逐字节相同的 INIT 重传：幂等重放 RESP
    assert(classify_handshake_init(sess.state, sess.last_init_ts, 4000, sess.last_init,
                                   init1.data(), init1.size()) == InitAction::Replay);
    // 旧的、不同的 INIT（用 ts=3999 重新生成，验签合法但时间戳回退）：拒绝
    {
        X25519Pk p;
        X25519Sk s;
        HandshakeNonce n;
        auto old_init = build_handshake_init(a, b.id, 3999, p, s, n);
        HandshakeInitData d;
        assert(verify_handshake_init(old_init.data(), old_init.size(), a.id, b.id, d));
        assert(d.ts == 3999);
        assert(classify_handshake_init(sess.state, sess.last_init_ts, d.ts, sess.last_init,
                                       old_init.data(), old_init.size()) == InitAction::Reject);
        secure_zero(s.data(), s.size());
    }
    // 相同 ts 但字节不同（重新生成的 INIT）：也拒绝（不"更新"）
    {
        X25519Pk p;
        X25519Sk s;
        HandshakeNonce n;
        auto same_ts = build_handshake_init(a, b.id, 4000, p, s, n);
        assert(classify_handshake_init(sess.state, sess.last_init_ts, 4000, sess.last_init,
                                       same_ts.data(), same_ts.size()) == InitAction::Reject);
        secure_zero(s.data(), s.size());
    }
    // 会话未被干扰：密钥不变，会话 1 的包仍能解密
    assert(sess.rx_key == b_rx1 && sess.session_index == si1);
    {
        auto hdr = data_header(a, b);
        const char* msg = "session survives stale init";
        auto pkt = build_data_payload(a_tx1, si1, 1, hdr.data(), hdr.size(),
                                      reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
        const SessionKey* key = nullptr;
        ReplayWindow* win = nullptr;
        assert(sess.select_rx(si1, std::chrono::steady_clock::now(), key, win));
        uint64_t counter = 0;
        std::vector<uint8_t> plain;
        assert(parse_data_payload(pkt.data(), pkt.size(), *key, si1, hdr.data(), hdr.size(),
                                  counter, plain));
        assert(plain.size() == std::strlen(msg) &&
               std::memcmp(plain.data(), msg, plain.size()) == 0);
    }
    // 无已建会话时任何合法 INIT 都受理
    assert(classify_handshake_init(SessionState::None, 0, 1, {}, init1.data(), init1.size()) ==
           InitAction::Accept);

    // 合法的新 INIT（ts 更新）：受理并正常完成 rekey，会话切换到新密钥
    SessionKey a_tx2, a_rx2, b_tx2, b_rx2;
    uint32_t si2;
    std::vector<uint8_t> init2;
    full_handshake(a, b, 4001, a_tx2, a_rx2, b_tx2, b_rx2, si2, &init2);
    HandshakeInitData d2;
    assert(verify_handshake_init(init2.data(), init2.size(), a.id, b.id, d2));
    assert(classify_handshake_init(sess.state, sess.last_init_ts, d2.ts, sess.last_init,
                                   init2.data(), init2.size()) == InitAction::Accept);
    sess.rotate_session(b_tx2, b_rx2, si2, std::chrono::steady_clock::time_point{},
                        std::chrono::seconds(15));
    sess.last_init = init2;
    sess.last_init_ts = d2.ts;
    assert(sess.session_index == si2 && sess.rx_key == b_rx2);
    // rekey 后 INIT1 的重放（更旧）同样被拒绝
    assert(classify_handshake_init(sess.state, sess.last_init_ts, 4000, sess.last_init,
                                   init1.data(), init1.size()) == InitAction::Reject);
    secure_zero(sess.old_rx_key.data(), sess.old_rx_key.size());
}

// 防重放窗口死角（改进 14 补齐）：超大起始值、0 起步、满窗口、跳变恰好 64、
// 跳变超过窗口、接近 UINT64_MAX 的回绕边界
static void test_replay_window_edge() {
    // 首个包即超大 counter（实现按相对差工作，不应有绝对值假设）
    {
        ReplayWindow w;
        assert(w.check_and_update(1ull << 40));
        assert(!w.check_and_update(1ull << 40));       // 重复拒绝
        assert(w.check_and_update((1ull << 40) - 1));  // 窗口内乱序
        assert(!w.check_and_update((1ull << 40) - 1));
    }
    // counter=0 起步（0 不是"无效值"）
    {
        ReplayWindow w;
        assert(w.check_and_update(0));
        assert(!w.check_and_update(0));
        assert(w.check_and_update(1));
        assert(!w.check_and_update(0));  // 已收过
    }
    // 满窗口：连续收 1..65，窗口内全部重复拒绝，下一个正常推进
    {
        ReplayWindow w;
        for (uint64_t c = 1; c <= 65; c++) assert(w.check_and_update(c));
        for (uint64_t c = 1; c <= 65; c++) assert(!w.check_and_update(c));
        assert(w.check_and_update(66));
        assert(w.check_and_update(2) == false);  // 早已滑出
    }
    // 跳变恰好 64：位图整体移空但旧最高值被标记（重放拒绝），更旧的滑出窗口
    {
        ReplayWindow w;
        assert(w.check_and_update(100));
        assert(w.check_and_update(164));   // shift == 64
        assert(!w.check_and_update(100));  // 旧最高值已标记，重复拒绝
        assert(!w.check_and_update(99));   // diff=65，滑出窗口
        assert(w.check_and_update(163));   // diff=1，窗口内未收过
    }
    // 跳变超过 64：位图清空，新窗口内"没收到过"的旧值仍可收（不是重放），窗口外拒绝
    {
        ReplayWindow w;
        assert(w.check_and_update(100));
        assert(w.check_and_update(200));   // shift=100 > 64，位图清空
        assert(w.check_and_update(136));   // diff=64 边界：从未收到过，接受
        assert(!w.check_and_update(136));  // 重复拒绝
        assert(!w.check_and_update(135));  // diff=65，滑出窗口
    }
    // 接近 UINT64_MAX：无回绕溢出，窗口语义不变
    {
        ReplayWindow w;
        assert(w.check_and_update(UINT64_MAX - 10));
        assert(w.check_and_update(UINT64_MAX));       // 推进到顶
        assert(!w.check_and_update(UINT64_MAX));      // 重复拒绝
        assert(w.check_and_update(UINT64_MAX - 1));   // 窗口内
        assert(!w.check_and_update(UINT64_MAX - 1));
        assert(w.check_and_update(UINT64_MAX - 64));  // diff=64 边界接受
        assert(!w.check_and_update(UINT64_MAX - 65)); // diff=65 滑出
    }
}

int main() {
    test_identity_persist();
    test_handshake_and_keys();
    test_data_aead();
    test_data_buffers();
    test_replay_window();
    test_replay_window_edge();
    test_rekey();
    test_rekey_grace();
    test_init_freshness();
    std::printf("all crypto tests passed\n");
    return 0;
}
