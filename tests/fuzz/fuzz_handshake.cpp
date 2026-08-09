// fuzz 目标：握手消息解析（crypto）——verify_handshake_init / verify_handshake_resp /
// classify_handshake_init，顺带覆盖 DATA payload 解密与 ECHO 认证（同为定长二进制解析）。

#include "fuzz_common.h"

#include "crypto.h"

using namespace pvpn;

// 预建一对身份 + 一次完整握手，得到合法的 INIT/RESP/DATA/ECHO 种子与校验上下文
struct Ctx {
    Identity a, b;
    X25519Pk a_eph{};
    uint32_t session_index = 0;
    SessionKey a_tx, a_rx;
    std::vector<uint8_t> aad;  // DATA 的 AAD（外层头部，ttl 置 0）
    std::vector<uint8_t> init, resp, data, echo;

    Ctx() {
        a = generate_identity();
        b = generate_identity();
        X25519Sk a_sk;
        HandshakeNonce a_nonce;
        init = build_handshake_init(a, b.id, 1700000000000ull, a_eph, a_sk, a_nonce);

        X25519Pk b_eph;
        X25519Sk b_sk;
        HandshakeNonce b_nonce;
        resp = build_handshake_resp(b, a.id, a_eph, b_eph, b_sk, b_nonce, session_index);

        SessionKey b_tx, b_rx;
        derive_session_keys(a_sk, b_eph, a.id, b.id, true, a_tx, a_rx);
        derive_session_keys(b_sk, a_eph, a.id, b.id, false, b_tx, b_rx);

        Header h;
        h.type = kMsgData;
        h.src = a.id;
        h.dst = b.id;
        aad = encode_packet(h, {});
        aad.resize(kHeaderLen);       // encode_packet 返回 头+payload，这里只要头部
        aad[kHeaderTtlOffset] = 0;    // AAD 计算时 TTL 置 0
        const char* msg = "fuzz data payload";
        data = build_data_payload(a_tx, session_index, 1, aad.data(), aad.size(),
                                  reinterpret_cast<const uint8_t*>(msg), std::strlen(msg));
        echo = build_echo_payload(a_rx, a.id, b.id, 0xdeadbeef, false);
    }
};

static Ctx& ctx() {
    static Ctx c;
    return c;
}

static void fn(const uint8_t* d, size_t n) {
    Ctx& c = ctx();
    HandshakeInitData idata{};
    verify_handshake_init(d, n, c.a.id, c.b.id, idata);

    HandshakeRespData rdata{};
    verify_handshake_resp(d, n, c.b.id, c.a.id, c.a_eph, rdata);

    // INIT 受理决策（已建会话状态下的重放/过期判断）
    classify_handshake_init(SessionState::Established, 1700000000000ull, idata.ts, c.init, d, n);

    uint64_t counter = 0;
    std::vector<uint8_t> plain;
    parse_data_payload(d, n, c.a_rx, c.session_index, c.aad.data(), c.aad.size(), counter, plain);

    uint64_t cookie = 0;
    verify_echo_payload(d, n, c.a_rx, c.a.id, c.b.id, false, cookie);
    verify_echo_payload(d, n, c.a_rx, c.a.id, c.b.id, true, cookie);
}

static std::vector<std::vector<uint8_t>> make_seeds() {
    Ctx& c = ctx();
    std::vector<std::vector<uint8_t>> seeds = {c.init, c.resp, c.data, c.echo};
    // 各长度的截断版本（覆盖长度检查边界）
    seeds.emplace_back(c.init.begin(), c.init.begin() + kHandshakeInitLen - 1);
    seeds.emplace_back(c.resp.begin(), c.resp.begin() + kHandshakeRespLen - 1);
    seeds.emplace_back(c.data.begin(), c.data.begin() + kDataPrefixLen + kAeadTagLen);
    return seeds;
}

int main(int argc, char** argv) {
    return fuzz::run(argc, argv, "handshake", make_seeds(), fn);
}
