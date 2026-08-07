#pragma once

// M2 端到端加密：Ed25519 身份密钥、X25519 握手、ChaCha20-Poly1305 会话、防重放。
//
// 身份：每个节点一对长期 Ed25519 密钥（持久化在 data-dir），node_id = SHA-256(公钥) 前 16B。
//
// 握手（payload 定长二进制）：
//   HANDSHAKE_INIT（152B）：eph_x25519_pk(32) | ed25519_pk(32) | nonce(24) | sig(64)
//     sig 覆盖："PVPN-HS-INIT" || eph_pk || ed_pk || nonce || initiator_id || responder_id
//   HANDSHAKE_RESP（188B）：eph_x25519_pk(32) | ed25519_pk(32) | nonce(24) |
//                           session_index(4B BE) | initiator_eph_pk 回显(32) | sig(64)
//     sig 覆盖："PVPN-HS-RESP" || 以上全部字段 || initiator_id || responder_id
//   双方各自 crypto_scalarmult(自己 eph_sk, 对方 eph_pk) 得共享密钥，
//   HKDF-HMAC-SHA256（salt = initiator_id || responder_id）导出两把会话密钥：
//     info "pvpn-key-i2r" = 发起方 -> 响应方，info "pvpn-key-r2i" = 响应方 -> 发起方。
//   session_index 由响应方随机生成，标识本次会话（DATA 里携带，重握手后旧包即失效）。
//
// DATA payload：4B session_index(BE) | 8B counter(BE) | AEAD 密文；
//   外层头部作为 AAD，但 TTL 会被中继节点递减（传输中可变），
//   计算/校验 AAD 时一律把 TTL 字节（头部偏移 33）置 0；nonce 12B = 4B 零 || 8B counter(BE)。

#include <array>
#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

#include "proto.h"

namespace pvpn {

constexpr size_t kHandshakeNonceLen = 24;
constexpr size_t kSessionIndexLen = 4;
constexpr size_t kDataCounterLen = 8;
constexpr size_t kAeadTagLen = 16;  // chacha20poly1305_ietf tag

using HandshakeNonce = std::array<uint8_t, kHandshakeNonceLen>;
using SessionKey = std::array<uint8_t, 32>;
using Ed25519Sig = std::array<uint8_t, 64>;

constexpr size_t kHandshakeInitLen = 32 + 32 + kHandshakeNonceLen + 64;
constexpr size_t kHandshakeRespLen = 32 + 32 + kHandshakeNonceLen + kSessionIndexLen + 32 + 64;
constexpr size_t kDataPrefixLen = kSessionIndexLen + kDataCounterLen;

// ---------- 身份 ----------

struct Identity {
    Ed25519Pk pk{};
    Ed25519Sk sk{};
    NodeId id{};  // = node_id_from_pubkey(pk)
};

NodeId node_id_from_pubkey(const Ed25519Pk& pk);

// 安全清零（临时私钥等敏感内存）
void secure_zero(void* p, size_t n);

// 生成一对新身份密钥（内存中，不落盘）
Identity generate_identity();

// 从 <dir>/identity.key（hex 编码的 64B 私钥，0600 权限）加载；不存在则生成并落盘
Identity load_or_create_identity(const std::string& dir);

// ---------- 握手 ----------

struct HandshakeInitData {
    X25519Pk eph_pk;
    Ed25519Pk ed_pk;
    HandshakeNonce nonce;
};

struct HandshakeRespData {
    X25519Pk eph_pk;
    Ed25519Pk ed_pk;
    HandshakeNonce nonce;
    uint32_t session_index = 0;
};

// 发起方：构造 HANDSHAKE_INIT payload，输出临时密钥对（私钥需保存到收到 RESP 为止）
std::vector<uint8_t> build_handshake_init(const Identity& self, const NodeId& responder_id,
                                          X25519Pk& eph_pk_out, X25519Sk& eph_sk_out,
                                          HandshakeNonce& nonce_out);

// 响应方：校验 INIT（签名 + 公钥哈希 == src_id + 双方 node_id 匹配）；成功解析出对端信息
bool verify_handshake_init(const uint8_t* payload, size_t len, const NodeId& src_id,
                           const NodeId& self_id, HandshakeInitData& out);

// 响应方：构造 HANDSHAKE_RESP payload（session_index 在此随机生成并输出）
std::vector<uint8_t> build_handshake_resp(const Identity& self, const NodeId& initiator_id,
                                          const X25519Pk& initiator_eph_pk,
                                          X25519Pk& eph_pk_out, X25519Sk& eph_sk_out,
                                          HandshakeNonce& nonce_out, uint32_t& session_index_out);

// 发起方：校验 RESP（签名 + 公钥哈希 == src_id + 本端当前临时公钥回显匹配）
bool verify_handshake_resp(const uint8_t* payload, size_t len, const NodeId& src_id,
                           const NodeId& self_id, const X25519Pk& expected_initiator_eph_pk,
                           HandshakeRespData& out);

// 双方各自调用：ECDH + HKDF 导出双向会话密钥（i_am_initiator 决定 tx/rx 方向）
bool derive_session_keys(const X25519Sk& eph_sk, const X25519Pk& peer_eph_pk,
                         const NodeId& initiator_id, const NodeId& responder_id,
                         bool i_am_initiator, SessionKey& tx_out, SessionKey& rx_out);

// ---------- ROUTE_UPDATE（距离矢量通告，长期密钥签名） ----------

// payload = TIMESTAMP(4B BE) + ROUTE_ENTRY(17B)*n + EXIT_ENTRY(17B)*m + SIGNATURE(64B)，TLV 编码。
// EXIT_ENTRY 的 dest 是出口节点的 node_id（即宣告 "0.0.0.0/0 via 该节点"）。
// 签名覆盖："PVPN-RTU" || advertiser_id || timestamp(BE) || 0x01 || 路由条目 || 0x02 || 出口条目。
// last_accepted_ts：本端已接受的该通告者最大时间戳，防旧通告重放。
std::vector<uint8_t> build_route_update(const Identity& self, uint32_t ts,
                                        const std::vector<RouteEntry>& entries,
                                        const std::vector<RouteEntry>& exit_entries);
bool verify_route_update(const uint8_t* payload, size_t len, const Ed25519Pk& expected_pk,
                         const NodeId& advertiser_id, uint32_t last_accepted_ts,
                         uint32_t& ts_out, std::vector<RouteEntry>& out,
                         std::vector<RouteEntry>& exits_out);

// ---------- DATA 加解密 ----------

// payload = session_index(4B BE) | counter(8B BE) | AEAD 密文；aad 为外层头部原始字节
std::vector<uint8_t> build_data_payload(const SessionKey& tx_key, uint32_t session_index,
                                        uint64_t counter, const uint8_t* aad, size_t aad_len,
                                        const uint8_t* plain, size_t plain_len);

// 校验长度并拆出 session_index / counter / 密文区间，然后 AEAD 解密（含 tag 校验）。
// 防重放窗口由调用方在解密成功后更新。
bool parse_data_payload(const uint8_t* payload, size_t len, const SessionKey& rx_key,
                        uint32_t expect_session_index, const uint8_t* aad, size_t aad_len,
                        uint64_t& counter_out, std::vector<uint8_t>& plain_out);

// ---------- 防重放窗口（64 位滑动窗口） ----------

class ReplayWindow {
public:
    // counter 新鲜则记录并返回 true；重复或过旧（落后最高值超过 64）返回 false
    bool check_and_update(uint64_t counter);

private:
    bool started_ = false;
    uint64_t highest_ = 0;  // 已收到的最大 counter
    uint64_t bitmap_ = 0;   // bit i 表示 counter == highest_-1-i 是否已收到
};

// ---------- peer 会话状态 ----------

enum class SessionState { None, Handshaking, Established };

struct PeerSession {
    SessionState state = SessionState::None;
    Ed25519Pk peer_pk{};  // 对端长期公钥（REGISTER_ACK 或握手消息中学到）

    // 握手中（本端为发起方）需保留的临时状态
    X25519Pk eph_pk{};
    X25519Sk eph_sk{};
    std::chrono::steady_clock::time_point hs_started{};

    // 已建立的会话
    SessionKey tx_key{};
    SessionKey rx_key{};
    uint32_t session_index = 0;
    uint64_t tx_counter = 0;
    ReplayWindow rx_window;
    std::chrono::steady_clock::time_point last_activity{};
    std::chrono::steady_clock::time_point established_at{};  // 会话建立时间（M7 rekey 依据）

    // 响应方幂等重放缓存：相同 INIT 原文重发相同 RESP，不重建会话（防握手重放打乱已建会话）
    std::vector<uint8_t> last_init;
    std::vector<uint8_t> last_resp;
};

} // namespace pvpn
