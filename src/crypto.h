#pragma once

// M2 端到端加密：Ed25519 身份密钥、X25519 握手、ChaCha20-Poly1305 会话、防重放。
//
// 身份：每个节点一对长期 Ed25519 密钥（持久化在 data-dir），node_id = SHA-256(公钥) 前 16B。
//
// 握手（payload 定长二进制）：
//   HANDSHAKE_INIT（160B）：eph_x25519_pk(32) | ed25519_pk(32) | nonce(24) |
//                           timestamp(8B BE，发起方墙钟毫秒) | sig(64)
//     sig 覆盖："PVPN-HS-INIT" || eph_pk || ed_pk || nonce || timestamp || initiator_id || responder_id
//     timestamp 由发起方单调递增生成；响应方已建会话时只接受时间戳更新的 INIT，
//     旧的（不同的）INIT 直接忽略——防握手重放重置已建会话（DoS 收紧）。
//   HANDSHAKE_RESP（188B）：eph_x25519_pk(32) | ed25519_pk(32) | nonce(24) |
//                           session_index(4B BE) | initiator_eph_pk 回显(32) | sig(64)
//     sig 覆盖："PVPN-HS-RESP" || 以上全部字段 || initiator_id || responder_id
//   双方各自 crypto_scalarmult(自己 eph_sk, 对方 eph_pk) 得共享密钥，
//   HKDF-HMAC-SHA256（salt = initiator_id || responder_id）导出两把会话密钥：
//     info "pvpn-key-i2r" = 发起方 -> 响应方，info "pvpn-key-r2i" = 响应方 -> 发起方。
//   session_index 由响应方随机生成，标识本次会话（DATA 里携带）。
//
// rekey 平滑切换：新会话建立后旧接收密钥保留短暂宽限期（仅用于解密在途包），
//   发送立即用新密钥；按 DATA 的 session_index 区分新旧会话选密钥；宽限期过后旧密钥安全擦除。
//
// DATA payload：4B session_index(BE) | 8B counter(BE) | AEAD 密文；
//   外层头部作为 AAD，但 TTL 会被中继节点递减（传输中可变），
//   计算/校验 AAD 时一律把 TTL 字节（头部偏移 33）置 0；nonce 12B = 4B 零 || 8B counter(BE)。

#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "proto.h"

namespace pvpn {

constexpr size_t kHandshakeNonceLen = 24;
constexpr size_t kHandshakeTsLen = 8;  // INIT 时间戳（墙钟毫秒，BE）
constexpr size_t kSessionIndexLen = 4;
constexpr size_t kDataCounterLen = 8;
constexpr size_t kAeadTagLen = 16;  // chacha20poly1305_ietf tag

using HandshakeNonce = std::array<uint8_t, kHandshakeNonceLen>;
using SessionKey = std::array<uint8_t, 32>;
using Ed25519Sig = std::array<uint8_t, 64>;

constexpr size_t kHandshakeInitLen = 32 + 32 + kHandshakeNonceLen + kHandshakeTsLen + 64;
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
    uint64_t ts = 0;  // 发起方时间戳（墙钟毫秒，签名覆盖）
};

struct HandshakeRespData {
    X25519Pk eph_pk;
    Ed25519Pk ed_pk;
    HandshakeNonce nonce;
    uint32_t session_index = 0;
};

// 发起方：构造 HANDSHAKE_INIT payload，输出临时密钥对（私钥需保存到收到 RESP 为止）。
// ts 为发起方时间戳（墙钟毫秒），调用方需保证对同一 peer 单调递增。
std::vector<uint8_t> build_handshake_init(const Identity& self, const NodeId& responder_id,
                                          uint64_t ts, X25519Pk& eph_pk_out,
                                          X25519Sk& eph_sk_out, HandshakeNonce& nonce_out);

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

// ---------- 握手 DoS 收紧（INIT 受理决策） ----------

enum class SessionState { None, Handshaking, Established };

enum class InitAction {
    Accept,  // 无已建会话，或时间戳更新的新 INIT：走完整握手（rekey）
    Replay,  // 逐字节相同的 INIT 重传：幂等重放缓存的 RESP，不重建会话
    Reject,  // 旧的、不同的 INIT：直接忽略，已建会话不受干扰
};

// 响应方收到验签通过的 INIT 后的受理决策。
// state/last_init_ts/last_init 为当前会话状态；ts/raw/len 为收到的 INIT。
InitAction classify_handshake_init(SessionState state, uint64_t last_init_ts, uint64_t ts,
                                   const std::vector<uint8_t>& last_init, const uint8_t* raw,
                                   size_t len);

// ---------- ROUTE_UPDATE（距离矢量通告，长期密钥签名） ----------

// payload = TIMESTAMP(8B BE) + ROUTE_ENTRY(17B)*n + EXIT_ENTRY(17B)*m + SIGNATURE(64B)，TLV 编码。
// EXIT_ENTRY 的 dest 是出口节点的 node_id（即宣告 "0.0.0.0/0 via 该节点"）。
// 时间戳为墙钟毫秒（改进 9，与握手 INIT 时间戳同风格）：秒级精度下同秒两次通告后者会被
// 误拒，毫秒级避免该问题。与旧 4B 秒级格式不兼容（项目无线上旧节点顾虑，直接切换）。
// 签名覆盖："PVPN-RTU" || advertiser_id || timestamp(8B BE) || 0x01 || 路由条目 || 0x02 || 出口条目。
// last_accepted_ts：本端已接受的该通告者最大时间戳，防旧通告重放。
std::vector<uint8_t> build_route_update(const Identity& self, uint64_t ts,
                                        const std::vector<RouteEntry>& entries,
                                        const std::vector<RouteEntry>& exit_entries);
bool verify_route_update(const uint8_t* payload, size_t len, const Ed25519Pk& expected_pk,
                         const NodeId& advertiser_id, uint64_t last_accepted_ts,
                         uint64_t& ts_out, std::vector<RouteEntry>& out,
                         std::vector<RouteEntry>& exits_out);

// ---------- 控制面签名 + PSK 准入 + supernode 公钥 TOFU（改进 3）----------
//
// REGISTER / PEER_QUERY 由发送 edge 签名，REGISTER_ACK / PEER_INFO 由 supernode 签名。
// 签名（及 PSK 的 HMAC）覆盖：msg_type(1B) || dst(16B) || src(16B) || timestamp(4B BE)
//   || 原 payload 全部 TLV 原文——全部字段与时间戳都在覆盖范围内，防篡改、防跨消息类型混淆。
// 时间戳为 unix 秒，接收方要求与本端时钟偏差 <= kControlTsSkew（防旧消息重放窗口）。
// PSK 准入（可选）：双方配置同一 32B PSK 时，REGISTER/PEER_QUERY 追加
//   AUTH_MAC = HMAC-SHA256(psk, 上述覆盖内容)；supernode 配了 PSK 才强制校验，
//   未配则开放注册（同现状）。

// 控制消息时间戳允许的最大偏差（秒，防重放窗口）
constexpr uint32_t kControlTsSkew = 300;

// 控制消息校验结果（用于区分日志）
enum class CtrlAuth {
    Ok,           // 校验通过
    BadFormat,    // 缺 TIMESTAMP/SIGNATURE 或 TLV 畸形（含旧版无签名消息）
    StaleTs,      // 时间戳偏差超限（旧消息重放/时钟偏移）
    BadSig,       // 签名验不过（篡改/冒名）
    PskMissing,   // 本端配置了 PSK 但消息没有 AUTH_MAC
    PskMismatch,  // AUTH_MAC 不匹配（双方 PSK 不一致）
};

const char* ctrl_auth_str(CtrlAuth r);

// 给控制消息 payload 追加 [AUTH_MAC] + TIMESTAMP + SIGNATURE（就地 append）。
// msg_type/dst 与发送方身份 self 绑定进签名；psk 非空（32B）时追加 AUTH_MAC 准入门。
void control_sign(const Identity& self, const char* domain, uint8_t msg_type, const NodeId& dst,
                  uint32_t ts, const uint8_t* psk, std::vector<uint8_t>& payload);

// 校验控制消息：psk 非空时先验 AUTH_MAC，再查时间戳偏差（now 为本地 unix 秒），
// 最后用 signer_pk 验签。通过返回 CtrlAuth::Ok 且 ts_out 输出消息时间戳；
// payload 原样交上层解析（TIMESTAMP/SIGNATURE/AUTH_MAC 作为未知 tag 被跳过）。
CtrlAuth control_verify(const char* domain, uint8_t msg_type, const NodeId& dst,
                        const NodeId& src, const Ed25519Pk& signer_pk, const uint8_t* psk,
                        const uint8_t* payload, size_t len, uint32_t now, uint32_t& ts_out);

// supernode 公钥 TOFU 存储：持久化在 <dir>/tofu_supernodes（每行 "<ip:port> <64hex>"）。
// 首次见到的地址信任其公钥并落盘；之后同一地址公钥不一致返回 false（调用方拒绝并告警）。
class TofuStore {
public:
    explicit TofuStore(const std::string& dir);
    bool check(const std::string& addr, const Ed25519Pk& pk);

private:
    std::string path_;
    std::map<std::string, Ed25519Pk> known_;
    void save() const;
};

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

struct PeerSession {
    SessionState state = SessionState::None;
    Ed25519Pk peer_pk{};  // 对端长期公钥（REGISTER_ACK 或握手消息中学到）

    // 握手中（本端为发起方）需保留的临时状态
    X25519Pk eph_pk{};
    X25519Sk eph_sk{};
    std::chrono::steady_clock::time_point hs_started{};
    uint64_t last_hs_ts = 0;  // 本端发起握手最近使用的 INIT 时间戳（保证单调递增）

    // 已建立的会话
    SessionKey tx_key{};
    SessionKey rx_key{};
    uint32_t session_index = 0;
    uint64_t tx_counter = 0;
    ReplayWindow rx_window;
    std::chrono::steady_clock::time_point last_activity{};
    std::chrono::steady_clock::time_point established_at{};  // 会话建立时间（M7 rekey 依据）

    // rekey 在途标记：旧会话保持 Established 继续使用（对端无响应不中断通信），
    // 由 route tick 按指数退避重试握手
    bool rekey_pending = false;
    int rekey_attempts = 0;

    // rekey 平滑切换：旧会话接收密钥宽限期保留，仅用于解密在途包（发送立即用新密钥）；
    // 到期由 expire_old_rx 安全擦除
    bool has_old = false;
    SessionKey old_rx_key{};
    uint32_t old_session_index = 0;
    ReplayWindow old_rx_window;
    std::chrono::steady_clock::time_point old_expire{};

    // 握手 DoS 收紧：本端作为响应方已接受的最大 INIT 时间戳（旧 INIT 重放不重置会话）
    uint64_t last_init_ts = 0;

    // 响应方幂等重放缓存：相同 INIT 原文重发相同 RESP，不重建会话（防握手重放打乱已建会话）
    std::vector<uint8_t> last_init;
    std::vector<uint8_t> last_resp;

    // 安装新会话密钥（初始握手或 rekey 完成）。已建会话时旧接收密钥转入宽限期，
    // 旧发送密钥立即安全擦除；临时私钥一并擦除。
    void rotate_session(const SessionKey& tx, const SessionKey& rx, uint32_t new_index,
                        std::chrono::steady_clock::time_point now,
                        std::chrono::steady_clock::duration grace);
    // 宽限期到期则安全擦除旧接收密钥
    void expire_old_rx(std::chrono::steady_clock::time_point now);
    // 按 DATA 的 session_index 选解密密钥与防重放窗口：当前会话优先，
    // 其次宽限期内的旧会话；都不可用返回 false
    bool select_rx(uint32_t si, std::chrono::steady_clock::time_point now,
                   const SessionKey*& key_out, ReplayWindow*& win_out);
};

} // namespace pvpn
