#include "crypto.h"

#include <sodium.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string_view>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

#include "log.h"

namespace pvpn {

namespace {

void ensure_sodium() {
    static const bool ok = sodium_init() >= 0;
    if (!ok) throw std::runtime_error("sodium_init failed");
}

// Ed25519 签名（带域分离前缀）
void sign(const Ed25519Sk& sk, const char* domain, const std::vector<uint8_t>& msg,
          Ed25519Sig& sig_out) {
    std::vector<uint8_t> full;
    full.reserve(std::strlen(domain) + msg.size());
    full.insert(full.end(), domain, domain + std::strlen(domain));
    full.insert(full.end(), msg.begin(), msg.end());
    crypto_sign_detached(sig_out.data(), nullptr, full.data(), full.size(), sk.data());
}

bool verify_sig(const Ed25519Pk& pk, const char* domain, const std::vector<uint8_t>& msg,
                const uint8_t* sig) {
    std::vector<uint8_t> full;
    full.reserve(std::strlen(domain) + msg.size());
    full.insert(full.end(), domain, domain + std::strlen(domain));
    full.insert(full.end(), msg.begin(), msg.end());
    return crypto_sign_verify_detached(sig, full.data(), full.size(), pk.data()) == 0;
}

// HMAC-SHA256（任意长度密钥，用分段接口）
void hmac_sha256(const uint8_t* key, size_t klen, const uint8_t* data, size_t dlen,
                 uint8_t out[32]) {
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, key, klen);
    crypto_auth_hmacsha256_update(&st, data, dlen);
    crypto_auth_hmacsha256_final(&st, out);
    sodium_memzero(&st, sizeof(st));
}

// HKDF-Extract + 单块 Expand（输出恰为 32B，一次迭代即可）
void hkdf32(const uint8_t* salt, size_t salt_len, const uint8_t ikm[32], const char* info,
            uint8_t out[32]) {
    uint8_t prk[32];
    hmac_sha256(salt, salt_len, ikm, 32, prk);
    std::vector<uint8_t> t;
    t.insert(t.end(), info, info + std::strlen(info));
    t.push_back(0x01);
    hmac_sha256(prk, sizeof(prk), t.data(), t.size(), out);
    sodium_memzero(prk, sizeof(prk));
}

void put_be32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x >> 24));
    v.push_back(static_cast<uint8_t>(x >> 16));
    v.push_back(static_cast<uint8_t>(x >> 8));
    v.push_back(static_cast<uint8_t>(x));
}

void put_be64(std::vector<uint8_t>& v, uint64_t x) {
    for (int i = 7; i >= 0; i--) v.push_back(static_cast<uint8_t>(x >> (8 * i)));
}

// 12B AEAD nonce：高 4B 为 0，低 8B 为大端 counter
void aead_nonce(uint64_t counter, uint8_t nonce[crypto_aead_chacha20poly1305_IETF_NPUBBYTES]) {
    std::memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) nonce[4 + i] = static_cast<uint8_t>(counter >> (8 * (7 - i)));
}

void hex_encode(const uint8_t* data, size_t len, std::string& out) {
    static const char* digits = "0123456789abcdef";
    out.clear();
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0xf]);
    }
}

bool hex_decode(const std::string& hex, uint8_t* out, size_t len) {
    if (hex.size() != len * 2) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < len; i++) {
        int hi = nib(hex[2 * i]), lo = nib(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

} // namespace

// ---------- 身份 ----------

NodeId node_id_from_pubkey(const Ed25519Pk& pk) {
    ensure_sodium();
    uint8_t hash[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(hash, pk.data(), pk.size());
    NodeId id{};
    std::memcpy(id.data(), hash, id.size());
    sodium_memzero(hash, sizeof(hash));
    return id;
}

void secure_zero(void* p, size_t n) {
    ensure_sodium();
    sodium_memzero(p, n);
}

// 改进 21：公钥指纹（64 字符 hex）与 Ed25519Pk 互转（--show-fingerprint / --sn-fingerprint）
std::string pubkey_hex(const Ed25519Pk& pk) {
    std::string s;
    hex_encode(pk.data(), pk.size(), s);
    return s;
}

bool pubkey_from_hex(const std::string& hex, Ed25519Pk& out) {
    return hex_decode(hex, out.data(), out.size());
}

Identity generate_identity() {
    ensure_sodium();
    Identity id;
    crypto_sign_keypair(id.pk.data(), id.sk.data());
    id.id = node_id_from_pubkey(id.pk);
    return id;
}

Identity load_or_create_identity(const std::string& dir) {
    ensure_sodium();
    namespace fs = std::filesystem;
    fs::create_directories(dir);
    fs::path path = fs::path(dir) / "identity.key";

    {
        int fd = open(path.c_str(), O_RDONLY);
        if (fd >= 0) {
            char buf[256] = {};
            ssize_t n = read(fd, buf, sizeof(buf) - 1);
            close(fd);
            std::string hex(buf, n > 0 ? static_cast<size_t>(n) : 0);
            while (!hex.empty() && (hex.back() == '\n' || hex.back() == ' ')) hex.pop_back();
            Identity id;
            if (hex_decode(hex, id.sk.data(), id.sk.size())) {
                // 公钥从私钥派生，与落盘内容天然一致
                crypto_sign_ed25519_sk_to_pk(id.pk.data(), id.sk.data());
                id.id = node_id_from_pubkey(id.pk);
                return id;
            }
            log(LogLevel::Warn, "invalid %s, regenerating", path.c_str());
        }
    }

    Identity id = generate_identity();
    std::string hex;
    hex_encode(id.sk.data(), id.sk.size(), hex);
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, hex.data(), hex.size()) != static_cast<ssize_t>(hex.size()) ||
        write(fd, "\n", 1) != 1) {
        if (fd >= 0) close(fd);
        throw std::runtime_error("cannot write " + path.string());
    }
    close(fd);
    chmod(path.c_str(), 0600);  // 防止已有旧文件权限过宽
    log(LogLevel::Info, "generated new identity key, saved to %s", path.c_str());
    return id;
}

// ---------- 握手 ----------

// 签名消息主体（不含域前缀，域由调用方区分 INIT/RESP）
namespace {
std::vector<uint8_t> hs_signed_body(const X25519Pk& eph_pk, const Ed25519Pk& ed_pk,
                                    const HandshakeNonce& nonce,
                                    const NodeId& initiator_id, const NodeId& responder_id,
                                    const uint8_t* extra, size_t extra_len) {
    std::vector<uint8_t> m;
    m.reserve(eph_pk.size() + ed_pk.size() + nonce.size() + extra_len +
              initiator_id.size() + responder_id.size());
    m.insert(m.end(), eph_pk.begin(), eph_pk.end());
    m.insert(m.end(), ed_pk.begin(), ed_pk.end());
    m.insert(m.end(), nonce.begin(), nonce.end());
    if (extra != nullptr) m.insert(m.end(), extra, extra + extra_len);
    m.insert(m.end(), initiator_id.begin(), initiator_id.end());
    m.insert(m.end(), responder_id.begin(), responder_id.end());
    return m;
}
} // namespace

std::vector<uint8_t> build_handshake_init(const Identity& self, const NodeId& responder_id,
                                          uint64_t ts, X25519Pk& eph_pk_out,
                                          X25519Sk& eph_sk_out, HandshakeNonce& nonce_out) {
    ensure_sodium();
    crypto_box_keypair(eph_pk_out.data(), eph_sk_out.data());
    randombytes_buf(nonce_out.data(), nonce_out.size());

    // 时间戳进签名覆盖（防篡改），响应方据其拒绝旧 INIT 重放
    std::vector<uint8_t> extra;
    put_be64(extra, ts);
    auto body = hs_signed_body(eph_pk_out, self.pk, nonce_out, self.id, responder_id,
                               extra.data(), extra.size());
    Ed25519Sig sig;
    sign(self.sk, "PVPN-HS-INIT", body, sig);

    std::vector<uint8_t> out;
    out.reserve(kHandshakeInitLen);
    out.insert(out.end(), eph_pk_out.begin(), eph_pk_out.end());
    out.insert(out.end(), self.pk.begin(), self.pk.end());
    out.insert(out.end(), nonce_out.begin(), nonce_out.end());
    put_be64(out, ts);
    out.insert(out.end(), sig.begin(), sig.end());
    return out;
}

bool verify_handshake_init(const uint8_t* payload, size_t len, const NodeId& src_id,
                           const NodeId& self_id, HandshakeInitData& out) {
    ensure_sodium();
    if (len != kHandshakeInitLen) return false;
    std::memcpy(out.eph_pk.data(), payload, 32);
    std::memcpy(out.ed_pk.data(), payload + 32, 32);
    std::memcpy(out.nonce.data(), payload + 64, kHandshakeNonceLen);
    size_t off = 64 + kHandshakeNonceLen;
    out.ts = 0;
    for (size_t i = 0; i < kHandshakeTsLen; i++)
        out.ts = (out.ts << 8) | payload[off + i];
    const uint8_t* sig = payload + off + kHandshakeTsLen;

    // 完整公钥哈希必须等于外层头部声明的发起方 node_id（防冒名）
    if (node_id_from_pubkey(out.ed_pk) != src_id) return false;

    std::vector<uint8_t> extra;
    put_be64(extra, out.ts);
    auto body = hs_signed_body(out.eph_pk, out.ed_pk, out.nonce, src_id, self_id, extra.data(),
                               extra.size());
    return verify_sig(out.ed_pk, "PVPN-HS-INIT", body, sig);
}

InitAction classify_handshake_init(SessionState state, uint64_t last_init_ts, uint64_t ts,
                                   const std::vector<uint8_t>& last_init, const uint8_t* raw,
                                   size_t len) {
    if (state != SessionState::Established) return InitAction::Accept;  // 无已建会话可保护
    // 逐字节相同的 INIT 重传：幂等重放 RESP（先于时间戳判断——同一 INIT 的 ts 并不"更新"）
    if (len == last_init.size() &&
        (len == 0 || std::memcmp(raw, last_init.data(), len) == 0))
        return InitAction::Replay;
    // 旧的、不同的 INIT：拒绝，不重置已建会话
    return ts > last_init_ts ? InitAction::Accept : InitAction::Reject;
}

std::vector<uint8_t> build_handshake_resp(const Identity& self, const NodeId& initiator_id,
                                          const X25519Pk& initiator_eph_pk,
                                          X25519Pk& eph_pk_out, X25519Sk& eph_sk_out,
                                          HandshakeNonce& nonce_out, uint32_t& session_index_out) {
    ensure_sodium();
    crypto_box_keypair(eph_pk_out.data(), eph_sk_out.data());
    randombytes_buf(nonce_out.data(), nonce_out.size());
    session_index_out = randombytes_random();

    // 回显发起方临时公钥，把 RESP 绑定到本次 INIT
    std::vector<uint8_t> extra;
    put_be32(extra, session_index_out);
    extra.insert(extra.end(), initiator_eph_pk.begin(), initiator_eph_pk.end());

    auto body = hs_signed_body(eph_pk_out, self.pk, nonce_out, initiator_id, self.id,
                               extra.data(), extra.size());
    Ed25519Sig sig;
    sign(self.sk, "PVPN-HS-RESP", body, sig);

    std::vector<uint8_t> out;
    out.reserve(kHandshakeRespLen);
    out.insert(out.end(), eph_pk_out.begin(), eph_pk_out.end());
    out.insert(out.end(), self.pk.begin(), self.pk.end());
    out.insert(out.end(), nonce_out.begin(), nonce_out.end());
    put_be32(out, session_index_out);
    out.insert(out.end(), initiator_eph_pk.begin(), initiator_eph_pk.end());
    out.insert(out.end(), sig.begin(), sig.end());
    return out;
}

bool verify_handshake_resp(const uint8_t* payload, size_t len, const NodeId& src_id,
                           const NodeId& self_id, const X25519Pk& expected_initiator_eph_pk,
                           HandshakeRespData& out) {
    ensure_sodium();
    if (len != kHandshakeRespLen) return false;
    std::memcpy(out.eph_pk.data(), payload, 32);
    std::memcpy(out.ed_pk.data(), payload + 32, 32);
    std::memcpy(out.nonce.data(), payload + 64, kHandshakeNonceLen);
    size_t off = 64 + kHandshakeNonceLen;
    out.session_index = (static_cast<uint32_t>(payload[off]) << 24) |
                        (static_cast<uint32_t>(payload[off + 1]) << 16) |
                        (static_cast<uint32_t>(payload[off + 2]) << 8) | payload[off + 3];
    X25519Pk echo;
    std::memcpy(echo.data(), payload + off + 4, 32);
    const uint8_t* sig = payload + off + 36;

    if (node_id_from_pubkey(out.ed_pk) != src_id) return false;
    // 回显的必须是本端当前这次握手用的临时公钥，否则是过期/串会话的 RESP
    if (echo != expected_initiator_eph_pk) return false;

    std::vector<uint8_t> extra;
    put_be32(extra, out.session_index);
    extra.insert(extra.end(), echo.begin(), echo.end());
    auto body = hs_signed_body(out.eph_pk, out.ed_pk, out.nonce, self_id, src_id, extra.data(),
                               extra.size());
    return verify_sig(out.ed_pk, "PVPN-HS-RESP", body, sig);
}

bool derive_session_keys(const X25519Sk& eph_sk, const X25519Pk& peer_eph_pk,
                         const NodeId& initiator_id, const NodeId& responder_id,
                         bool i_am_initiator, SessionKey& tx_out, SessionKey& rx_out) {
    ensure_sodium();
    uint8_t shared[32];
    if (crypto_scalarmult(shared, eph_sk.data(), peer_eph_pk.data()) != 0) return false;

    std::vector<uint8_t> salt;
    salt.insert(salt.end(), initiator_id.begin(), initiator_id.end());
    salt.insert(salt.end(), responder_id.begin(), responder_id.end());
    SessionKey i2r, r2i;
    hkdf32(salt.data(), salt.size(), shared, "pvpn-key-i2r", i2r.data());
    hkdf32(salt.data(), salt.size(), shared, "pvpn-key-r2i", r2i.data());
    tx_out = i_am_initiator ? i2r : r2i;
    rx_out = i_am_initiator ? r2i : i2r;
    sodium_memzero(shared, sizeof(shared));
    sodium_memzero(i2r.data(), i2r.size());
    sodium_memzero(r2i.data(), r2i.size());
    return true;
}

// ---------- ROUTE_UPDATE ----------

namespace {
constexpr size_t kMaxRouteEntries = 64;
constexpr size_t kMaxSubnetEntries = 32;  // 网段条目上限（改进 23）

// 签名内容：advertiser_id || timestamp(8B BE 毫秒，改进 9) || 0x01 || 路由条目
//   || 0x02 || 出口条目 || 0x03 || 网段条目（改进 23，定长规范编码）
std::vector<uint8_t> rtu_signed_body(const NodeId& advertiser, uint64_t ts,
                                     const std::vector<RouteEntry>& entries,
                                     const std::vector<RouteEntry>& exits,
                                     const std::vector<SubnetEntry>& subnets) {
    std::vector<uint8_t> m;
    m.insert(m.end(), advertiser.begin(), advertiser.end());
    put_be64(m, ts);
    m.push_back(0x01);
    for (const auto& e : entries) {
        m.insert(m.end(), e.dest.begin(), e.dest.end());
        m.push_back(e.hops);
    }
    m.push_back(0x02);
    for (const auto& e : exits) {
        m.insert(m.end(), e.dest.begin(), e.dest.end());
        m.push_back(e.hops);
    }
    m.push_back(0x03);
    for (const auto& e : subnets) {
        m.insert(m.end(), e.origin.begin(), e.origin.end());
        m.push_back(e.is_v6 ? 1 : 0);
        m.insert(m.end(), e.net.begin(), e.net.end());
        m.push_back(e.prefix);
        m.push_back(e.hops);
    }
    return m;
}
} // namespace

std::vector<uint8_t> build_route_update(const Identity& self, uint64_t ts,
                                        const std::vector<RouteEntry>& entries,
                                        const std::vector<RouteEntry>& exit_entries,
                                        const std::vector<SubnetEntry>& subnet_entries) {
    ensure_sodium();
    // 超过上限截断（拷贝后截，入参是 const）
    std::vector<RouteEntry> es(entries.begin(),
                               entries.begin() + std::min(entries.size(), kMaxRouteEntries));
    std::vector<RouteEntry> xs(
        exit_entries.begin(),
        exit_entries.begin() + std::min(exit_entries.size(), kMaxRouteEntries));
    std::vector<SubnetEntry> ss(
        subnet_entries.begin(),
        subnet_entries.begin() + std::min(subnet_entries.size(), kMaxSubnetEntries));
    auto body = rtu_signed_body(self.id, ts, es, xs, ss);
    Ed25519Sig sig;
    sign(self.sk, "PVPN-RTU", body, sig);

    TlvWriter w;
    // 改进 9：时间戳 8B BE 毫秒（旧格式为 4B 秒，不兼容）
    std::vector<uint8_t> tsb;
    put_be64(tsb, ts);
    w.put(kTagTimestamp, tsb.data(), static_cast<uint16_t>(tsb.size()));
    for (const auto& e : es) {
        uint8_t tmp[17];
        std::memcpy(tmp, e.dest.data(), 16);
        tmp[16] = e.hops;
        w.put(kTagRouteEntry, tmp, sizeof(tmp));
    }
    for (const auto& e : xs) {
        uint8_t tmp[17];
        std::memcpy(tmp, e.dest.data(), 16);
        tmp[16] = e.hops;
        w.put(kTagExitEntry, tmp, sizeof(tmp));
    }
    for (const auto& e : ss) {
        // 改进 23：网段条目——v4 走 kTagSubnetEntry（22B），v6 走 kTagSubnetEntry6（34B）
        uint8_t tmp[34];
        std::memcpy(tmp, e.origin.data(), 16);
        if (e.is_v6) {
            std::memcpy(tmp + 16, e.net.data(), 16);
            tmp[32] = e.prefix;
            tmp[33] = e.hops;
            w.put(kTagSubnetEntry6, tmp, 34);
        } else {
            std::memcpy(tmp + 16, e.net.data(), 4);
            tmp[20] = e.prefix;
            tmp[21] = e.hops;
            w.put(kTagSubnetEntry, tmp, 22);
        }
    }
    w.put(kTagSignature, sig.data(), static_cast<uint16_t>(sig.size()));
    return w.buf();
}

bool verify_route_update(const uint8_t* payload, size_t len, const Ed25519Pk& expected_pk,
                         const NodeId& advertiser_id, uint64_t last_accepted_ts,
                         uint64_t& ts_out, std::vector<RouteEntry>& out,
                         std::vector<RouteEntry>& exits_out, std::vector<SubnetEntry>& subnets_out) {
    ensure_sodium();
    bool got_ts = false, got_sig = false;
    uint64_t ts = 0;
    Ed25519Sig sig{};
    out.clear();
    exits_out.clear();
    subnets_out.clear();
    TlvReader r(payload, len);
    uint8_t tag;
    const uint8_t* value;
    uint16_t vlen;
    while (r.next(tag, value, vlen)) {
        if (tag == kTagTimestamp && vlen == 8) {  // 改进 9：8B BE 毫秒
            for (int i = 0; i < 8; i++) ts = (ts << 8) | value[i];
            got_ts = true;
        } else if ((tag == kTagRouteEntry || tag == kTagExitEntry) && vlen == 17) {
            auto& dst_list = tag == kTagRouteEntry ? out : exits_out;
            if (dst_list.size() >= kMaxRouteEntries) return false;
            RouteEntry e;
            std::memcpy(e.dest.data(), value, 16);
            e.hops = value[16];
            dst_list.push_back(e);
        } else if ((tag == kTagSubnetEntry && vlen == 22) ||
                   (tag == kTagSubnetEntry6 && vlen == 34)) {
            // 改进 23：网段条目（v4 22B / v6 34B）
            if (subnets_out.size() >= kMaxSubnetEntries) return false;
            SubnetEntry e;
            std::memcpy(e.origin.data(), value, 16);
            e.is_v6 = tag == kTagSubnetEntry6;
            std::memcpy(e.net.data(), value + 16, e.is_v6 ? 16 : 4);
            e.prefix = value[e.is_v6 ? 32 : 20];
            e.hops = value[e.is_v6 ? 33 : 21];
            subnets_out.push_back(e);
        } else if (tag == kTagSignature && vlen == 64) {
            std::memcpy(sig.data(), value, 64);
            got_sig = true;
        }
        // 未知 tag 跳过
    }
    if (!got_ts || !got_sig) return false;
    if (ts <= last_accepted_ts) return false;  // 旧通告/重放

    auto body = rtu_signed_body(advertiser_id, ts, out, exits_out, subnets_out);
    if (!verify_sig(expected_pk, "PVPN-RTU", body, sig.data())) return false;
    ts_out = ts;
    return true;
}

// ---------- 控制面签名 + PSK 准入 + TOFU（改进 3）----------

namespace {

// 拆分控制消息：提取 TIMESTAMP/SIGNATURE/AUTH_MAC，body_out = 其余 TLV 原文（保持顺序）。
// 缺 TIMESTAMP 或 SIGNATURE（含旧版无签名消息）返回 false。
bool control_split(const uint8_t* payload, size_t len, uint32_t& ts, Ed25519Sig& sig,
                   bool& has_mac, std::array<uint8_t, 32>& mac, std::vector<uint8_t>& body_out) {
    bool got_ts = false, got_sig = false;
    has_mac = false;
    body_out.clear();
    TlvReader r(payload, len);
    uint8_t tag;
    const uint8_t* value;
    uint16_t vlen;
    while (r.next(tag, value, vlen)) {
        if (tag == kTagTimestamp && vlen == 4) {
            uint32_t be;
            std::memcpy(&be, value, 4);
            ts = ntohl(be);
            got_ts = true;
        } else if (tag == kTagSignature && vlen == 64) {
            std::memcpy(sig.data(), value, 64);
            got_sig = true;
        } else if (tag == kTagAuthMac && vlen == 32) {
            std::memcpy(mac.data(), value, 32);
            has_mac = true;
        } else {
            // 其余 TLV 原样进签名覆盖（含 tag/len 头，共 3B）
            body_out.push_back(tag);
            body_out.push_back(static_cast<uint8_t>(vlen >> 8));
            body_out.push_back(static_cast<uint8_t>(vlen & 0xff));
            body_out.insert(body_out.end(), value, value + vlen);
        }
    }
    return got_ts && got_sig;
}

// 签名/HMAC 共同覆盖的内容：msg_type || dst || src || ts(BE) || body
std::vector<uint8_t> control_signed_body(uint8_t msg_type, const NodeId& dst, const NodeId& src,
                                         uint32_t ts, const uint8_t* body, size_t body_len) {
    std::vector<uint8_t> m;
    constexpr size_t kPrefixLen = 1 + 16 + 16 + 4;
    if (body_len > m.max_size() - kPrefixLen) throw std::length_error("control packet too large");
    m.reserve(kPrefixLen + body_len);
    m.push_back(msg_type);
    m.insert(m.end(), dst.begin(), dst.end());
    m.insert(m.end(), src.begin(), src.end());
    put_be32(m, ts);
    m.insert(m.end(), body, body + body_len);
    return m;
}

} // namespace

const char* ctrl_auth_str(CtrlAuth r) {
    switch (r) {
        case CtrlAuth::Ok: return "ok";
        case CtrlAuth::BadFormat: return "missing/invalid TIMESTAMP or SIGNATURE";
        case CtrlAuth::StaleTs: return "timestamp out of window (replay?)";
        case CtrlAuth::BadSig: return "bad signature";
        case CtrlAuth::PskMissing: return "PSK required but AUTH_MAC missing";
        case CtrlAuth::PskMismatch: return "PSK mismatch";
        case CtrlAuth::Replay: return "duplicate signature (replay)";
    }
    return "?";
}

// ---------- 控制消息签名查重缓存（改进 22）----------

SeenSigCache::SeenSigCache(size_t cap)
    : cap_(std::max(size_t{1}, cap)), slots_(new Slot[cap_]), buckets_(cap_, cap_) {}

size_t SeenSigCache::bucket(const Ed25519Sig& sig) const {
    std::string_view bytes(reinterpret_cast<const char*>(sig.data()), sig.size());
    return std::hash<std::string_view>{}(bytes) % cap_;
}

void SeenSigCache::evict() {
    auto& oldest = slots_[head_];
    auto* link = &buckets_[bucket(oldest.sig)];
    while (*link != head_) link = &slots_[*link].next;
    *link = oldest.next;
    head_ = (head_ + 1) % cap_;
    --size_;
}

bool SeenSigCache::seen_or_insert(const Ed25519Sig& sig, uint32_t now) {
    while (size_ && uint64_t(now) >= uint64_t(slots_[head_].time) + kSeenSigTtl) evict();
    auto& first = buckets_[bucket(sig)];
    for (size_t i = first; i != cap_; i = slots_[i].next)
        if (slots_[i].sig == sig) return true;
    // 先查重再淘汰，满池时重放不能挤掉最老的有效条目。
    if (size_ == cap_) evict();
    size_t slot = (head_ + size_++) % cap_;
    slots_[slot] = {sig, now, first};
    first = slot;
    return false;
}

void control_sign(const Identity& self, const char* domain, uint8_t msg_type, const NodeId& dst,
                  uint32_t ts, const uint8_t* psk, std::vector<uint8_t>& payload) {
    ensure_sodium();
    auto body = control_signed_body(msg_type, dst, self.id, ts, payload.data(), payload.size());
    TlvWriter w;
    if (psk != nullptr) {
        uint8_t mac[32];
        hmac_sha256(psk, 32, body.data(), body.size(), mac);
        w.put(kTagAuthMac, mac, sizeof(mac));
        sodium_memzero(mac, sizeof(mac));
    }
    Ed25519Sig sig;
    sign(self.sk, domain, body, sig);
    w.put_u32(kTagTimestamp, ts);
    w.put(kTagSignature, sig.data(), static_cast<uint16_t>(sig.size()));
    payload.insert(payload.end(), w.buf().begin(), w.buf().end());
}

CtrlAuth control_verify(const char* domain, uint8_t msg_type, const NodeId& dst,
                        const NodeId& src, const Ed25519Pk& signer_pk, const uint8_t* psk,
                        const uint8_t* payload, size_t len, uint32_t now, uint32_t& ts_out,
                        SeenSigCache* seen) {
    ensure_sodium();
    uint32_t ts = 0;
    Ed25519Sig sig{};
    bool has_mac = false;
    std::array<uint8_t, 32> mac{};
    std::vector<uint8_t> body;
    if (!control_split(payload, len, ts, sig, has_mac, mac, body)) return CtrlAuth::BadFormat;

    auto signed_body = control_signed_body(msg_type, dst, src, ts, body.data(), body.size());
    // PSK 准入门：本端配了 PSK 才强制；验完即擦除期望 MAC
    if (psk != nullptr) {
        if (!has_mac) return CtrlAuth::PskMissing;
        uint8_t expect[32];
        hmac_sha256(psk, 32, signed_body.data(), signed_body.size(), expect);
        bool ok = sodium_memcmp(expect, mac.data(), sizeof(expect)) == 0;
        sodium_memzero(expect, sizeof(expect));
        if (!ok) return CtrlAuth::PskMismatch;
    }
    uint32_t skew = now >= ts ? now - ts : ts - now;
    if (skew > kControlTsSkew) return CtrlAuth::StaleTs;
    if (!verify_sig(signer_pk, domain, signed_body, sig.data())) return CtrlAuth::BadSig;
    // 改进 22：验签通过后查重——窗口内重放签名逐字节相同，重复直接拒
    if (seen != nullptr && seen->seen_or_insert(sig, now)) return CtrlAuth::Replay;
    ts_out = ts;
    return CtrlAuth::Ok;
}

// ---------- supernode 公钥 TOFU ----------

TofuStore::TofuStore(const std::string& dir) {
    namespace fs = std::filesystem;
    fs::create_directories(dir);
    path_ = (fs::path(dir) / "tofu_supernodes").string();
    std::ifstream in(path_);
    std::string addr, hex;
    while (in >> addr >> hex) {
        Ed25519Pk pk{};
        if (hex_decode(hex, pk.data(), pk.size())) known_[addr] = pk;
    }
}

void TofuStore::save() const {
    std::ofstream out(path_, std::ios::trunc);
    for (const auto& [addr, pk] : known_) {
        std::string hex;
        hex_encode(pk.data(), pk.size(), hex);
        out << addr << " " << hex << "\n";
    }
    out.close();
    chmod(path_.c_str(), 0600);
}

void TofuStore::pin(const std::string& addr, const Ed25519Pk& pk) {
    pinned_[addr] = pk;  // 预置指纹：check 时优先于 TOFU，不走首信、不落盘
    log(LogLevel::Info, "pinned supernode %s pubkey fingerprint (node_id=%s)", addr.c_str(),
        node_id_hex(node_id_from_pubkey(pk)).c_str());
}

bool TofuStore::check(const std::string& addr, const Ed25519Pk& pk) {
    // 改进 21：预置指纹的地址只接受指定公钥，不一致一律拒绝（消除 TOFU 首信窗口）
    auto p = pinned_.find(addr);
    if (p != pinned_.end()) return p->second == pk;
    auto it = known_.find(addr);
    if (it != known_.end()) return it->second == pk;
    // 首次见到：信任并持久化（TOFU）
    known_[addr] = pk;
    save();
    log(LogLevel::Info, "TOFU: trusting supernode %s, pubkey %s... (persisted to %s)",
        addr.c_str(), node_id_hex(node_id_from_pubkey(pk)).c_str(), path_.c_str());
    return true;
}

// ---------- ECHO 出口探测认证（改进 20）----------

namespace {

// ECHO/ECHO_REPLY 的 MAC 覆盖内容：域前缀 || cookie(8B BE) || prober || exit_node。
// 域前缀区分探测与应答（防反射重放），双方 node_id 绑定会话对（防跨节点重放）。
std::vector<uint8_t> echo_mac_body(const NodeId& prober, const NodeId& exit_node,
                                   uint64_t cookie, bool reply) {
    const char* domain = reply ? "PVPN-ECHOREPLY" : "PVPN-ECHO";
    std::vector<uint8_t> m;
    m.insert(m.end(), domain, domain + std::strlen(domain));
    put_be64(m, cookie);
    m.insert(m.end(), prober.begin(), prober.end());
    m.insert(m.end(), exit_node.begin(), exit_node.end());
    return m;
}

} // namespace

std::vector<uint8_t> build_echo_payload(const SessionKey& key, const NodeId& prober,
                                        const NodeId& exit_node, uint64_t cookie, bool reply) {
    ensure_sodium();
    auto body = echo_mac_body(prober, exit_node, cookie, reply);
    uint8_t mac[kEchoMacLen];
    hmac_sha256(key.data(), key.size(), body.data(), body.size(), mac);
    std::vector<uint8_t> out;
    out.reserve(kEchoPayloadLen);
    put_be64(out, cookie);
    out.insert(out.end(), mac, mac + kEchoMacLen);
    sodium_memzero(mac, sizeof(mac));
    return out;
}

bool verify_echo_payload(const uint8_t* payload, size_t len, const SessionKey& key,
                         const NodeId& prober, const NodeId& exit_node, bool reply,
                         uint64_t& cookie_out) {
    ensure_sodium();
    if (len != kEchoPayloadLen) return false;
    uint64_t cookie = 0;
    for (size_t i = 0; i < kEchoCookieLen; i++) cookie = (cookie << 8) | payload[i];
    auto body = echo_mac_body(prober, exit_node, cookie, reply);
    uint8_t expect[kEchoMacLen];
    hmac_sha256(key.data(), key.size(), body.data(), body.size(), expect);
    bool ok = sodium_memcmp(expect, payload + kEchoCookieLen, kEchoMacLen) == 0;
    sodium_memzero(expect, sizeof(expect));
    if (!ok) return false;
    cookie_out = cookie;
    return true;
}

// ---------- DATA 加解密 ----------

namespace {
static_assert(kAeadTagLen == crypto_aead_chacha20poly1305_IETF_ABYTES);
constexpr size_t kPayloadOverhead = kDataPrefixLen + kAeadTagLen;

bool encrypt_payload(const SessionKey& key, uint32_t session_index, uint64_t counter,
                     std::span<const uint8_t> aad, std::span<const uint8_t> plain, uint8_t* out) {
    ensure_sodium();
    uint8_t nonce[crypto_aead_chacha20poly1305_IETF_NPUBBYTES];
    aead_nonce(counter, nonce);
    const uint32_t si = htonl(session_index);
    std::memcpy(out, &si, kSessionIndexLen);
    std::memcpy(out + kSessionIndexLen, nonce + 4, kDataCounterLen);

    unsigned long long clen = 0;
    return crypto_aead_chacha20poly1305_ietf_encrypt(
               out + kDataPrefixLen, &clen, plain.data(), plain.size(), aad.data(), aad.size(),
               nullptr, nonce, key.data()) == 0 && clen == plain.size() + kAeadTagLen;
}

bool valid_data_payload(std::span<const uint8_t> payload, uint32_t expect_session_index) {
    if (payload.size() < kPayloadOverhead) return false;
    uint32_t si;
    std::memcpy(&si, payload.data(), kSessionIndexLen);
    return ntohl(si) == expect_session_index;
}

// 仅在 valid_data_payload 校验过长度和会话后调用。
bool decrypt_payload(std::span<const uint8_t> payload, const SessionKey& key,
                     std::span<const uint8_t> aad, uint64_t& counter_out, uint8_t* out) {
    ensure_sodium();
    uint64_t counter = 0;
    for (size_t i = 0; i < kDataCounterLen; i++)
        counter = (counter << 8) | payload[kSessionIndexLen + i];

    uint8_t nonce[crypto_aead_chacha20poly1305_IETF_NPUBBYTES];
    aead_nonce(counter, nonce);
    auto ct = payload.subspan(kDataPrefixLen);
    unsigned long long plen = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(out, &plen, nullptr, ct.data(), ct.size(),
                                                  aad.data(), aad.size(), nonce, key.data()) != 0 ||
        plen != ct.size() - kAeadTagLen)
        return false;
    counter_out = counter;
    return true;
}
} // namespace

size_t build_data_packet(const Header& h, const SessionKey& tx_key, uint32_t session_index,
                         uint64_t counter, std::span<const uint8_t> plain, std::span<uint8_t> packet) {
    if (h.type != kMsgData || packet.size() < kDataOverhead ||
        plain.size() > packet.size() - kDataOverhead ||
        plain.size() > crypto_aead_chacha20poly1305_IETF_MESSAGEBYTES_MAX)
        return 0;
    auto aad = encode_header(h);
    std::memcpy(packet.data(), aad.data(), aad.size());
    aad[kHeaderTtlOffset] = 0;
    if (!encrypt_payload(tx_key, session_index, counter, aad, plain, packet.data() + kHeaderLen))
        return 0;
    return kDataOverhead + plain.size();
}

bool decrypt_data_in_place(std::span<const uint8_t> raw_header, std::span<uint8_t> payload,
                           const SessionKey& rx_key, uint32_t expect_session_index,
                           uint64_t& counter_out, std::span<const uint8_t>& plain_out) {
    plain_out = {};
    if (raw_header.size() != kHeaderLen || raw_header[0] != kMsgData ||
        !valid_data_payload(payload, expect_session_index))
        return false;
    std::array<uint8_t, kHeaderLen> aad;
    std::memcpy(aad.data(), raw_header.data(), aad.size());
    aad[kHeaderTtlOffset] = 0;
    auto plain = payload.subspan(kDataPrefixLen, payload.size() - kPayloadOverhead);
    if (!decrypt_payload(payload, rx_key, aad, counter_out, plain.data())) return false;
    plain_out = plain;
    return true;
}

std::vector<uint8_t> build_data_payload(const SessionKey& tx_key, uint32_t session_index,
                                        uint64_t counter, const uint8_t* aad, size_t aad_len,
                                        const uint8_t* plain, size_t plain_len) {
    if (plain_len > crypto_aead_chacha20poly1305_IETF_MESSAGEBYTES_MAX ||
        plain_len > SIZE_MAX - kPayloadOverhead)
        return {};
    std::vector<uint8_t> out(kPayloadOverhead + plain_len);
    if (!encrypt_payload(tx_key, session_index, counter, {aad, aad_len}, {plain, plain_len},
                         out.data()))
        return {};
    return out;
}

bool parse_data_payload(const uint8_t* payload, size_t len, const SessionKey& rx_key,
                        uint32_t expect_session_index, const uint8_t* aad, size_t aad_len,
                        uint64_t& counter_out, std::vector<uint8_t>& plain_out) {
    if (!valid_data_payload({payload, len}, expect_session_index)) return false;
    plain_out.resize(len - kPayloadOverhead);
    if (!decrypt_payload({payload, len}, rx_key, {aad, aad_len}, counter_out, plain_out.data())) {
        plain_out.clear();
        return false;
    }
    return true;
}

// ---------- 防重放窗口 ----------

bool ReplayWindow::check_and_update(uint64_t counter) {
    if (!started_) {
        started_ = true;
        highest_ = counter;
        bitmap_ = 0;
        return true;
    }
    if (counter > highest_) {
        uint64_t shift = counter - highest_;
        bitmap_ = shift >= 64 ? 0 : (bitmap_ << shift);
        if (shift <= 64) bitmap_ |= 1ull << (shift - 1);  // 旧的 highest_ 标记为已收
        highest_ = counter;
        return true;
    }
    uint64_t diff = highest_ - counter;
    if (diff > 64) return false;               // 太旧，已滑出窗口
    if (diff == 0) return false;               // highest_ 本身必已收过
    uint64_t bit = 1ull << (diff - 1);
    if (bitmap_ & bit) return false;           // 重复
    bitmap_ |= bit;
    return true;
}

// ---------- peer 会话状态 ----------

void PeerSession::rotate_session(const SessionKey& tx, const SessionKey& rx, uint32_t new_index,
                                 std::chrono::steady_clock::time_point now,
                                 std::chrono::steady_clock::duration grace) {
    if (state == SessionState::Established) {
        // rekey 平滑切换：旧接收密钥转入宽限期（覆盖前先擦除上一轮的旧密钥），
        // 旧发送密钥立即作废——发送只走新密钥
        if (has_old) secure_zero(old_rx_key.data(), old_rx_key.size());
        old_rx_key = rx_key;
        old_session_index = session_index;
        old_rx_window = rx_window;
        old_expire = now + grace;
        has_old = true;
        secure_zero(tx_key.data(), tx_key.size());
    } else if (has_old) {
        // 防御：非已建状态不应残留旧密钥
        secure_zero(old_rx_key.data(), old_rx_key.size());
        has_old = false;
    }
    state = SessionState::Established;
    tx_key = tx;
    rx_key = rx;
    session_index = new_index;
    tx_counter = 0;
    rx_window = ReplayWindow{};
    last_activity = now;
    established_at = now;
    rekey_pending = false;
    rekey_attempts = 0;
    secure_zero(eph_sk.data(), eph_sk.size());  // 临时私钥用完即擦
}

void PeerSession::expire_old_rx(std::chrono::steady_clock::time_point now) {
    if (has_old && now >= old_expire) {
        secure_zero(old_rx_key.data(), old_rx_key.size());
        has_old = false;
    }
}

bool PeerSession::select_rx(uint32_t si, std::chrono::steady_clock::time_point now,
                            const SessionKey*& key_out, ReplayWindow*& win_out) {
    if (state != SessionState::Established) return false;
    if (si == session_index) {
        key_out = &rx_key;
        win_out = &rx_window;
        return true;
    }
    if (has_old && si == old_session_index && now < old_expire) {
        key_out = &old_rx_key;
        win_out = &old_rx_window;
        return true;
    }
    return false;
}

} // namespace pvpn
