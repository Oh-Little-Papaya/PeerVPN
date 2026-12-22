#include "edge.h"

#include <algorithm>

namespace pvpn {

namespace {
constexpr auto kHandshakeRetry = std::chrono::milliseconds(1000);
constexpr auto kRekeyInterval = std::chrono::seconds(120);  // 会话密钥定期更换
constexpr uint64_t kRekeyCounter = 1ull << 60;              // 计数器接近上限也触发 rekey
constexpr auto kRekeyGrace = std::chrono::seconds(15);      // rekey 后旧接收密钥宽限期
constexpr auto kRekeyRetryMax = std::chrono::seconds(30);   // rekey 失败重试退避上限
} // namespace

void Edge::maybe_initiate_handshake(Peer& peer) {
    auto now = std::chrono::steady_clock::now();
    if (peer.session.state == SessionState::Handshaking &&
        now - peer.session.hs_started < kHandshakeRetry)
        return;  // 握手在途，等 RESP（M2 简化：期间数据包直接丢弃）

    send_handshake_init(peer, false);
}

void Edge::send_handshake_init(Peer& peer, bool rekey) {
    auto& sess = peer.session;
    if (sess.state == SessionState::Handshaking || sess.rekey_pending)
        secure_zero(sess.eph_sk.data(), sess.eph_sk.size());
    HandshakeNonce nonce;
    uint64_t ts = timestamp_ms();
    if (ts <= sess.last_hs_ts) ts = sess.last_hs_ts + 1;  // 保证对同一 peer 单调递增
    auto payload =
        build_handshake_init(identity_, peer.id, ts, sess.eph_pk, sess.eph_sk, nonce);
    sess.last_hs_ts = ts;
    if (rekey) {
        sess.rekey_pending = true;
        ++sess.rekey_attempts;
    } else {
        sess.state = SessionState::Handshaking;
    }
    sess.hs_started = std::chrono::steady_clock::now();

    Header h;
    h.type = kMsgHandshakeInit;
    h.dst = peer.id;
    h.src = identity_.id;
    auto pkt = encode_packet(h, payload);
    route_send(peer.id, pkt.data(), pkt.size(), false);  // 握手控制消息可走中继/多跳
    if (rekey)
        log(LogLevel::Info, "rekey: re-handshaking with %s (attempt %d)",
            node_id_hex(peer.id).c_str(), sess.rekey_attempts);
    else
        log(LogLevel::Info, "handshake initiated with %s", node_id_hex(peer.id).c_str());
}

void Edge::rekey_sessions() {
    auto now = std::chrono::steady_clock::now();
    // M7 rekey：会话满 kRekeyInterval 或发送计数器接近上限时，由 node_id 小的一方重新握手。
    // 平滑切换：rekey 期间旧会话保持 Established 继续使用，对端无响应不中断通信，
    // 按指数退避重试（1s/2s/4s/...，上限 kRekeyRetryMax）；新会话建立后旧接收密钥
    // 保留 kRekeyGrace 宽限期解密在途包（rotate_session / select_rx，见 crypto.h）。
    peers_.for_each([this, now](Peer& p) {
        auto& s = p.session;
        s.expire_old_rx(now);  // 宽限期到，安全擦除旧接收密钥
        if (s.state != SessionState::Established) return;
        if (identity_.id >= p.id) return;  // rekey 发起方固定为 node_id 小的一方（防双方同时发起）
        bool due = now - s.established_at > kRekeyInterval || s.tx_counter > kRekeyCounter;
        if (!due && !s.rekey_pending) return;
        if (s.rekey_pending) {
            // rekey 失败（对端无响应）：旧会话继续用，退避后重试
            auto backoff = kHandshakeRetry * (1 << std::min(s.rekey_attempts, 5));
            if (backoff > kRekeyRetryMax) backoff = kRekeyRetryMax;
            if (now - s.hs_started < backoff) return;
        }
        send_handshake_init(p, true);
    });
}

void Edge::handle_handshake_init(const Header& h, const uint8_t* payload, size_t len,
                                 const sockaddr_storage& from) {
    HandshakeInitData d;
    if (!verify_handshake_init(payload, len, h.src, identity_.id, d)) {
        log(LogLevel::Warn, "bad HANDSHAKE_INIT from %s (src=%s), ignored",
            addr_to_string(from).c_str(), node_id_hex(h.src).c_str());
        return;
    }

    Peer* peer = peers_.find_by_id(h.src);
    if (peer == nullptr) {
        // 只接受 supernode 下发过的 peer（防任意节点蹭网；发现走 REGISTER_ACK）
        log(LogLevel::Warn, "HANDSHAKE_INIT from unknown peer %s, ignored",
            node_id_hex(h.src).c_str());
        return;
    }
    auto now = std::chrono::steady_clock::now();
    note_peer_packet(*peer, from);  // 合法握手包来自直连地址则确认直连
    peer->last_seen = now;
    peer->pk = d.ed_pk;
    auto& sess = peer->session;

    // 同时发起握手的冲突消解：node_id 小的一方保持发起方角色，忽略对方 INIT；
    // 大的一方放弃自己的握手、转为响应方，双方最终收敛到同一条会话。
    if (sess.state == SessionState::Handshaking && identity_.id < h.src) return;

    // 握手 DoS 收紧：已建会话时，逐字节相同的 INIT 幂等重放 RESP；
    // 旧的、不同的 INIT 直接忽略（不重置会话）；只有时间戳更新的新 INIT 才重建
    switch (classify_handshake_init(sess.state, sess.last_init_ts, d.ts, sess.last_init,
                                    payload, len)) {
        case InitAction::Reject:
            log(LogLevel::Warn, "stale HANDSHAKE_INIT from %s (ts=%llu <= %llu), ignored",
                node_id_hex(h.src).c_str(), (unsigned long long)d.ts,
                (unsigned long long)sess.last_init_ts);
            return;
        case InitAction::Replay: {
            Header rh;
            rh.type = kMsgHandshakeResp;
            rh.dst = h.src;
            rh.src = identity_.id;
            auto pkt = encode_packet(rh, sess.last_resp);
            route_send(h.src, pkt.data(), pkt.size(), false);
            return;
        }
        case InitAction::Accept:
            break;
    }

    // 本端正 rekey 在途而对端发来更新的 INIT（如对端重启丢了会话）：
    // 对端的握手优先，取消本端 rekey，等下轮 rekey 周期再发起
    if (sess.rekey_pending) {
        sess.rekey_pending = false;
        sess.rekey_attempts = 0;
        secure_zero(sess.eph_sk.data(), sess.eph_sk.size());
    }

    X25519Pk eph_pk;
    X25519Sk eph_sk;
    HandshakeNonce nonce;
    uint32_t session_index;
    auto resp = build_handshake_resp(identity_, h.src, d.eph_pk, eph_pk, eph_sk, nonce,
                                     session_index);
    SessionKey tx, rx;
    if (!derive_session_keys(eph_sk, d.eph_pk, h.src, identity_.id, false, tx, rx)) {
        log(LogLevel::Warn, "handshake with %s failed: bad ephemeral key",
            node_id_hex(h.src).c_str());
        secure_zero(eph_sk.data(), eph_sk.size());
        return;
    }
    secure_zero(eph_sk.data(), eph_sk.size());

    sess.rotate_session(tx, rx, session_index, now, kRekeyGrace);  // 旧接收密钥转入宽限期
    sess.peer_pk = d.ed_pk;
    sess.last_init_ts = d.ts;
    sess.last_init.assign(payload, payload + len);
    sess.last_resp = resp;

    Header rh;
    rh.type = kMsgHandshakeResp;
    rh.dst = h.src;
    rh.src = identity_.id;
    auto pkt = encode_packet(rh, resp);
    route_send(h.src, pkt.data(), pkt.size(), false);
    log(LogLevel::Info, "session established with %s (responder, index=%08x)",
        node_id_hex(h.src).c_str(), session_index);
}

void Edge::handle_handshake_resp(const Header& h, const uint8_t* payload, size_t len,
                                 const sockaddr_storage& from) {
    Peer* peer = peers_.find_by_id(h.src);
    if (peer == nullptr) return;
    auto& sess = peer->session;
    // 受理两种在途握手：初始握手（Handshaking）与 rekey（Established + rekey_pending，
    // 期间旧会话保持可用）
    bool is_rekey = sess.state == SessionState::Established && sess.rekey_pending;
    if (sess.state != SessionState::Handshaking && !is_rekey) return;

    HandshakeRespData d;
    if (!verify_handshake_resp(payload, len, h.src, identity_.id, sess.eph_pk, d)) {
        log(LogLevel::Warn, "bad HANDSHAKE_RESP from %s (src=%s), ignored",
            addr_to_string(from).c_str(), node_id_hex(h.src).c_str());
        return;
    }

    SessionKey tx, rx;
    if (!derive_session_keys(sess.eph_sk, d.eph_pk, identity_.id, h.src, true, tx, rx)) {
        log(LogLevel::Warn, "handshake with %s failed: bad ephemeral key",
            node_id_hex(h.src).c_str());
        return;
    }

    auto now = std::chrono::steady_clock::now();
    note_peer_packet(*peer, from);  // 合法 RESP 来自直连地址则确认直连
    peer->last_seen = now;
    peer->pk = d.ed_pk;
    sess.rotate_session(tx, rx, d.session_index, now, kRekeyGrace);  // 旧接收密钥转入宽限期
    sess.peer_pk = d.ed_pk;
    sess.last_init.clear();
    sess.last_resp.clear();
    log(LogLevel::Info, "session established with %s (initiator%s, index=%08x)",
        node_id_hex(h.src).c_str(), is_rekey ? ", rekey" : "", d.session_index);
}

} // namespace pvpn
