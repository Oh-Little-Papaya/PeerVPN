#include "proto.h"

#include <arpa/inet.h>
#include <cstring>

namespace pvpn {

// ---------- TLV ----------

void TlvWriter::put(uint8_t tag, const void* data, uint16_t len) {
    buf_.push_back(tag);
    buf_.push_back(static_cast<uint8_t>(len >> 8));
    buf_.push_back(static_cast<uint8_t>(len & 0xff));
    const uint8_t* p = static_cast<const uint8_t*>(data);
    buf_.insert(buf_.end(), p, p + len);
}

void TlvWriter::put_u32(uint8_t tag, uint32_t v) {
    uint32_t be = htonl(v);
    put(tag, &be, sizeof(be));
}

void TlvWriter::put_addr(uint8_t tag, uint32_t ip, uint16_t port) {
    uint8_t tmp[6];
    uint32_t be_ip = htonl(ip);
    uint16_t be_port = htons(port);
    std::memcpy(tmp, &be_ip, 4);
    std::memcpy(tmp + 4, &be_port, 2);
    put(tag, tmp, sizeof(tmp));
}

void TlvWriter::put_node_id(uint8_t tag, const NodeId& id) {
    put(tag, id.data(), static_cast<uint16_t>(id.size()));
}

void TlvWriter::put_peer_addrs(const NodeId& id, const std::vector<AddrCand>& addrs) {
    std::vector<uint8_t> tmp(16 + addrs.size() * 6);
    std::memcpy(tmp.data(), id.data(), 16);
    for (size_t i = 0; i < addrs.size(); i++) {
        uint32_t be_ip = htonl(addrs[i].ip);
        uint16_t be_port = htons(addrs[i].port);
        std::memcpy(tmp.data() + 16 + i * 6, &be_ip, 4);
        std::memcpy(tmp.data() + 16 + i * 6 + 4, &be_port, 2);
    }
    put(kTagPeerAddrs, tmp.data(), static_cast<uint16_t>(tmp.size()));
}

void TlvWriter::put_peer_entry(const PeerInfo& p) {
    uint8_t tmp[58];
    std::memcpy(tmp, p.node_id.data(), 16);
    uint32_t be_vip = htonl(p.vip);
    uint32_t be_ip = htonl(p.ip);
    uint16_t be_port = htons(p.port);
    std::memcpy(tmp + 16, &be_vip, 4);
    std::memcpy(tmp + 20, &be_ip, 4);
    std::memcpy(tmp + 24, &be_port, 2);
    std::memcpy(tmp + 26, p.pk.data(), 32);
    put(kTagPeerEntry, tmp, sizeof(tmp));
}

bool TlvReader::next(uint8_t& tag, const uint8_t*& value, uint16_t& len) {
    if (pos_ + 3 > len_) return false;
    tag = data_[pos_];
    len = static_cast<uint16_t>((data_[pos_ + 1] << 8) | data_[pos_ + 2]);
    if (pos_ + 3 + len > len_) return false;
    value = data_ + pos_ + 3;
    pos_ += 3 + len;
    return true;
}

// ---------- 外层头部 ----------

std::vector<uint8_t> encode_packet(const Header& h, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out;
    out.reserve(kHeaderLen + payload.size());
    out.push_back(h.type);
    out.insert(out.end(), h.dst.begin(), h.dst.end());
    out.insert(out.end(), h.src.begin(), h.src.end());
    out.push_back(h.ttl);
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

bool decode_header(const uint8_t* data, size_t len, Header& h) {
    if (len < kHeaderLen) return false;
    h.type = data[0];
    std::memcpy(h.dst.data(), data + 1, 16);
    std::memcpy(h.src.data(), data + 17, 16);
    h.ttl = data[33];
    return true;
}

// ---------- REGISTER ----------

namespace {
// 解 6B 候选地址（IPv4 + port，均网络序）
AddrCand decode_addr6(const uint8_t* v) {
    AddrCand a;
    uint32_t be_ip;
    uint16_t be_port;
    std::memcpy(&be_ip, v, 4);
    std::memcpy(&be_port, v + 4, 2);
    a.ip = ntohl(be_ip);
    a.port = ntohs(be_port);
    return a;
}

// 把 kTagPeerAddrs 里的候选地址挂到 peers 中 node_id 匹配的条目上（改进 6）
void attach_peer_addrs(std::vector<PeerInfo>& peers, const uint8_t* value, uint16_t vlen) {
    if (vlen < 16 || (vlen - 16) % 6 != 0) return;  // 畸形：node_id + addr(6B)*n
    NodeId id{};
    std::memcpy(id.data(), value, 16);
    for (auto& p : peers) {
        if (p.node_id != id) continue;
        for (uint16_t off = 16; off + 6 <= vlen; off += 6)
            p.addrs.push_back(decode_addr6(value + off));
        return;
    }
    // node_id 不在列表里：忽略（防御畸形/越权数据）
}
} // namespace

std::vector<uint8_t> build_register(const NodeId& self, const Ed25519Pk& pk,
                                    std::optional<uint32_t> want_ip,
                                    const std::vector<AddrCand>& local_addrs) {
    TlvWriter w;
    w.put_node_id(kTagNodeId, self);
    w.put(kTagPubkey, pk.data(), static_cast<uint16_t>(pk.size()));
    if (want_ip.has_value()) w.put_u32(kTagWantIp, *want_ip);
    for (const auto& a : local_addrs) w.put_addr(kTagAddr, a.ip, a.port);  // 改进 6
    return w.buf();
}

bool parse_register(const uint8_t* payload, size_t len, NodeId& node_id, Ed25519Pk& pk,
                    std::optional<uint32_t>& want_ip, std::vector<AddrCand>& local_addrs) {
    bool got_id = false, got_pk = false;
    want_ip.reset();
    local_addrs.clear();
    TlvReader r(payload, len);
    uint8_t tag;
    const uint8_t* value;
    uint16_t vlen;
    while (r.next(tag, value, vlen)) {
        if (tag == kTagNodeId && vlen == 16) {
            std::memcpy(node_id.data(), value, 16);
            got_id = true;
        } else if (tag == kTagPubkey && vlen == 32) {
            std::memcpy(pk.data(), value, 32);
            got_pk = true;
        } else if (tag == kTagWantIp && vlen == 4) {
            uint32_t be;
            std::memcpy(&be, value, 4);
            want_ip = ntohl(be);
        } else if (tag == kTagAddr && vlen == 6) {
            local_addrs.push_back(decode_addr6(value));  // 改进 6：edge 上报的局域网候选地址
        }
        // 未知 tag 跳过，便于后续扩展
    }
    return got_id && got_pk;
}

// ---------- REGISTER_ACK ----------

std::vector<uint8_t> build_register_ack(uint32_t vip, const Ed25519Pk& sn_pk, uint32_t pool_net,
                                        uint8_t pool_prefix, const std::vector<PeerInfo>& peers) {
    TlvWriter w;
    w.put_u32(kTagVirtualIp, vip);
    w.put(kTagPubkey, sn_pk.data(), static_cast<uint16_t>(sn_pk.size()));
    // 改进 12：下发地址池网段（edge 以 supernode 的 --pool 为网段唯一事实来源）
    uint8_t cidr[5];
    uint32_t be_net = htonl(pool_net);
    std::memcpy(cidr, &be_net, 4);
    cidr[4] = pool_prefix;
    w.put(kTagPoolCidr, cidr, 5);
    for (const auto& p : peers) w.put_peer_entry(p);
    for (const auto& p : peers)  // 改进 6：附加候选地址（主地址已在 PEER_ENTRY 里）
        if (!p.addrs.empty()) w.put_peer_addrs(p.node_id, p.addrs);
    return w.buf();
}

bool parse_register_ack(const uint8_t* payload, size_t len, uint32_t& vip, Ed25519Pk& sn_pk,
                        uint32_t& pool_net, uint8_t& pool_prefix, std::vector<PeerInfo>& peers) {
    bool got_vip = false, got_pk = false;
    pool_net = 0;
    pool_prefix = 0;  // 未收到 POOL_CIDR（旧 supernode）时由调用方回退 /24
    peers.clear();
    TlvReader r(payload, len);
    uint8_t tag;
    const uint8_t* value;
    uint16_t vlen;
    while (r.next(tag, value, vlen)) {
        if (tag == kTagVirtualIp && vlen == 4) {
            uint32_t be;
            std::memcpy(&be, value, 4);
            vip = ntohl(be);
            got_vip = true;
        } else if (tag == kTagPubkey && vlen == 32) {
            std::memcpy(sn_pk.data(), value, 32);
            got_pk = true;
        } else if (tag == kTagPoolCidr && vlen == 5) {
            uint32_t be;
            std::memcpy(&be, value, 4);
            pool_net = ntohl(be);
            pool_prefix = value[4];
        } else if (tag == kTagPeerEntry && vlen == 58) {
            PeerInfo p;
            std::memcpy(p.node_id.data(), value, 16);
            uint32_t be_vip, be_ip;
            uint16_t be_port;
            std::memcpy(&be_vip, value + 16, 4);
            std::memcpy(&be_ip, value + 20, 4);
            std::memcpy(&be_port, value + 24, 2);
            p.vip = ntohl(be_vip);
            p.ip = ntohl(be_ip);
            p.port = ntohs(be_port);
            std::memcpy(p.pk.data(), value + 26, 32);
            peers.push_back(p);
        } else if (tag == kTagPeerAddrs) {
            attach_peer_addrs(peers, value, vlen);  // 改进 6
        }
    }
    return got_vip && got_pk;
}

// ---------- PEER_QUERY / PEER_INFO ----------

std::vector<uint8_t> build_peer_query(const NodeId& id) {
    TlvWriter w;
    w.put_node_id(kTagNodeId, id);
    return w.buf();
}

std::vector<uint8_t> build_peer_query(uint32_t vip) {
    TlvWriter w;
    w.put_u32(kTagVirtualIp, vip);
    return w.buf();
}

bool parse_peer_query(const uint8_t* payload, size_t len, std::optional<NodeId>& id,
                      std::optional<uint32_t>& vip) {
    id.reset();
    vip.reset();
    TlvReader r(payload, len);
    uint8_t tag;
    const uint8_t* value;
    uint16_t vlen;
    while (r.next(tag, value, vlen)) {
        if (tag == kTagNodeId && vlen == 16) {
            NodeId nid{};
            std::memcpy(nid.data(), value, 16);
            id = nid;
        } else if (tag == kTagVirtualIp && vlen == 4) {
            uint32_t be;
            std::memcpy(&be, value, 4);
            vip = ntohl(be);
        }
        // 未知 tag 跳过
    }
    return id.has_value() || vip.has_value();
}

std::vector<uint8_t> build_peer_info(const Ed25519Pk& sn_pk, const std::vector<PeerInfo>& peers) {
    TlvWriter w;
    w.put(kTagPubkey, sn_pk.data(), static_cast<uint16_t>(sn_pk.size()));
    for (const auto& p : peers) w.put_peer_entry(p);
    for (const auto& p : peers)  // 改进 6：附加候选地址
        if (!p.addrs.empty()) w.put_peer_addrs(p.node_id, p.addrs);
    return w.buf();
}

bool parse_peer_info(const uint8_t* payload, size_t len, Ed25519Pk& sn_pk,
                     std::vector<PeerInfo>& peers) {
    bool got_pk = false;
    peers.clear();
    TlvReader r(payload, len);
    uint8_t tag;
    const uint8_t* value;
    uint16_t vlen;
    while (r.next(tag, value, vlen)) {
        if (tag == kTagPubkey && vlen == 32) {
            std::memcpy(sn_pk.data(), value, 32);
            got_pk = true;
        } else if (tag == kTagPeerEntry && vlen == 58) {
            PeerInfo p;
            std::memcpy(p.node_id.data(), value, 16);
            uint32_t be_vip, be_ip;
            uint16_t be_port;
            std::memcpy(&be_vip, value + 16, 4);
            std::memcpy(&be_ip, value + 20, 4);
            std::memcpy(&be_port, value + 24, 2);
            p.vip = ntohl(be_vip);
            p.ip = ntohl(be_ip);
            p.port = ntohs(be_port);
            std::memcpy(p.pk.data(), value + 26, 32);
            peers.push_back(p);
        } else if (tag == kTagPeerAddrs) {
            attach_peer_addrs(peers, value, vlen);  // 改进 6
        }
        // 未知 tag 跳过
    }
    return got_pk;  // 空列表是合法的"未找到"应答
}

// ---------- 工具 ----------

bool ip_from_string(const std::string& s, uint32_t& out_host_order) {
    in_addr a{};
    if (inet_pton(AF_INET, s.c_str(), &a) != 1) return false;
    out_host_order = ntohl(a.s_addr);
    return true;
}

std::string ip_to_string(uint32_t ip_host_order) {
    in_addr a{};
    a.s_addr = htonl(ip_host_order);
    char buf[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &a, buf, sizeof(buf)) == nullptr) return {};
    return buf;
}

std::string node_id_hex(const NodeId& id) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (uint8_t b : id) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0xf]);
    }
    return out;
}

bool node_id_from_hex(const std::string& hex, NodeId& out) {
    if (hex.size() != 32) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 16; i++) {
        int hi = nib(hex[2 * i]);
        int lo = nib(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

} // namespace pvpn
