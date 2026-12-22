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

// 候选地址编码：v4 6B（IPv4+port），v6 18B（IPv6+port），均网络序
static void encode_cand(uint8_t* out, const AddrCand& c) {
    if (c.is_v6) {
        std::memcpy(out, c.ip.data(), 16);
        uint16_t be_port = htons(c.port);
        std::memcpy(out + 16, &be_port, 2);
    } else {
        std::memcpy(out, c.ip.data(), 4);
        uint16_t be_port = htons(c.port);
        std::memcpy(out + 4, &be_port, 2);
    }
}

// 候选地址解码：vlen 6 = v4，18 = v6
static AddrCand decode_cand(const uint8_t* v, bool is_v6) {
    AddrCand c;
    c.is_v6 = is_v6;
    if (is_v6) {
        std::memcpy(c.ip.data(), v, 16);
        uint16_t be_port;
        std::memcpy(&be_port, v + 16, 2);
        c.port = ntohs(be_port);
    } else {
        std::memcpy(c.ip.data(), v, 4);
        uint16_t be_port;
        std::memcpy(&be_port, v + 4, 2);
        c.port = ntohs(be_port);
    }
    return c;
}

void TlvWriter::put_addr_cand(const AddrCand& c) {
    uint8_t tmp[18];
    encode_cand(tmp, c);
    if (c.is_v6)
        put(kTagAddr6, tmp, 18);
    else
        put(kTagAddr, tmp, 6);
}

void TlvWriter::put_node_id(uint8_t tag, const NodeId& id) {
    put(tag, id.data(), static_cast<uint16_t>(id.size()));
}

void TlvWriter::put_peer_addrs(const NodeId& id, const std::vector<AddrCand>& addrs) {
    // 按 family 分组：v4 进 kTagPeerAddrs（6B*n），v6 进 kTagPeerAddrs6（18B*n）
    std::vector<uint8_t> v4, v6;
    for (const auto& a : addrs) {
        uint8_t tmp[18];
        encode_cand(tmp, a);
        auto& dst = a.is_v6 ? v6 : v4;
        size_t n = a.is_v6 ? 18 : 6;
        dst.insert(dst.end(), tmp, tmp + n);
    }
    if (!v4.empty()) {
        std::vector<uint8_t> tmp(16 + v4.size());
        std::memcpy(tmp.data(), id.data(), 16);
        std::memcpy(tmp.data() + 16, v4.data(), v4.size());
        put(kTagPeerAddrs, tmp.data(), static_cast<uint16_t>(tmp.size()));
    }
    if (!v6.empty()) {
        std::vector<uint8_t> tmp(16 + v6.size());
        std::memcpy(tmp.data(), id.data(), 16);
        std::memcpy(tmp.data() + 16, v6.data(), v6.size());
        put(kTagPeerAddrs6, tmp.data(), static_cast<uint16_t>(tmp.size()));
    }
}

void TlvWriter::put_peer_entry(const PeerInfo& p) {
    uint8_t tmp[70];
    std::memcpy(tmp, p.node_id.data(), 16);
    uint32_t be_vip = htonl(p.vip);
    std::memcpy(tmp + 16, &be_vip, 4);
    if (p.addr.is_v6) {
        std::memcpy(tmp + 20, p.addr.ip.data(), 16);
        uint16_t be_port = htons(p.addr.port);
        std::memcpy(tmp + 36, &be_port, 2);
        std::memcpy(tmp + 38, p.pk.data(), 32);
        put(kTagPeerEntry6, tmp, 70);
    } else {
        std::memcpy(tmp + 20, p.addr.ip.data(), 4);
        uint16_t be_port = htons(p.addr.port);
        std::memcpy(tmp + 24, &be_port, 2);
        std::memcpy(tmp + 26, p.pk.data(), 32);
        put(kTagPeerEntry, tmp, 58);
    }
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

std::array<uint8_t, kHeaderLen> encode_header(const Header& h) {
    std::array<uint8_t, kHeaderLen> header{};
    header[0] = h.type;
    std::memcpy(header.data() + 1, h.dst.data(), h.dst.size());
    std::memcpy(header.data() + 1 + h.dst.size(), h.src.data(), h.src.size());
    header[kHeaderTtlOffset] = h.ttl;
    return header;
}

std::vector<uint8_t> encode_packet(const Header& h, const std::vector<uint8_t>& payload) {
    auto header = encode_header(h);
    std::vector<uint8_t> out;
    out.reserve(kHeaderLen + payload.size());
    out.insert(out.end(), header.begin(), header.end());
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

bool decode_header(const uint8_t* data, size_t len, Header& h) {
    if (len < kHeaderLen) return false;
    h.type = data[0];
    std::memcpy(h.dst.data(), data + 1, 16);
    std::memcpy(h.src.data(), data + 17, 16);
    h.ttl = data[kHeaderTtlOffset];
    return true;
}

// ---------- REGISTER ----------

namespace {
// 把 kTagPeerAddrs / kTagPeerAddrs6 里的候选地址挂到 peers 中 node_id 匹配的条目上
// （改进 6；改进 16 起 v6 走 kTagPeerAddrs6，18B*n）
void attach_peer_addrs(std::vector<PeerInfo>& peers, const uint8_t* value, uint16_t vlen,
                       bool is_v6) {
    size_t alen = is_v6 ? 18 : 6;
    if (vlen < 16 || (vlen - 16) % alen != 0) return;  // 畸形：node_id + addr*n
    NodeId id{};
    std::memcpy(id.data(), value, 16);
    for (auto& p : peers) {
        if (p.node_id != id) continue;
        for (uint16_t off = 16; off + alen <= vlen; off += alen)
            p.addrs.push_back(decode_cand(value + off, is_v6));
        return;
    }
    // node_id 不在列表里：忽略（防御畸形/越权数据）
}

// 解 PEER_ENTRY（58B）/ PEER_ENTRY6（70B）为 PeerInfo
PeerInfo decode_peer_entry(const uint8_t* value, bool is_v6) {
    PeerInfo p;
    std::memcpy(p.node_id.data(), value, 16);
    uint32_t be_vip;
    std::memcpy(&be_vip, value + 16, 4);
    p.vip = ntohl(be_vip);
    if (is_v6) {
        p.addr.is_v6 = true;
        std::memcpy(p.addr.ip.data(), value + 20, 16);
        uint16_t be_port;
        std::memcpy(&be_port, value + 36, 2);
        p.addr.port = ntohs(be_port);
        std::memcpy(p.pk.data(), value + 38, 32);
    } else {
        std::memcpy(p.addr.ip.data(), value + 20, 4);
        uint16_t be_port;
        std::memcpy(&be_port, value + 24, 2);
        p.addr.port = ntohs(be_port);
        std::memcpy(p.pk.data(), value + 26, 32);
    }
    return p;
}
} // namespace

std::vector<uint8_t> build_register(const NodeId& self, const Ed25519Pk& pk,
                                    std::optional<uint32_t> want_ip,
                                    const std::vector<AddrCand>& local_addrs) {
    TlvWriter w;
    w.put_node_id(kTagNodeId, self);
    w.put(kTagPubkey, pk.data(), static_cast<uint16_t>(pk.size()));
    if (want_ip.has_value()) w.put_u32(kTagWantIp, *want_ip);
    for (const auto& a : local_addrs) w.put_addr_cand(a);  // 改进 6/16：v4/v6 候选地址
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
            local_addrs.push_back(decode_cand(value, false));  // 改进 6：edge 上报的局域网候选地址
        } else if (tag == kTagAddr6 && vlen == 18) {
            local_addrs.push_back(decode_cand(value, true));  // 改进 16：v6 候选地址
        }
        // 未知 tag 跳过，便于后续扩展
    }
    return got_id && got_pk;
}

// ---------- REGISTER_ACK ----------

std::vector<uint8_t> build_register_ack(uint32_t vip, const Ed25519Pk& sn_pk, uint32_t pool_net,
                                        uint8_t pool_prefix, const std::optional<PoolV6>& pool6,
                                        const std::vector<PeerInfo>& peers) {
    TlvWriter w;
    w.put_u32(kTagVirtualIp, vip);
    w.put(kTagPubkey, sn_pk.data(), static_cast<uint16_t>(sn_pk.size()));
    // 改进 12：下发地址池网段（edge 以 supernode 的 --pool 为网段唯一事实来源）
    uint8_t cidr[5];
    uint32_t be_net = htonl(pool_net);
    std::memcpy(cidr, &be_net, 4);
    cidr[4] = pool_prefix;
    w.put(kTagPoolCidr, cidr, 5);
    // 改进 16：配了 --pool-v6 才下发 v6 地址池（edge 据此派生自身/peer 的 v6 虚拟地址）
    if (pool6.has_value()) {
        uint8_t cidr6[17];
        std::memcpy(cidr6, pool6->prefix.data(), 16);
        cidr6[16] = pool6->len;
        w.put(kTagPoolCidr6, cidr6, 17);
    }
    for (const auto& p : peers) w.put_peer_entry(p);
    for (const auto& p : peers)  // 改进 6：附加候选地址（主地址已在 PEER_ENTRY 里）
        if (!p.addrs.empty()) w.put_peer_addrs(p.node_id, p.addrs);
    return w.buf();
}

bool parse_register_ack(const uint8_t* payload, size_t len, uint32_t& vip, Ed25519Pk& sn_pk,
                        uint32_t& pool_net, uint8_t& pool_prefix, std::optional<PoolV6>& pool6,
                        std::vector<PeerInfo>& peers) {
    bool got_vip = false, got_pk = false;
    pool_net = 0;
    pool_prefix = 0;  // 未收到 POOL_CIDR（旧 supernode）时由调用方回退 /24
    pool6.reset();    // 未收到 POOL_CIDR6：纯 v4（改进 16）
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
        } else if (tag == kTagPoolCidr6 && vlen == 17) {
            PoolV6 p6;
            std::memcpy(p6.prefix.data(), value, 16);
            p6.len = value[16];
            pool6 = p6;
        } else if (tag == kTagPeerEntry && vlen == 58) {
            peers.push_back(decode_peer_entry(value, false));
        } else if (tag == kTagPeerEntry6 && vlen == 70) {
            peers.push_back(decode_peer_entry(value, true));
        } else if (tag == kTagPeerAddrs) {
            attach_peer_addrs(peers, value, vlen, false);  // 改进 6
        } else if (tag == kTagPeerAddrs6) {
            attach_peer_addrs(peers, value, vlen, true);  // 改进 16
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
            peers.push_back(decode_peer_entry(value, false));
        } else if (tag == kTagPeerEntry6 && vlen == 70) {
            peers.push_back(decode_peer_entry(value, true));
        } else if (tag == kTagPeerAddrs) {
            attach_peer_addrs(peers, value, vlen, false);  // 改进 6
        } else if (tag == kTagPeerAddrs6) {
            attach_peer_addrs(peers, value, vlen, true);  // 改进 16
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

bool ip6_from_string(const std::string& s, std::array<uint8_t, 16>& out) {
    in6_addr a{};
    if (inet_pton(AF_INET6, s.c_str(), &a) != 1) return false;
    std::memcpy(out.data(), a.s6_addr, 16);
    return true;
}

std::string ip6_to_string(const std::array<uint8_t, 16>& ip) {
    in6_addr a{};
    std::memcpy(a.s6_addr, ip.data(), 16);
    char buf[INET6_ADDRSTRLEN];
    if (inet_ntop(AF_INET6, &a, buf, sizeof(buf)) == nullptr) return {};
    return buf;
}

std::array<uint8_t, 16> ip6_mask_prefix(const std::array<uint8_t, 16>& addr, int prefix_len) {
    std::array<uint8_t, 16> out{};
    for (int i = 0; i < 16; i++) {
        int bits = prefix_len - i * 8;
        if (bits >= 8)
            out[i] = addr[i];
        else if (bits > 0)
            out[i] = static_cast<uint8_t>(addr[i] & (0xffu << (8 - bits)));
        else
            out[i] = 0;
    }
    return out;
}

bool ip6_in_pool(const std::array<uint8_t, 16>& addr, const std::array<uint8_t, 16>& pool_masked,
                 int prefix_len) {
    return ip6_mask_prefix(addr, prefix_len) == pool_masked;
}

std::array<uint8_t, 16> vip6_from_vip4(const std::array<uint8_t, 16>& pool6_masked,
                                       uint32_t vip4_host_order) {
    std::array<uint8_t, 16> out = pool6_masked;
    uint32_t be = htonl(vip4_host_order);
    std::memcpy(out.data() + 12, &be, 4);  // v4 虚拟 IP 嵌入最低 32 位
    return out;
}

uint32_t vip4_from_vip6(const std::array<uint8_t, 16>& vip6) {
    uint32_t be;
    std::memcpy(&be, vip6.data() + 12, 4);
    return ntohl(be);
}

bool cidr_from_string(const std::string& s, bool& is_v6, std::array<uint8_t, 16>& net_masked,
                      uint8_t& prefix) {
    auto slash = s.find('/');
    if (slash == std::string::npos) return false;
    std::string ip = s.substr(0, slash);
    std::string plen = s.substr(slash + 1);
    if (plen.empty() || plen.size() > 3) return false;
    int p = 0;
    for (char c : plen) {  // 前缀长度必须是纯十进制数字
        if (c < '0' || c > '9') return false;
        p = p * 10 + (c - '0');
    }
    net_masked.fill(0);
    if (ip.find(':') != std::string::npos) {  // v6
        if (p < 0 || p > 128) return false;
        std::array<uint8_t, 16> a{};
        if (!ip6_from_string(ip, a)) return false;
        is_v6 = true;
        prefix = static_cast<uint8_t>(p);
        net_masked = ip6_mask_prefix(a, p);
        return true;
    }
    if (p < 0 || p > 32) return false;  // v4
    uint32_t a = 0;
    if (!ip_from_string(ip, a)) return false;
    is_v6 = false;
    prefix = static_cast<uint8_t>(p);
    uint32_t masked = p == 0 ? 0 : (a & (~0u << (32 - p)));
    uint32_t be = htonl(masked);
    std::memcpy(net_masked.data(), &be, 4);
    return true;
}

std::string cidr_to_string(bool is_v6, const std::array<uint8_t, 16>& net, uint8_t prefix) {
    std::string ip;
    if (is_v6) {
        ip = ip6_to_string(net);
    } else {
        uint32_t be;
        std::memcpy(&be, net.data(), 4);
        ip = ip_to_string(ntohl(be));
    }
    return ip + "/" + std::to_string(prefix);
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
