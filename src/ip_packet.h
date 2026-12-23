#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <netinet/in.h>

#include "node_hash.h"

namespace pvpn {

// TUN 读到的包与 DATA 解密后的包使用同一份内层 IP 头解析结果。
// 地址沿用 ACL 的网络序表示，IPv4 只占前 4 字节。
struct IpPacket {
    using Address = std::array<uint8_t, 16>;
    Address src{}, dst{};
    bool is_v6 = false;
    uint16_t dport = 0;  // 0 表示不能匹配带端口的 ACL 规则

    uint16_t sport = 0;
    uint8_t protocol = 0;
    bool fragmented = false;

    // 分片和 IPv6 扩展头不读端口，首片与后续分片选择同一队列。
    uint32_t flow_hash() const noexcept {
        uint32_t h = NodeHash{}(src) * 31u + NodeHash{}(dst);
        h = h * 31u + protocol;
        if (!fragmented) h ^= (uint32_t(sport) << 16) | dport;
        h *= 0x9e3779b9u;
        return h ^ (h >> 16);
    }

    // IPv6 虚拟地址的低 32 位就是对应的 IPv4 VIP。
    uint32_t low32(const Address& addr) const {
        if (is_v6) return vip4_from_vip6(addr);
        uint32_t be;
        std::memcpy(&be, addr.data(), sizeof(be));
        return ntohl(be);
    }

    // ACL 的源地址由认证节点的绑定派生，不能采用内层包声称的源地址。
    Address peer_address(uint32_t vip, const Address* pool6) const {
        if (is_v6) return pool6 ? vip6_from_vip4(*pool6, vip) : Address{};
        Address addr{};
        uint32_t be = htonl(vip);
        std::memcpy(addr.data(), &be, sizeof(be));
        return addr;
    }
};

inline bool parse_ip_packet(const uint8_t* data, size_t size, IpPacket& ip) {
    if (size < 20) return false;
    auto word = [data](size_t i) { return uint16_t((data[i] << 8) | data[i + 1]); };
    size_t header_len;
    ip = {};
    switch (data[0] >> 4) {
        case 4:
            header_len = (data[0] & 0x0f) * 4;
            if (header_len < 20 || header_len > size || word(2) != size) return false;
            std::memcpy(ip.src.data(), data + 12, 4);
            std::memcpy(ip.dst.data(), data + 16, 4);
            ip.protocol = data[9];
            ip.fragmented = (word(6) & 0x3fff) != 0;
            if ((word(6) & 0x1fff) != 0) return true;  // 后续分片没有传输层头
            break;
        case 6:
            header_len = 40;
            if (size < header_len || word(4) != size - header_len) return false;
            ip.is_v6 = true;
            std::memcpy(ip.src.data(), data + 8, 16);
            std::memcpy(ip.dst.data(), data + 24, 16);
            ip.protocol = data[6];  // 有扩展头时仅按地址匹配，保持原 ACL 语义
            break;
        default:
            return false;
    }
    if ((ip.protocol == IPPROTO_TCP || ip.protocol == IPPROTO_UDP) && size >= header_len + 4) {
        ip.sport = word(header_len);
        ip.dport = word(header_len + 2);
    }
    return true;
}

} // namespace pvpn
