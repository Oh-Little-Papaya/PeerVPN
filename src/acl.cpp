#include "acl.h"

#include <arpa/inet.h>
#include <cstring>

namespace pvpn {

namespace {

// 去掉首尾空白
std::string trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t");
    if (b == std::string::npos) return "";
    size_t e = s.find_last_not_of(" \t");
    return s.substr(b, e - b + 1);
}

// 解析端口（1..65535 十进制，主机序）；非法返回 false
bool parse_port(const std::string& s, uint16_t& out) {
    if (s.empty() || s.size() > 5) return false;
    uint32_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + static_cast<uint32_t>(c - '0');
    }
    if (v == 0 || v > 65535) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

// 按前缀长度掩码 16B 网络序地址（原地）
void mask_prefix(std::array<uint8_t, 16>& addr, int prefix) {
    for (int i = 0; i < 16; i++) {
        int bits = prefix - i * 8;
        if (bits <= 0) {
            addr[i] = 0;
        } else if (bits < 8) {
            addr[i] &= static_cast<uint8_t>(0xff << (8 - bits));
        }
    }
}

// 解析地址部分（不含端口）："*" / 单 IP / 网段（v4/v6）。net 输出已掩码
bool parse_addr_part(const std::string& s, AclEndpoint& out) {
    out = AclEndpoint{};  // 调用方可能复用规则结构体，先复位
    if (s == "*") {
        out.any = true;
        return true;
    }
    std::string ip = s;
    int prefix = -1;
    auto slash = s.find('/');
    if (slash != std::string::npos) {
        ip = s.substr(0, slash);
        std::string pstr = s.substr(slash + 1);
        if (pstr.empty() || pstr.size() > 3) return false;
        prefix = 0;
        for (char c : pstr) {
            if (c < '0' || c > '9') return false;
            prefix = prefix * 10 + (c - '0');
        }
    }
    // 先按 v4 解析，失败再按 v6（v4 字面量不含冒号，两者不会混淆）
    in_addr a4{};
    if (inet_pton(AF_INET, ip.c_str(), &a4) == 1) {
        if (prefix < 0) prefix = 32;
        if (prefix > 32) return false;
        out.is_v6 = false;
        std::memcpy(out.net.data(), &a4, 4);
        out.prefix = prefix;
    } else {
        in6_addr a6{};
        if (inet_pton(AF_INET6, ip.c_str(), &a6) != 1) return false;
        if (prefix < 0) prefix = 128;
        if (prefix > 128) return false;
        out.is_v6 = true;
        std::memcpy(out.net.data(), &a6, 16);
        out.prefix = prefix;
    }
    mask_prefix(out.net, out.prefix);
    return true;
}

// 解析端点。dst 允许带端口："10.0.0.4:22"、"[fd00:10::4]:22"（v6 带端口必须加方括号，
// 否则冒号无法与地址本身区分）；"*:22" 也合法（任意目的 IP 的 22 端口）
bool parse_endpoint(const std::string& s, bool allow_port, AclEndpoint& out, bool& has_port,
                    uint16_t& port) {
    has_port = false;
    port = 0;
    std::string addr = s;
    if (allow_port && !s.empty() && s[0] == '[') {
        // [v6addr][/prefix][:port]——方括号写法专用于 v6（消歧地址里的冒号）
        auto close = s.find(']');
        if (close == std::string::npos) return false;
        addr = s.substr(1, close - 1);
        std::string rest = s.substr(close + 1);
        if (!rest.empty()) {
            if (rest[0] != ':' || !parse_port(rest.substr(1), port)) return false;
            has_port = true;
        }
        if (!parse_addr_part(addr, out)) return false;
        return out.is_v6;
    } else if (allow_port) {
        // 恰好一个冒号 => "v4或*:port"；多个冒号 => 裸 v6 地址（不带端口）
        auto first = s.find(':');
        if (first != std::string::npos && first == s.rfind(':')) {
            addr = s.substr(0, first);
            if (!parse_port(s.substr(first + 1), port)) return false;
            has_port = true;
        }
    }
    return parse_addr_part(addr, out);
}

// 端点匹配：net 已按前缀掩码，逐位比较前缀部分即可
bool endpoint_match(const AclEndpoint& ep, bool is_v6, const std::array<uint8_t, 16>& addr) {
    if (ep.any) return true;
    if (ep.is_v6 != is_v6) return false;  // v4 规则不匹配 v6 地址，反之亦然
    int full = ep.prefix / 8, rem = ep.prefix % 8;
    for (int i = 0; i < full; i++)
        if (ep.net[i] != addr[i]) return false;
    if (rem != 0) {
        uint8_t m = static_cast<uint8_t>(0xff << (8 - rem));
        if ((ep.net[full] & m) != (addr[full] & m)) return false;
    }
    return true;
}

} // namespace

bool Acl::allow(bool src_v6, const std::array<uint8_t, 16>& src, bool dst_v6,
                const std::array<uint8_t, 16>& dst, uint16_t dport) const {
    if (!configured) return true;
    for (const auto& r : rules) {
        if (!endpoint_match(r.src, src_v6, src)) continue;
        if (!endpoint_match(r.dst, dst_v6, dst)) continue;
        // 端口规则只在拿到 TCP/UDP 端口时参与匹配（dport=0 = 无端口信息，不命中）
        if (r.has_port && r.port != dport) continue;
        return true;  // allow 规则：首个命中即放行
    }
    return default_accept;
}

bool acl_parse_rule(const std::string& s, AclRule& out) {
    auto arrow = s.find("->");
    if (arrow == std::string::npos) return false;
    std::string src = trim(s.substr(0, arrow));
    std::string dst = trim(s.substr(arrow + 2));
    if (src.empty() || dst.empty()) return false;
    bool dummy_hp = false;
    uint16_t dummy_port = 0;
    // 源端点不带端口（源端口是临时值，无访问控制意义）
    if (!parse_endpoint(src, false, out.src, dummy_hp, dummy_port)) return false;
    if (!parse_endpoint(dst, true, out.dst, out.has_port, out.port)) return false;
    return true;
}

bool acl_parse_default(const std::string& s, bool& accept_out) {
    if (s == "accept") {
        accept_out = true;
        return true;
    }
    if (s == "deny") {
        accept_out = false;
        return true;
    }
    return false;
}

} // namespace pvpn
