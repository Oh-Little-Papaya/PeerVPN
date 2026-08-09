#pragma once

// 改进 24：ACL 访问控制（access control list）。
// 现状是"入网即全通"——任何节点可访问任何节点/宣告网段/出口。ACL 让接收方（解密后、
// 身份不可伪造之处）按 "源虚拟 IP -> 目的 IP[:端口]" 的 allow 规则白名单放行流量。
//
// 语义：
// - 规则在配置文件的 [acl] 节配置（仅 edge 生效；supernode 中继不解密 DATA，无法执行）：
//     [acl]
//     default = "deny"                      # 无规则命中时的策略；配了 [acl] 缺省即 deny
//     allow = ["10.0.0.2 -> 10.0.0.3", "10.0.0.0/24 -> 192.168.50.0/24", "* -> 10.0.0.4:22"]
// - 端点：*（通配）/ 单 IP / 网段（v4/v6 均可）；目的端点可带 :port（v6 用 [addr]:port
//   写法）。端口只对 TCP/UDP 匹配（其他协议只匹配 IP 层，端口规则永不命中）。
// - 匹配顺序：规则按配置顺序首个命中即放行；全部不命中按 default 策略。
// - 执行点：edge 收到 DATA 解密之后（handle_data）——外层 src node_id 已经过 AEAD
//   认证，其绑定虚拟 IP 可信；匹配用的是对端虚拟 IP 而不是内层 IP 源地址（后者可伪造）。
//   一个执行点同时覆盖"谁能访问我本机"与"谁能经我访问我宣告的网段/出口"。
// - 未配置 [acl] 节时 configured=false，一切放行（保持原行为，向后兼容）。
// - 热加载不做：ACL 在启动时解析，改动需重启节点。

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace pvpn {

// 规则端点：* 通配 / 单 IP / 网段。net 为网络序、已按 prefix 掩码（v4 只用前 4 字节）
struct AclEndpoint {
    bool any = false;
    bool is_v6 = false;
    std::array<uint8_t, 16> net{};
    int prefix = 0;  // v4: 0..32，v6: 0..128；单 IP 即全前缀
};

struct AclRule {
    AclEndpoint src;
    AclEndpoint dst;
    bool has_port = false;
    uint16_t port = 0;  // 主机序；仅匹配 TCP/UDP 的目的端口
};

class Acl {
public:
    bool configured = false;     // 是否配置了 [acl] 节（false = 全放行）
    bool default_accept = true;  // 无规则命中时的默认策略
    std::vector<AclRule> rules;  // allow 规则，按配置顺序首个命中生效

    // 判定一个解密后的包是否放行。地址为 16B 网络序（v4 只用前 4 字节）；
    // dport 为主机序目的端口，0 表示无端口信息（非 TCP/UDP、分片后续片等），
    // 此时带端口的规则不命中（退化为只按 IP 层匹配其余规则）
    bool allow(bool src_v6, const std::array<uint8_t, 16>& src, bool dst_v6,
               const std::array<uint8_t, 16>& dst, uint16_t dport) const;
};

// 解析一条规则 "src -> dst[:port]"（空白容忍；畸形返回 false）
bool acl_parse_rule(const std::string& s, AclRule& out);
// 解析 default 策略值："accept" / "deny"（其他值返回 false）
bool acl_parse_default(const std::string& s, bool& accept_out);

} // namespace pvpn
