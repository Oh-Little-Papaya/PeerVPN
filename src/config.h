#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace pvpn {

enum class Role { Supernode, Edge };

struct Config {
    Role role;

    // supernode
    std::string listen = "0.0.0.0:9000";   // UDP 监听地址（支持 IPv6，如 [::]:9000）
    std::string pool = "10.0.0.0/24";      // 虚拟 IP 地址池
    std::string pool_v6;                   // v6 虚拟地址池（如 fd00:10::/64；空 = 纯 v4，改进 16）
    // --show-fingerprint：打印本节点长期公钥指纹（64hex）后退出（改进 21，配合 edge --sn-fingerprint）
    bool show_fingerprint = false;

    // edge
    std::vector<std::string> supernodes;   // supernode 地址列表（可多个，M7 容灾）
    // --sn-fingerprint <addr>=<64hex>（可重复，改进 21）：预置 supernode 公钥指纹。
    // addr 与某个 --supernode 相同（v6 带方括号）；配了指纹的 SN 不走 TOFU 首信，
    // 其公钥必须匹配指纹否则拒绝信任；未配的保持 TOFU
    std::vector<std::string> sn_fingerprints;
    std::string tun_name = "pvpn0";
    std::string name;                      // 节点名（仅日志用）
    bool relay_only = false;               // 强制所有 peer 流量经 supernode 中继（M4 打洞的回退路径）
    bool exit_node = false;                // 本节点作为出口节点（宣告 0.0.0.0/0，配 ip_forward+MASQUERADE）
    bool use_exit = false;                 // 非 VPN 网段流量经自动选择的出口节点出访
    std::string exit_via;                  // 手动指定出口节点虚拟 IP（覆盖自动选择，隐含 use_exit）
    std::string exit_probe = "114.114.114.114";  // --exit-probe：出口连通性自测目标（TCP/53，改进 10）
    // --route <cidr>（可重复，改进 23）：把本节点所在的内网网段宣告进 overlay（子网路由，
    // Tailscale subnet router 语义）；其他节点经本节点访问该网段的主机（开 ip_forward 转发）
    std::vector<std::string> routes;
    // --route-snat / --no-route-snat（默认开）：子网路由对"VPN 网段 -> 宣告网段"的转发流量
    // 做 MASQUERADE（SNAT 到本节点内网 IP），内网主机无需配回 10.x 的回程路由
    bool route_snat = true;
    // --symmetric-spray / --no-symmetric-spray（默认开，改进 25）：普通打洞 + 单 socket
    // 喷扫 5s 未通后自动升级为多 socket 生日悖论喷扫（开 128 个临时 UDP socket，
    // 限时 10s，命中后保留命中 socket 为该 peer 的专用通道；未命中关闭回退中继）
    bool symmetric_spray = true;

    // 改进 24：ACL 访问控制（仅配置文件 [acl] 节，仅 edge 生效；语义见 acl.h）。
    // 规则原文形如 "10.0.0.2 -> 10.0.0.3" / "* -> 10.0.0.4:22"，启动时解析（acl_parse_rule）
    bool acl_configured = false;          // 配置文件出现 [acl] 节条目
    std::string acl_default;              // "accept"/"deny"；空 = 缺省（配了 [acl] 时缺省 deny）
    std::vector<std::string> acl_rules;   // allow 规则原文（"src -> dst[:port]"）

    // edge / supernode 共用
    std::string data_dir = "/var/lib/peervpn";  // 身份密钥（identity.key）持久化目录
    std::optional<std::array<uint8_t, 32>> psk;  // --psk <64hex>：控制面 PSK 准入门（改进 3，双向一致才准入）
    // --status-socket <path>：状态查询 IPC 的 unix socket 路径（改进 17）。
    // 空 = 默认 <data-dir>/peervpn.sock；"off" = 关闭
    std::string status_socket;
};

// 解析命令行；非法参数抛 std::invalid_argument（消息中含用法说明）
Config parse_args(int argc, char** argv);

} // namespace pvpn
