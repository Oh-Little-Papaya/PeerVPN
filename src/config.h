#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "acl.h"

namespace pvpn {

enum class Role { Supernode, Edge };

struct Config {
    Role role;

    // 公共配置
    std::string data_dir = "/var/lib/peervpn";
    std::optional<std::array<uint8_t, 32>> psk;
    std::string status_socket;  // 空时为 <data-dir>/peervpn.sock，"off" 关闭

    // supernode
    std::string listen = "0.0.0.0:9000";
    std::string pool = "10.0.0.0/24";
    std::string pool_v6;  // 留空仅分配 IPv4
    bool show_fingerprint = false;

    // edge
    std::vector<std::string> supernodes;
    std::vector<std::string> sn_fingerprints;  // <addr>=<64hex>，未指定的地址沿用 TOFU
    unsigned workers = 1;
    std::string tun_name = "pvpn0";
    std::string name;
    bool relay_only = false;
    bool symmetric_spray = true;
    bool exit_node = false;
    std::string exit_probe = "114.114.114.114";
    bool use_exit = false;
    std::string exit_via;  // 手动指定出口的虚拟 IP，隐含 use_exit
    std::vector<std::string> routes;
    bool route_snat = true;
    Acl acl;  // 启动时从 [acl] 编译，收包时直接匹配
};

// 生成只包含共享密钥、接入地址和服务器公钥指纹的配置。
void init_network(const std::string& address, const std::string& data_dir,
                  const std::string& path);

// 空命令返回简明入门帮助，其余命令只显示对应选项。
std::string usage(std::string_view command = {});

// 命令行同名项覆盖文件，列表整体替换。非法参数抛 std::invalid_argument。
Config parse_args(int argc, char** argv);

} // namespace pvpn
