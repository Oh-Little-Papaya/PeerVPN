#pragma once

#include <array>
#include <cstdint>
#include <string>

namespace pvpn {

// 创建（或复用）名为 name 的 TUN 设备（IFF_TUN | IFF_NO_PI），返回非阻塞 fd。
// 失败抛 std::runtime_error。
int tun_open(const std::string& name, bool multi_queue = false);

// 配置虚拟 IP 并 up（M1 直接调 ip 命令）；失败抛 std::runtime_error
void tun_config_addr(const std::string& name, uint32_t vip_host_order, int prefix_len);

// 配置 v6 虚拟地址（改进 16）：ioctl 只支持 v4，v6 用系统 `ip -6 addr add`（fork/exec）。
// vip6 为网络序 16B；失败抛 std::runtime_error
void tun_config_addr6(const std::string& name, const std::array<uint8_t, 16>& vip6,
                      int prefix_len);

} // namespace pvpn
