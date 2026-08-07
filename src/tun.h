#pragma once

#include <cstdint>
#include <string>

namespace pvpn {

// 创建（或复用）名为 name 的 TUN 设备（IFF_TUN | IFF_NO_PI），返回非阻塞 fd。
// 失败抛 std::runtime_error。
int tun_open(const std::string& name);

// 配置虚拟 IP 并 up（M1 直接调 ip 命令）；失败抛 std::runtime_error
void tun_config_addr(const std::string& name, uint32_t vip_host_order, int prefix_len);

} // namespace pvpn
