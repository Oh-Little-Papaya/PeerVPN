#include "tun.h"

#include "crypto.h"
#include "log.h"
#include "network_rules.h"
#include "proto.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <stdexcept>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace pvpn {

int tun_open(const std::string& name, bool multi_queue) {
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        throw std::runtime_error(std::string("open /dev/net/tun: ") + std::strerror(errno));

    ifreq ifr{};
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI | (multi_queue ? IFF_MULTI_QUEUE : 0);
    std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        std::string err = std::string("ioctl(TUNSETIFF): ") + std::strerror(errno);
        close(fd);
        throw std::runtime_error(err);
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        std::string err = std::string("fcntl(O_NONBLOCK): ") + std::strerror(errno);
        close(fd);
        throw std::runtime_error(err);
    }
    return fd;
}

// 用 ioctl 直接配置地址/掩码/UP，避免依赖容器里的 iproute2（docker 构建免 apt 联网）。
// SIOCSIFADDR 会覆盖已有主地址，天然幂等，无需 flush。
void tun_config_addr(const std::string& name, uint32_t vip_host_order, int prefix_len) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0)
        throw std::runtime_error(std::string("socket(AF_INET,SOCK_DGRAM): ") + std::strerror(errno));

    auto ioctl_or_throw = [&](unsigned long req, ifreq& ifr, const char* what) {
        if (ioctl(sock, req, &ifr) < 0) {
            std::string err = std::string("ioctl(") + what + "): " + std::strerror(errno);
            close(sock);
            throw std::runtime_error(err);
        }
    };

    ifreq ifr{};
    std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);

    // 默认 TUN MTU 为 1500。预留 IPv6 外层、UDP 和 DATA 封装，避免
    // 满尺寸 TCP 段封装后依赖外层分片，导致 UDP_SEGMENT 无法工作。
    // 保留已有的非默认 MTU（例如使用巨帧或更小的路径 MTU）。
    constexpr int kLinkMtu = 1500;
    constexpr int kTunnelMtu = kLinkMtu - 40 - 8 - kDataOverhead;
    static_assert(kTunnelMtu >= 1280);
    ioctl_or_throw(SIOCGIFMTU, ifr, "SIOCGIFMTU");
    if (ifr.ifr_mtu == kLinkMtu) {
        ifr.ifr_mtu = kTunnelMtu;
        ioctl_or_throw(SIOCSIFMTU, ifr, "SIOCSIFMTU");
    }
    int mtu = ifr.ifr_mtu;

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(vip_host_order);
    std::memcpy(&ifr.ifr_addr, &addr, sizeof(addr));
    ioctl_or_throw(SIOCSIFADDR, ifr, "SIOCSIFADDR");

    uint32_t mask = prefix_len <= 0 ? 0 : (prefix_len >= 32 ? 0xffffffffu : (~0u << (32 - prefix_len)));
    addr.sin_addr.s_addr = htonl(mask);
    std::memcpy(&ifr.ifr_netmask, &addr, sizeof(addr));
    ioctl_or_throw(SIOCSIFNETMASK, ifr, "SIOCSIFNETMASK");

    ifr = {};
    std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
    ioctl_or_throw(SIOCGIFFLAGS, ifr, "SIOCGIFFLAGS");
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    ioctl_or_throw(SIOCSIFFLAGS, ifr, "SIOCSIFFLAGS");

    close(sock);
    log(LogLevel::Info, "tun %s configured: %s/%d mtu=%d (ioctl)", name.c_str(),
        ip_to_string(vip_host_order).c_str(), prefix_len, mtu);
}

// v6 地址只更新本机 TUN 上指定的地址，不先删除已有地址。
void tun_config_addr6(const std::string& name, const std::array<uint8_t, 16>& vip6,
                      int prefix_len) {
    std::string addr = ip6_to_string(vip6) + "/" + std::to_string(prefix_len);
    if (!run_network_command({"ip", "-6", "addr", "replace", addr, "dev", name}))
        throw std::runtime_error("tun_config_addr6: 'ip -6 addr replace' failed（需要 ip 命令）");
    log(LogLevel::Info, "tun %s configured: %s (ip -6)", name.c_str(), addr.c_str());
}

} // namespace pvpn
