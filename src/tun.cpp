#include "tun.h"

#include "log.h"
#include "proto.h"

#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <stdexcept>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace pvpn {

int tun_open(const std::string& name) {
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0)
        throw std::runtime_error(std::string("open /dev/net/tun: ") + std::strerror(errno));

    ifreq ifr{};
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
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
    log(LogLevel::Info, "tun %s configured: %s/%d (ioctl)", name.c_str(),
        ip_to_string(vip_host_order).c_str(), prefix_len);
}

// v6 地址 ioctl 配置不了（SIOCSIFADDR 仅 v4），用系统 `ip -6 addr add`（README 本就声明
// 生产依赖 ip 命令）。先删后加保证幂等（重复注册/重配不残留旧地址）。
void tun_config_addr6(const std::string& name, const std::array<uint8_t, 16>& vip6,
                      int prefix_len) {
    std::string addr = ip6_to_string(vip6) + "/" + std::to_string(prefix_len);
    std::string del = "ip -6 addr del " + addr + " dev " + name + " 2>/dev/null";
    std::string add = "ip -6 addr add " + addr + " dev " + name;
    std::system(del.c_str());  // best effort：不存在时失败属正常
    if (std::system(add.c_str()) != 0)
        throw std::runtime_error("tun_config_addr6: 'ip -6 addr add' failed（需要 ip 命令）");
    log(LogLevel::Info, "tun %s configured: %s (ip -6)", name.c_str(), addr.c_str());
}

} // namespace pvpn
