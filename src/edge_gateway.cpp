#include "edge.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdexcept>

namespace pvpn {

namespace {
bool ensure_sysctl(const char* path, const char* value) {
    auto matches = [&] {
        std::string current;
        std::ifstream in(path);
        return (in >> current) && current == value;
    };
    if (matches()) return true;
    std::ofstream(path, std::ios::trunc) << value;
    return matches();
}

// 部分容器的 /proc/sys 是只读挂载，启动时已设好对应 sysctl 即可。
void enable_ipv4_forward() {
    if (!ensure_sysctl("/proc/sys/net/ipv4/ip_forward", "1"))
        throw std::runtime_error("cannot enable ip_forward（容器请用 --sysctl net.ipv4.ip_forward=1）");
}

bool enable_ipv6_forward() {
    if (ensure_sysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1")) return true;
    log(LogLevel::Warn, "cannot enable ipv6 forwarding（容器请用 --sysctl net.ipv6.conf.all.forwarding=1）");
    return false;
}
} // namespace

std::string Edge::pool_cidr(bool v6) const {
    if (v6) return ip6_to_string(pool6_net_) + "/" + std::to_string(pool6_prefix_len_);
    return ip_to_string(pool_net_) + "/" + std::to_string(pool_prefix_);
}

void Edge::setup_exit_node() {
    enable_ipv4_forward();
    auto src = pool_cidr(false);
    if (!rules_.masquerade(false, src))
        throw std::runtime_error("exit-node: iptables MASQUERADE setup failed（需要 iptables）");
    log(LogLevel::Info, "exit node enabled: ip_forward=1, MASQUERADE src %s", src.c_str());

    // 可选的 IPv6 出口失败不影响 IPv4。
    if (!pool6_set_ || !enable_ipv6_forward()) return;
    auto src6 = pool_cidr(true);
    if (rules_.masquerade(true, src6))
        log(LogLevel::Info, "exit node v6 enabled: forwarding=1, NAT66 src %s", src6.c_str());
    else
        log(LogLevel::Warn, "exit-node: ip6tables MASQUERADE setup failed，v6 出访不可用");
}

void Edge::setup_subnet_router() {
    enable_ipv4_forward();
    bool any_v6 = std::any_of(local_subnets_.begin(), local_subnets_.end(),
                              [](const SubnetKey& sk) { return sk.is_v6; });
    bool nat6 = any_v6 && enable_ipv6_forward() && pool6_set_;
    std::string cidrs;
    for (const auto& sk : local_subnets_) {
        auto dst = cidr_to_string(sk.is_v6, sk.net, sk.prefix);
        cidrs += (cidrs.empty() ? "" : ",") + dst;
        if (!cfg_.route_snat || (sk.is_v6 && !nat6)) continue;
        if (!rules_.masquerade(sk.is_v6, pool_cidr(sk.is_v6), dst))
            log(LogLevel::Warn, "subnet router: MASQUERADE setup failed for %s", dst.c_str());
    }
    log(LogLevel::Info, "subnet router enabled: ip_forward=1, advertising %s%s", cidrs.c_str(),
        cfg_.route_snat ? " (snat)" : " (no snat)");
}

bool Edge::local_subnet_covers_v4(uint32_t ip) const {
    for (const auto& sk : local_subnets_) {
        if (sk.is_v6) continue;
        uint32_t be;
        std::memcpy(&be, sk.net.data(), 4);
        if ((ip & (~0u << (32 - sk.prefix))) == ntohl(be)) return true;
    }
    return false;
}

bool Edge::local_subnet_covers_v6(const std::array<uint8_t, 16>& ip) const {
    for (const auto& sk : local_subnets_)
        if (sk.is_v6 && ip6_in_pool(ip, sk.net, sk.prefix)) return true;
    return false;
}

// 宣告网段与本机某接口网段重叠（互相包含）=> 装内核路由会抢走本地直连路由，只告警不装
bool Edge::subnet_overlaps_local(const SubnetKey& sk) const {
    ifaddrs* ifs = nullptr;
    if (getifaddrs(&ifs) != 0) return false;
    bool overlap = false;
    for (ifaddrs* it = ifs; it != nullptr && !overlap; it = it->ifa_next) {
        if (it->ifa_addr == nullptr || it->ifa_netmask == nullptr) continue;
        if ((it->ifa_flags & IFF_LOOPBACK) != 0) continue;
        if (cfg_.tun_name == it->ifa_name) continue;  // VPN 网卡不算
        if (!sk.is_v6 && it->ifa_addr->sa_family == AF_INET) {
            auto* sin = reinterpret_cast<sockaddr_in*>(it->ifa_addr);
            auto* nm = reinterpret_cast<sockaddr_in*>(it->ifa_netmask);
            uint32_t addr = ntohl(sin->sin_addr.s_addr);
            uint32_t mask = ntohl(nm->sin_addr.s_addr);
            uint32_t be;
            std::memcpy(&be, sk.net.data(), 4);
            uint32_t net = ntohl(be);
            uint32_t smask = ~0u << (32 - sk.prefix);
            // 互相包含即重叠：较宽掩码下两网段地址相等
            uint32_t wide = mask & smask;
            overlap = (addr & wide) == (net & wide);
        } else if (sk.is_v6 && it->ifa_addr->sa_family == AF_INET6) {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(it->ifa_addr);
            auto* nm6 = reinterpret_cast<sockaddr_in6*>(it->ifa_netmask);
            int plen = 0;  // 从 netmask 数前缀长度
            for (int i = 0; i < 16; i++) {
                uint8_t b = nm6->sin6_addr.s6_addr[i];
                while (b != 0) {
                    plen += b & 1;
                    b >>= 1;
                }
            }
            int wide = std::min(plen, static_cast<int>(sk.prefix));
            std::array<uint8_t, 16> addr{};
            std::memcpy(addr.data(), sin6->sin6_addr.s6_addr, 16);
            overlap = ip6_mask_prefix(addr, wide) == ip6_mask_prefix(sk.net, wide);
        }
    }
    freeifaddrs(ifs);
    return overlap;
}

void Edge::remove_subnet_route(const SubnetKey& sk) {
    rules_.remove_subnet(sk.is_v6, cidr_to_string(sk.is_v6, sk.net, sk.prefix), cfg_.tun_name);
}

// 同一网段换 origin 时只更新用户态映射，内核的目标设备始终是同一个 TUN。
void Edge::refresh_subnet_routes() {
    if (!vip_configured_) return;
    auto has_path = [this](const NodeId& id) { return has_real_path_to(id); };  // Relayed 不算
    NodeId zero{};
    // 已生效但网段已消失的：撤销内核路由
    for (auto it = subnet_best_.begin(); it != subnet_best_.end();) {
        if (subnet_routes_.all().count(it->first) == 0) {
            log(LogLevel::Info, "subnet route %s lost (all origins withdrawn)",
                cidr_to_string(it->first.is_v6, it->first.net, it->first.prefix).c_str());
            remove_subnet_route(it->first);
            it = subnet_best_.erase(it);
        } else {
            ++it;
        }
    }
    for (const auto& [sk, origins] : subnet_routes_.all()) {
        NodeId best = subnet_routes_.best_origin(sk, has_path);
        auto cur = subnet_best_.find(sk);
        NodeId old = cur != subnet_best_.end() ? cur->second : zero;
        if (best == old) continue;
        std::string cidr = cidr_to_string(sk.is_v6, sk.net, sk.prefix);
        if (best == zero) {
            // 全部 origin 不可达：撤销内核路由（簿中记录留着，等过期/撤回清理）
            remove_subnet_route(sk);
            subnet_best_.erase(cur);
            log(LogLevel::Info, "subnet route %s lost (all origins unreachable)", cidr.c_str());
            continue;
        }
        if (cur == subnet_best_.end()) {
            if (subnet_overlaps_local(sk)) {
                log(LogLevel::Warn, "subnet route %s overlaps a local interface network, skipped",
                    cidr.c_str());
                continue;
            }
            if (!rules_.add_subnet(sk.is_v6, cidr, cfg_.tun_name)) {
                log(LogLevel::Warn, "subnet route %s: policy routing setup failed", cidr.c_str());
                continue;
            }
        }
        subnet_best_[sk] = best;
        uint8_t hops = origins.at(best).best_hops();
        log(LogLevel::Info, "subnet route %s via %s (hops=%d), installed on %s", cidr.c_str(),
            node_id_hex(best).c_str(), hops, cfg_.tun_name.c_str());
    }
    // 冲突告警：多节点宣告同一网段——选最优者生效，记录一次（恢复单 origin 后复位）
    for (const auto& [sk, origins] : subnet_routes_.all()) {
        if (origins.size() > 1) {
            if (subnet_conflict_logged_.insert(sk).second) {
                std::string cidr = cidr_to_string(sk.is_v6, sk.net, sk.prefix);
                auto cur = subnet_best_.find(sk);
                log(LogLevel::Warn,
                    "subnet %s advertised by %zu routers (conflict), using %s", cidr.c_str(),
                    origins.size(),
                    cur != subnet_best_.end() ? node_id_hex(cur->second).c_str() : "(none)");
            }
        } else {
            subnet_conflict_logged_.erase(sk);
        }
    }
}

void Edge::setup_exit_client() {
    if (!rules_.use_exit(false, pool_cidr(false), cfg_.tun_name))
        throw std::runtime_error("use-exit: policy routing setup failed（需要 ip 命令）");
    // 回程包从 TUN 进来，主表未必有到外网的反向路由。
    if (!ensure_sysctl("/proc/sys/net/ipv4/conf/all/rp_filter", "2"))
        log(LogLevel::Warn, "cannot set rp_filter=2（容器请用 --sysctl net.ipv4.conf.all.rp_filter=2）");
    log(LogLevel::Info, "use-exit: policy routing ready (table 100 default dev %s)",
        cfg_.tun_name.c_str());

    if (!pool6_set_) return;
    if (rules_.use_exit(true, pool_cidr(true), cfg_.tun_name))
        log(LogLevel::Info, "use-exit: v6 policy routing ready (table 100)");
    else
        log(LogLevel::Warn, "use-exit: v6 policy routing setup failed，v6 出访不可用");
}

} // namespace pvpn
