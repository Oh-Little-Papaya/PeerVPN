#include "edge.h"

#include <cstdio>

namespace pvpn {

namespace {
const char* path_state_str(PathState s) {
    switch (s) {
        case PathState::Idle: return "idle";
        case PathState::Punching: return "punching";
        case PathState::Direct: return "direct";
        case PathState::Relayed: return "relayed";
    }
    return "?";
}

const char* session_state_str(SessionState s) {
    switch (s) {
        case SessionState::None: return "none";
        case SessionState::Handshaking: return "handshaking";
        case SessionState::Established: return "established";
    }
    return "?";
}

// steady_clock 时间点距今的秒数；零点（从未发生）返回 -1
long long age_s(std::chrono::steady_clock::time_point t,
                std::chrono::steady_clock::time_point now) {
    if (t == std::chrono::steady_clock::time_point{}) return -1;
    return std::chrono::duration_cast<std::chrono::seconds>(now - t).count();
}
} // namespace

// 纯文本 kv 行快照：一行一项；列表项（supernode/peer）每行一个、行内空格分隔 kv。
// `peervpn status` 原样打印，脚本可直接 grep/awk
std::string Edge::build_status() const {
    std::string o;
    char num[256];
    auto now = std::chrono::steady_clock::now();
    o += "role=edge\n";
    o += "workers=" + std::to_string(batch_->workers()) + "\n";
    o += "tun_queues=" + std::to_string(tun_fds_.size()) + "\n";
    o += "parallel_batches=" + std::to_string(batch_->parallel_batches()) + "\n";
    o += "gso_packets=" + std::to_string(udp_tx_.gso_packets()) + "\n";
    o += "gro_packets=" + std::to_string(udp_rx_.gro_packets()) + "\n";
    if (!cfg_.name.empty()) o += "name=" + cfg_.name + "\n";
    o += "node_id=" + node_id_hex(identity_.id) + "\n";
    o += std::string("vip=") + (my_vip_ != 0 ? ip_to_string(my_vip_) : "(none)") + "\n";
    if (pool6_set_) o += "vip6=" + ip6_to_string(my_vip6_) + "\n";
    // 本机 UDP 绑定端口（NAT 映射前的真实源端口；运维/测试定位映射关系用，如 m8 DNAT 端口发现）
    {
        sockaddr_storage bound{};
        socklen_t blen = sizeof(bound);
        if (getsockname(udp_fd_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
            std::snprintf(num, sizeof(num), "udp_port=%u\n", addr_port(bound));
            o += num;
        }
    }
    if (vip_configured_)
        o += "vpn_net=" + ip_to_string(pool_net_) + "/" + std::to_string(pool_prefix_) + "\n";
    std::snprintf(num, sizeof(num), "uptime_s=%lld\n", age_s(started_, now));
    o += num;
    // supernode 连接状态（last_ack_age_s=-1 表示从未收到 ACK）
    for (size_t i = 0; i < sn_addrs_.size(); i++) {
        std::snprintf(num, sizeof(num), " last_ack_age_s=%lld active=%d\n",
                      age_s(sn_ack_[i], now), i == sn_cur_ ? 1 : 0);
        o += "supernode addr=" + addr_to_string(sn_addrs_[i]) + num;
    }
    // peer 列表：路径状态 / 会话 / 出口 RTT（仅出口候选有）
    for (const auto& [id, p] : peers_.entries()) {
        o += "peer node_id=" + node_id_hex(p.id) + " vip=" + ip_to_string(p.vip);
        o += std::string(" path=") + path_state_str(p.path.state);
        o += " addr=" + addr_to_string(p.addr);
        o += std::string(" session=") + session_state_str(p.session.state);
        if (p.session.state == SessionState::Established) {
            std::snprintf(num, sizeof(num), " session_age_s=%lld",
                          age_s(p.session.established_at, now));
            o += num;
        }
        auto ec = exit_cands_.find(p.id);
        if (ec != exit_cands_.end() && ec->second.rtt_valid) {
            std::snprintf(num, sizeof(num), " rtt_ms=%.1f", static_cast<double>(ec->second.rtt_ms));
            o += num;
        }
        std::snprintf(num, sizeof(num), " seen_age_s=%lld\n", age_s(p.last_seen, now));
        o += num;
    }
    if (cfg_.use_exit) {
        NodeId zero{};
        o += std::string("exit_node=") +
             (exit_selected_ != zero ? node_id_hex(exit_selected_) : "(none)") + "\n";
    }
    if (cfg_.exit_node)
        o += std::string("exit_self_ok=") + (exit_self_ok_ ? "1" : "0") + "\n";
    // 子网路由——本机宣告的网段 + 学到的网段路由（最优 origin 与跳数）
    for (const auto& sk : local_subnets_)
        o += "route_advertised=" + cidr_to_string(sk.is_v6, sk.net, sk.prefix) + "\n";
    // 按有序路由簿展示，避免哈希桶顺序影响状态快照。
    for (const auto& [sk, origins] : subnet_routes_.all()) {
        auto current = subnet_best_.find(sk);
        if (current == subnet_best_.end()) continue;
        const auto& best = current->second;
        o += "subnet_route net=" + cidr_to_string(sk.is_v6, sk.net, sk.prefix);
        o += " via=" + node_id_hex(best);
        if (auto oit = origins.find(best); oit != origins.end()) {
            std::snprintf(num, sizeof(num), " hops=%d", oit->second.best_hops());
            o += num;
        }
        o += "\n";
    }
    std::snprintf(num, sizeof(num),
                  "counters udp_rx_pkts=%llu udp_rx_bytes=%llu udp_tx_pkts=%llu udp_tx_bytes=%llu"
                  " tun_rx_pkts=%llu tun_tx_pkts=%llu\n",
                  (unsigned long long)st_udp_rx_pkts_, (unsigned long long)st_udp_rx_bytes_,
                  (unsigned long long)st_udp_tx_pkts_, (unsigned long long)st_udp_tx_bytes_,
                  (unsigned long long)st_tun_rx_pkts_, (unsigned long long)st_tun_tx_pkts_);
    o += num;
    return o;
}

} // namespace pvpn
