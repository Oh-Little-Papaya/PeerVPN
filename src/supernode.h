#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>

#include "binding.h"
#include "config.h"
#include "crypto.h"
#include "log.h"
#include "peer.h"
#include "proto.h"
#include "status.h"
#include "transport.h"

namespace pvpn {

// M2 supernode：注册中心 + peer 列表下发。持有长期 Ed25519 身份（持久化在 data-dir），
// 校验 REGISTER 中公钥哈希 == node_id 防冒名。不做加解密，只读外层头部。
// 自身占用地址池第一个地址；node_id -> 虚拟 IP 绑定持久化在 <data-dir>/bindings
// （改进 13，每次分配后原子重写，启动时加载，重启不丢；多 SN 各自只持久化自己的表）。
// 改进 3：控制消息验签（REGISTER/PEER_QUERY 由 edge 签，ACK/PEER_INFO 由本节点签）+ 可选
// PSK 准入门；改进 4：中继转发前做源端认证（src 已注册且注册地址 == 包来源地址）；
// 改进 12：--pool 是 VPN 网段唯一事实来源，随 REGISTER_ACK 下发（POOL_CIDR TLV）。
// 改进 16：--listen 支持 IPv6（如 [::]:9000，双栈 socket 同端口收发 v4/v6）；
// 可选 --pool-v6 <cidr> 配置 v6 虚拟网段（POOL_CIDR6 TLV 下发，v6 虚拟地址由前缀 |
// v4 虚拟 IP 低 32 位确定性派生，无需额外绑定状态）。
class Supernode {
public:
    explicit Supernode(const Config& cfg);
    int run();

private:
    void on_udp();
    void on_tick();
    void handle_peer_query(const Header& h, const uint8_t* payload, size_t len,
                           const sockaddr_storage& from);
    // 中继转发：dst 不是本节点的包按注册表 ttl-1 转发，只读外层头部（payload 端到端加密）
    void relay_forward(uint8_t* buf, size_t n, const Header& h, const sockaddr_storage& from);
    uint32_t allocate_vip(const NodeId& id, std::optional<uint32_t> want);

    Config cfg_;
    int udp_fd_ = -1;
    EventLoop loop_;
    UdpBatchBuf udp_rx_;   // UDP 批量收包缓冲（改进 15）
    UdpSendQueue udp_tx_;  // UDP 发送攒批队列（on_udp 结束统一刷出）
    Identity identity_{};
    uint32_t self_vip_ = 0;    // 池内第一个地址
    uint32_t pool_base_ = 0;   // 主机字节序
    uint32_t pool_last_ = 0;   // 池内最后一个可用地址
    int prefix_len_ = 24;
    std::optional<PoolV6> pool6_;              // v6 虚拟地址池（--pool-v6，改进 16；空 = 纯 v4）
    PeerTable peers_;                    // 在线 peer（60s 过期）
    std::map<NodeId, uint32_t> bindings_;  // node_id -> 虚拟 IP（不过期，持久化在 bindings_path_）
    std::string bindings_path_;            // <data-dir>/bindings（改进 13）
    LogThrottle relay_log_throttle_;       // 中继日志限速（M7）
    LogThrottle relay_drop_throttle_;      // 中继源端认证丢弃日志限速（改进 4）
    // 改进 22：控制消息签名查重缓存——时间戳窗口（±300s）内逐字节相同的重放直接拒
    SeenSigCache seen_sigs_;

    // 改进 17：状态查询快照（StatusServer 每次客户端连接时调用；纯文本 kv 行）
    std::string build_status() const;
    StatusServer status_;                              // 状态查询 IPC（unix socket）
    std::chrono::steady_clock::time_point started_{};  // 启动时间（uptime 用）
    uint64_t st_udp_rx_pkts_ = 0, st_udp_rx_bytes_ = 0;  // UDP 收包计数
    uint64_t st_udp_tx_pkts_ = 0;                        // UDP 发包计数
    uint64_t st_relay_pkts_ = 0, st_relay_bytes_ = 0;    // 中继转发计数
    uint64_t st_registers_ = 0;                          // 受理的 REGISTER 数
};

} // namespace pvpn
