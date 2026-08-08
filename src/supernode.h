#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>

#include "config.h"
#include "crypto.h"
#include "log.h"
#include "peer.h"
#include "proto.h"
#include "transport.h"

namespace pvpn {

// M2 supernode：注册中心 + peer 列表下发。持有长期 Ed25519 身份（持久化在 data-dir），
// 校验 REGISTER 中公钥哈希 == node_id 防冒名。不做加解密，只读外层头部。
// 自身占用地址池第一个地址；node_id -> 虚拟 IP 映射内存中持久化（重启即丢失，M2 不写盘）。
// 改进 3：控制消息验签（REGISTER/PEER_QUERY 由 edge 签，ACK/PEER_INFO 由本节点签）+ 可选
// PSK 准入门；改进 4：中继转发前做源端认证（src 已注册且注册地址 == 包来源地址）。
class Supernode {
public:
    explicit Supernode(const Config& cfg);
    int run();

private:
    void on_udp();
    void on_tick();
    void handle_peer_query(const Header& h, const uint8_t* payload, size_t len,
                           const sockaddr_in& from);
    // 中继转发：dst 不是本节点的包按注册表 ttl-1 转发，只读外层头部（payload 端到端加密）
    void relay_forward(uint8_t* buf, size_t n, const Header& h, const sockaddr_in& from);
    uint32_t allocate_vip(const NodeId& id, std::optional<uint32_t> want);

    Config cfg_;
    int udp_fd_ = -1;
    EventLoop loop_;
    Identity identity_{};
    uint32_t self_vip_ = 0;    // 池内第一个地址
    uint32_t pool_base_ = 0;   // 主机字节序
    uint32_t pool_last_ = 0;   // 池内最后一个可用地址
    int prefix_len_ = 24;
    PeerTable peers_;                    // 在线 peer（60s 过期）
    std::map<NodeId, uint32_t> bindings_;  // node_id -> 虚拟 IP（不过期）
    LogThrottle relay_log_throttle_;       // 中继日志限速（M7）
    LogThrottle relay_drop_throttle_;      // 中继源端认证丢弃日志限速（改进 4）
};

} // namespace pvpn
