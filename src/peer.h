#pragma once

// peer 表：supernode 与 edge 共用。
// supernode 侧记录 node_id -> (虚拟 IP, 真实 UDP 地址, 长期公钥, 最近注册时间)；
// edge 侧由 REGISTER_ACK 的 peer 列表刷新，并维护每个 peer 的加密会话状态（M2）。

#include <chrono>
#include <cstdint>
#include <map>
#include <netinet/in.h>
#include <vector>

#include "crypto.h"
#include "proto.h"

namespace pvpn {

// M4：peer 直连路径状态机（NAT 打洞）
enum class PathState {
    Idle,      // 未开始（relay_only 下恒为此态）
    Punching,  // 打洞中：周期向对方地址发 PUNCH；DATA 丢弃，控制消息走中继
    Direct,    // 直连已验证：DATA 直发，PUNCH 兼作 keepalive
    Relayed,   // 打洞超时：走中继，定期重试打洞
};

struct PeerPath {
    PathState state = PathState::Idle;
    std::chrono::steady_clock::time_point punch_started{};    // 本轮 Punching 开始时间
    std::chrono::steady_clock::time_point last_punch{};       // 最近发出 PUNCH 的时间
    std::chrono::steady_clock::time_point direct_verified{};  // 最近确认直连可用的时间
    std::chrono::steady_clock::time_point last_tx{};          // 最近向该 peer 直连发包的时间
    std::chrono::steady_clock::time_point relay_retry{};      // Relayed 状态下次重试打洞时间
};

struct Peer {
    NodeId id{};
    uint32_t vip = 0;
    sockaddr_in addr{};
    Ed25519Pk pk{};  // 长期 Ed25519 公钥（经 REGISTER 上报 / REGISTER_ACK 下发）
    std::chrono::steady_clock::time_point last_seen{};
    PeerSession session{};  // edge 侧使用；supernode 不建会话
    PeerPath path{};        // edge 侧打洞状态；supernode 不用
};

class PeerTable {
public:
    void upsert(const NodeId& id, uint32_t vip, const sockaddr_in& addr, const Ed25519Pk& pk);
    Peer* find_by_id(const NodeId& id);
    const Peer* find_by_id(const NodeId& id) const;
    Peer* find_by_vip(uint32_t vip);
    const Peer* find_by_vip(uint32_t vip) const;
    // 按真实 UDP 地址找 peer（识别"包是经某个已知 peer 转发的"）；无则 nullptr
    const Peer* find_by_addr(const sockaddr_in& addr) const;
    // 可变遍历（edge 的打洞 tick 用）
    template <typename F>
    void for_each(F&& f) {
        for (auto& [id, p] : peers_) {
            (void)id;
            f(p);
        }
    }
    // 删除 last_seen 早于 timeout 的 peer，返回删除数量
    size_t expire(std::chrono::seconds timeout);
    std::vector<Peer> list() const;
    size_t size() const { return peers_.size(); }

private:
    std::map<NodeId, Peer> peers_;
};

// 改进 4：中继源端认证——src 必须已注册，且其注册 UDP 地址 == 包来源地址
// （防伪造外层头部注入定向垃圾流量；supernode 中继转发前调用）
bool relay_source_ok(const PeerTable& peers, const NodeId& src, const sockaddr_in& from);

} // namespace pvpn
