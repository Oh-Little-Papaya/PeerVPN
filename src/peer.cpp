#include "peer.h"

namespace pvpn {

void PeerTable::upsert(const NodeId& id, uint32_t vip, const sockaddr_in& addr,
                       const Ed25519Pk& pk) {
    Peer& p = peers_[id];
    p.id = id;
    p.vip = vip;
    p.addr = addr;
    p.pk = pk;
    p.last_seen = std::chrono::steady_clock::now();
}

Peer* PeerTable::find_by_id(const NodeId& id) {
    auto it = peers_.find(id);
    return it == peers_.end() ? nullptr : &it->second;
}

const Peer* PeerTable::find_by_id(const NodeId& id) const {
    auto it = peers_.find(id);
    return it == peers_.end() ? nullptr : &it->second;
}

Peer* PeerTable::find_by_vip(uint32_t vip) {
    for (auto& [id, p] : peers_) {
        (void)id;
        if (p.vip == vip) return &p;
    }
    return nullptr;
}

const Peer* PeerTable::find_by_vip(uint32_t vip) const {
    for (const auto& [id, p] : peers_) {
        (void)id;
        if (p.vip == vip) return &p;
    }
    return nullptr;
}

const Peer* PeerTable::find_by_addr(const sockaddr_in& addr) const {
    for (const auto& [id, p] : peers_) {
        (void)id;
        if (p.addr.sin_addr.s_addr == addr.sin_addr.s_addr &&
            p.addr.sin_port == addr.sin_port)
            return &p;
    }
    return nullptr;
}

size_t PeerTable::expire(std::chrono::seconds timeout) {
    auto now = std::chrono::steady_clock::now();
    size_t removed = 0;
    for (auto it = peers_.begin(); it != peers_.end();) {
        if (now - it->second.last_seen > timeout) {
            it = peers_.erase(it);
            removed++;
        } else {
            ++it;
        }
    }
    return removed;
}

std::vector<Peer> PeerTable::list() const {
    std::vector<Peer> out;
    out.reserve(peers_.size());
    for (const auto& [id, p] : peers_) {
        (void)id;
        out.push_back(p);
    }
    return out;
}

bool relay_source_ok(const PeerTable& peers, const NodeId& src, const sockaddr_in& from) {
    const Peer* p = peers.find_by_id(src);
    if (p == nullptr) return false;  // 未注册的 node_id
    // 发给 supernode 的中继包永远来自 edge 与 supernode 的注册通道：
    // 注册表里的地址必须与包来源地址一致（打洞后 peer 间地址变化不影响这条通道）
    return p->addr.sin_addr.s_addr == from.sin_addr.s_addr &&
           p->addr.sin_port == from.sin_port;
}

} // namespace pvpn
