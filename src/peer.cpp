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

} // namespace pvpn
