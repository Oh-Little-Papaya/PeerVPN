#include "peer.h"

#include <algorithm>
#include <arpa/inet.h>

#include "transport.h"  // addr_equal

namespace pvpn {

namespace {
// 地址是否是无效占位（0.0.0.0 / ::）：候选合并时跳过
bool addr_is_unspecified(const sockaddr_storage& a) {
    if (a.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&a);
        return IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr);
    }
    const auto* sin = reinterpret_cast<const sockaddr_in*>(&a);
    return sin->sin_addr.s_addr == 0;
}

// 同一地址可能对应多个节点，保持有序主表以最小 NodeId 为准的原语义。
template<class Index>
Peer* first_match(const Index& index, const typename Index::key_type& key) {
    auto [it, end] = index.equal_range(key);
    if (it == end) return nullptr;
    Peer* best = it->second;
    while (++it != end) {
        if (it->second->id < best->id) best = it->second;
    }
    return best;
}

template<class Index>
void unlink_peer(Index& index, const typename Index::key_type& key, Peer& peer) {
    auto [it, end] = index.equal_range(key);
    for (; it != end; ++it) {
        if (it->second == &peer) {
            index.erase(it);
            return;
        }
    }
}
} // namespace

PeerTable::Endpoint::Endpoint(const sockaddr_storage& addr) : family(addr.ss_family) {
    const auto c = addr_to_cand(addr);
    ip = c.ip;
    port = c.port;
}

Peer& PeerTable::upsert(const NodeId& id, uint32_t vip, const sockaddr_storage& addr,
                       const Ed25519Pk& pk) {
    auto [it, inserted] = peers_.try_emplace(id);
    Peer& p = it->second;
    if (inserted) {
        p.id = id;
        p.vip = vip;
        p.addr = addr;
        by_id_.emplace(id, &p);
        by_vip_.emplace(vip, &p);
        by_addr_.emplace(Endpoint(addr), &p);
    } else {
        update_vip(p, vip);
        update_addr(p, addr);
    }
    p.pk = pk;
    p.last_seen = std::chrono::steady_clock::now();
    return p;
}

void PeerTable::update_vip(Peer& p, uint32_t vip) {
    if (p.vip == vip) return;
    unlink_peer(by_vip_, p.vip, p);
    by_vip_.emplace(vip, &p);
    p.vip = vip;
}

void PeerTable::index_candidates(Peer& p, bool add) {
    for (const auto& a : p.cand_addrs) {
        if (addr_equal(p.addr, a)) continue;  // 主地址已单独索引
        if (add) by_addr_.emplace(Endpoint(a), &p);
        else unlink_peer(by_addr_, Endpoint(a), p);
    }
}

void PeerTable::update_addr(Peer& p, const sockaddr_storage& addr) {
    const bool changed = !addr_equal(p.addr, addr);
    if (changed) {
        index_candidates(p, false);
        unlink_peer(by_addr_, Endpoint(p.addr), p);
        by_addr_.emplace(Endpoint(addr), &p);
    }
    p.addr = addr;  // IPv6 scope 等不参与 addr_equal 的信息也要更新
    if (changed) index_candidates(p, true);
}

void PeerTable::update_candidates(Peer& p, std::vector<sockaddr_storage> candidates) {
    const bool changed = !std::equal(p.cand_addrs.begin(), p.cand_addrs.end(),
                                     candidates.begin(), candidates.end(), addr_equal);
    if (changed) index_candidates(p, false);
    p.cand_addrs = std::move(candidates);
    if (changed) index_candidates(p, true);
}

Peer* PeerTable::find_by_id(const NodeId& id) {
    auto it = by_id_.find(id);
    return it == by_id_.end() ? nullptr : it->second;
}

const Peer* PeerTable::find_by_id(const NodeId& id) const {
    auto it = by_id_.find(id);
    return it == by_id_.end() ? nullptr : it->second;
}

Peer* PeerTable::find_by_vip(uint32_t vip) { return first_match(by_vip_, vip); }
const Peer* PeerTable::find_by_vip(uint32_t vip) const { return first_match(by_vip_, vip); }

const Peer* PeerTable::find_by_addr(const sockaddr_storage& addr) const {
    return first_match(by_addr_, Endpoint(addr));
}

size_t PeerTable::expire(std::chrono::seconds timeout) {
    auto now = std::chrono::steady_clock::now();
    size_t removed = 0;
    for (auto it = peers_.begin(); it != peers_.end();) {
        auto& p = it->second;
        if (now - p.last_seen > timeout) {
            index_candidates(p, false);
            unlink_peer(by_addr_, Endpoint(p.addr), p);
            unlink_peer(by_vip_, p.vip, p);
            by_id_.erase(it->first);
            it = peers_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

bool relay_source_ok(const PeerTable& peers, const NodeId& src, const sockaddr_storage& from) {
    const Peer* p = peers.find_by_id(src);
    if (p == nullptr) return false;  // 未注册的 node_id
    // 发给 supernode 的中继包永远来自 edge 与 supernode 的注册通道：
    // 注册表里的地址必须与包来源地址一致（打洞后 peer 间地址变化不影响这条通道）
    return addr_equal(p->addr, from);
}

std::vector<sockaddr_storage> merge_candidate_addrs(
    const sockaddr_storage& primary, const std::vector<sockaddr_storage>& extra) {
    std::vector<sockaddr_storage> out;
    auto dup = [&](const sockaddr_storage& a) {
        for (const auto& b : out) {
            if (addr_equal(a, b)) return true;
        }
        return false;
    };
    out.push_back(primary);  // 观察/锁定地址置顶
    for (const auto& a : extra) {
        if (out.size() >= kMaxCandidateAddrs) break;
        if (addr_is_unspecified(a)) continue;  // 跳过 0.0.0.0 / :: 之类的无效地址
        if (!dup(a)) out.push_back(a);
    }
    return out;
}

std::vector<uint16_t> spray_ports(uint16_t base, uint32_t round, uint32_t seed) {
    std::vector<uint16_t> out;
    if (round == 0) {
        // 观察端口附近 ±1..±32（顺序分配型 NAT 的改判端口通常落在附近；跳过越界端口）
        for (uint32_t d = 1; d <= kSprayPortsPerRound / 2; d++) {
            if (static_cast<uint32_t>(base) + d <= 65535)
                out.push_back(static_cast<uint16_t>(base + d));
            if (base >= 1024 + d)
                out.push_back(static_cast<uint16_t>(base - d));
        }
        return out;
    }
    // 伪随机轮：LCG 由 (seed, round) 确定性派生，覆盖全端口段（对称 NAT 改判偏移可能很大）
    uint32_t x = seed ^ (round * 0x9e3779b9u);
    while (out.size() < kSprayPortsPerRound) {
        x = x * 1664525u + 1013904223u;
        uint16_t p = static_cast<uint16_t>(1024 + ((x >> 16) % (65536u - 1024)));
        if (p == base) continue;
        bool dup = false;
        for (uint16_t q : out) {
            if (q == p) {
                dup = true;
                break;
            }
        }
        if (!dup) out.push_back(p);
    }
    return out;
}

PunchActions punch_tick(PeerPath& path, std::chrono::steady_clock::time_point now,
                        bool sym_spray_enabled) {
    PunchActions a;
    if (path.state == PathState::Punching) {
        if (!path.sym_active) {
            if (now - path.punch_started > kPunchTimeout) {
                if (sym_spray_enabled) {
                    // 改进 25：普通打洞 + 单 socket 喷扫未通 => 升级多 socket 生日悖论喷扫
                    // （状态保持 Punching，DATA 仍丢弃；命中或窗口超时见下）
                    path.sym_active = true;
                    path.sym_started = now;
                    path.last_sym_punch = {};
                    a.sym_start = true;
                } else {
                    // 打洞超时 -> 回退中继，kRelayRetry 后重试
                    path.state = PathState::Relayed;
                    path.relay_retry = now + kRelayRetry;
                    a.transition = PunchTransition::PunchTimeout;
                }
            } else {
                if (now - path.last_punch >= kPunchInterval) a.send_punch = true;
                // 端口预测喷扫与普通打洞并行（限时限量）：喷扫突发抢在对端 PUNCH 到达前
                // 建立 conntrack，晚了会被抢占元组毒化出向端口（确定性输掉竞态）
                if (path.spray_round < kSprayRounds && now - path.last_spray >= kSprayInterval)
                    a.send_spray = true;
            }
        } else if (now - path.sym_started > kSymSprayWindow) {
            // 多 socket 窗口耗尽仍未命中 -> 回退中继（调用方关闭全部临时 socket）
            path.state = PathState::Relayed;
            path.relay_retry = now + kRelayRetry;
            path.sym_active = false;
            a.transition = PunchTransition::PunchTimeout;
            a.sym_stop = true;
        } else {
            // 多 socket 阶段（改进 25）：普通 PUNCH 维持主 socket 映射；喷扫继续
            // （本端喷扫包是对端临时 socket 映射端口的命中源，反之亦然）；
            // 各临时 socket 周期 PUNCH 维持映射（生日碰撞的 "N" 侧目标）
            if (now - path.last_punch >= kPunchInterval) a.send_punch = true;
            if (path.spray_round < kSymSprayRounds && now - path.last_spray >= kSprayInterval)
                a.send_spray = true;
            if (now - path.last_sym_punch >= kPunchInterval) a.sym_punch = true;
        }
    } else if (path.state == PathState::Direct) {
        if (now - path.direct_verified > kDirectTimeout) {
            // 直连无确认 -> 回 Punching 重打洞（喷扫/多 socket 进度复位）
            path.state = PathState::Punching;
            path.punch_started = now;
            path.spray_round = 0;
            path.last_spray = {};
            path.sym_active = false;
            a.transition = PunchTransition::DirectTimeout;
            a.send_punch = true;
        } else if (now - path.last_tx > kDirectKeepalive) {
            a.send_punch = true;  // PUNCH 兼作直连 keepalive，维持 NAT 映射
        }
    } else if (path.state == PathState::Relayed) {
        if (now >= path.relay_retry) {
            path.state = PathState::Punching;
            path.punch_started = now;
            path.spray_round = 0;
            path.last_spray = {};
            path.sym_active = false;
            a.transition = PunchTransition::RelayRetry;
            a.send_punch = true;
        }
    }
    // Idle：relay_only 或无流量，无动作
    return a;
}

} // namespace pvpn
