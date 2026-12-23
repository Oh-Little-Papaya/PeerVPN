// 固定种子、同一组随机查询。预热后报告中位数，校验和可跨版本对照。
// 数据构造、地址转换和日志输出均不计入查表时间。
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <vector>

#include "../src/binding.h"
#include "../src/peer.h"
#include "../src/routing.h"
#include "../src/transport.h"

using namespace pvpn;

namespace {
using Clock = std::chrono::steady_clock;

template<class F>
void measure(unsigned n, const char* name, size_t count, F run) {
    uint64_t expected = run();
    std::array<double, 5> times{};
    for (auto& sample : times) {
        auto start = Clock::now();
        uint64_t sum = run();
        sample = std::chrono::duration<double, std::nano>(Clock::now() - start).count() / count;
        if (!sum || sum != expected) std::abort();
    }
    std::sort(times.begin(), times.end());
    std::printf("%5u %-14s %10.2f ns/op  sum=%llu\n", n, name, times[2],
                static_cast<unsigned long long>(expected));
}

void benchmark(unsigned n) {
    std::mt19937 gen(0x77e9);
    std::vector<NodeId> ids(n);
    std::vector<sockaddr_storage> addrs(n);
    std::vector<std::array<uint8_t, 16>> v6(n);
    PeerTable peers;
    RouteTable routes;
    SubnetRouteTable subnets;
    constexpr uint32_t base = 0x0a000000;
    for (unsigned i = 0; i < n; ++i) {
        for (auto& byte : ids[i]) byte = uint8_t(gen());
        addrs[i] = make_addr(0xc0000001 + i, uint16_t(9000 + i));
        peers.upsert(ids[i], base + 2 + i, addrs[i], {});
        for (uint8_t path = 1; path <= 8; ++path)
            routes.learn(ids[i], NodeId{path}, 2 + (i + path) % 9);

        SubnetEntry entry;
        entry.origin = ids[i];
        entry.hops = 1;
        entry.prefix = 24;
        entry.net = {172, uint8_t(i >> 8), uint8_t(i)};
        subnets.apply({}, NodeId{1}, entry);
        entry.is_v6 = true;
        entry.prefix = 64;
        entry.net = {0xfd, 1, 0, 0, 0, 0, uint8_t(i >> 8), uint8_t(i)};
        subnets.apply({}, NodeId{1}, entry);
        v6[i] = entry.net;
        v6[i][15] = 1;
    }
    std::vector<unsigned> queries(100000);
    for (auto& i : queries) i = gen() % n;
    auto query = [&](const char* name, auto get) {
        measure(n, name, queries.size(), [&] {
            uint64_t sum = 0;
            for (auto i : queries) sum += get(i);
            return sum;
        });
    };
    query("peer.id", [&](unsigned i) { return peers.find_by_id(ids[i])->vip; });
    query("peer.vip", [&](unsigned i) { return peers.find_by_vip(base + 2 + i)->id[0]; });
    query("route.8paths", [&](unsigned i) { return routes.find(ids[i])->next_hop[0]; });
    // 地址与子网查询在旧版中需要线性扫描，限制样本数以便用同一个程序对比。
    queries.resize(10000);
    query("peer.endpoint", [&](unsigned i) { return peers.find_by_addr(addrs[i])->vip; });
    query("subnet.v4", [&](unsigned i) {
        SubnetKey key;
        if (!subnets.match_v4(0xac000001 + (i << 8), key)) std::abort();
        return key.net[2] + 1;
    });
    query("subnet.v6", [&](unsigned i) {
        SubnetKey key;
        if (!subnets.match_v6(v6[i], key)) std::abort();
        return key.net[7] + 1;
    });

    // 从空池开始连续分配，包含建表与销毁，不含持久化 I/O。
    if (n <= 256) measure(n, "vip.allocate", n, [&] {
        BindingTable bindings(base, base + 65534, base + 1);
        uint64_t sum = 0;
        for (const auto& id : ids) {
            bool changed = false;
            sum += bindings.allocate(id, std::nullopt, changed);
            if (!changed) std::abort();
        }
        return sum;
    });
}
} // namespace

int main() {
    for (auto n : {16u, 256u, 1024u}) benchmark(n);
}
