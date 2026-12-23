// 改进 15 基准：loopback 上对比"每包一次 sendto/recvfrom"与
// "UdpSendQueue 攒批 sendmmsg + UdpBatchBuf recvmmsg"的吞吐与系统调用次数。
// 非单元测试，不接入 ctest：cmake --build build --target bench_mmsg && ./build/bench_mmsg

#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <poll.h>
#include <cstring>
#include <unistd.h>

#include "../src/transport.h"

using namespace pvpn;

namespace {
constexpr size_t kPackets = 200000;   // 每种方式收发的总包数
constexpr size_t kChunk = kUdpBatchMax;  // 每轮收发与批量上限一致的包数（便于对齐对比）
constexpr size_t kPayload = 1200;        // 模拟常见 MTU 尺寸的 DATA 包

// 接收侧榨干直到收满 want 个包（old_style=true 用逐包 udp_recv，否则批量 UdpBatchBuf）；
// 返回实际耗时（秒）。接收缓冲不足可能丢包，超时后明确失败。
template <bool old_style>
double drain(int fd, UdpBatchBuf& batch, size_t want) {
    auto t0 = std::chrono::steady_clock::now();
    uint8_t buf[65536];
    size_t got = 0;
    while (got < want) {
        const auto before = got;
        if (old_style) {
            sockaddr_storage from{};
            ssize_t n = udp_recv(fd, buf, sizeof(buf), from);
            if (n > 0) got++;
        } else {
            got += batch.recv(fd);
        }
        if (got == before) {
            pollfd event{fd, POLLIN, 0};
            if (poll(&event, 1, 1000) != 1 || !(event.revents & POLLIN)) {
                std::fprintf(stderr, "UDP loopback: received %zu/%zu packets\n", got, want);
                std::exit(EXIT_FAILURE);
            }
        }
    }
    auto t1 = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(t1 - t0).count();
}

// 跑一种收发方式：每轮发 kChunk 包再收 kChunk 包，返回 (发送耗时, 接收耗时)
template <bool old_style>
std::pair<double, double> run(int tx_fd, int rx_fd, const sockaddr_storage& dst,
                              const std::vector<uint8_t>& pkt) {
    UdpSendQueue q(tx_fd);
    UdpBatchBuf batch;
    if (!old_style) batch.enable_gro(rx_fd);
    double t_send = 0, t_recv = 0;
    for (size_t done = 0; done < kPackets; done += kChunk) {
        auto t0 = std::chrono::steady_clock::now();
        if (old_style) {
            for (size_t i = 0; i < kChunk; i++) {
                if (udp_send(tx_fd, pkt.data(), pkt.size(), dst) != ssize_t(pkt.size()))
                    std::exit(EXIT_FAILURE);
            }
        } else {
            for (size_t i = 0; i < kChunk; i++) q.push(pkt.data(), pkt.size(), dst);
            if (q.flush() != 0) std::exit(EXIT_FAILURE);
        }
        auto t1 = std::chrono::steady_clock::now();
        t_send += std::chrono::duration<double>(t1 - t0).count();
        t_recv += drain<old_style>(rx_fd, batch, kChunk);
    }
    if (!old_style)
        std::printf("GSO packets=%llu GRO packets=%llu\n",
                    (unsigned long long)q.gso_packets(), (unsigned long long)batch.gro_packets());
    return {t_send, t_recv};
}

void report(const char* name, double t_send, double t_recv, size_t send_syscalls) {
    std::printf("%-14s 发送 %.3fs（%.0f pps，发送轮次 %zu 次）  接收 %.3fs（%.0f pps）\n",
                name, t_send, kPackets / t_send, send_syscalls, t_recv, kPackets / t_recv);
}
} // namespace

int main() {
    // 收发 socket 都在 loopback；接收缓冲调大防突发丢包
    int rx_fd = udp_socket_bind(make_addr(0x7f000001, 0));
    int rcvbuf = 16 * 1024 * 1024;
    setsockopt(rx_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    int tx_fd = udp_socket_bind(make_addr(0x7f000001, 0));

    sockaddr_storage dst{};
    socklen_t dlen = sizeof(dst);
    if (getsockname(rx_fd, reinterpret_cast<sockaddr*>(&dst), &dlen) < 0) {
        std::perror("getsockname");
        return 1;
    }
    std::vector<uint8_t> pkt(kPayload, 0xab);

    std::printf("基准：loopback UDP，%zu 包 × %zu 字节，每轮 %zu 包对齐\n", kPackets, kPayload,
                kChunk);
    // 预热一轮（不计入结果），消除冷启动/缓存影响
    run<false>(tx_fd, rx_fd, dst, pkt);

    auto [os, orr] = run<true>(tx_fd, rx_fd, dst, pkt);
    report("逐包 sendto", os, orr, kPackets);
    auto [ns, nr] = run<false>(tx_fd, rx_fd, dst, pkt);
    report("mmsg+卸载", ns, nr, kPackets / kChunk);

    std::printf("加速比：发送 %.2fx，接收 %.2fx\n", os / ns, orr / nr);
    close(rx_fd);
    close(tx_fd);
    return 0;
}
