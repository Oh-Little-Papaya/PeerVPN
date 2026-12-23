#include "../src/transport.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <unistd.h>

using namespace pvpn;

int main() {
    auto local = make_addr(INADDR_LOOPBACK, 0);
    int rx = udp_socket_bind(local);
    int tx = udp_socket_bind(local);
    sockaddr_storage bound{};
    socklen_t len = sizeof(bound);
    assert(getsockname(rx, reinterpret_cast<sockaddr*>(&bound), &len) == 0);
    auto dst = make_addr(INADDR_LOOPBACK, addr_port(bound));

    UdpSendQueue queue(tx);
    assert(queue.flush() == 0);

    // 目的端口 0 使 sendmmsg 只成功发送首包，再次发送剩余部分时返回错误。
    // 失败计数只能包含两个未发送的包，否则调用方的 size - failed 会下溢。
    queue.push("a", 1, dst);
    queue.push("b", 1, local);
    queue.push("c", 1, dst);
    assert(queue.flush() == 2);
    assert(queue.empty() && queue.pending_bytes() == 0);
    UdpBatchBuf batch;
    assert(batch.recv(rx) == 1);
    assert(batch.len(0) == 1 && batch.data(0)[0] == 'a');

    // 控制包和转发包共用一队，混排后仍按原顺序发送，统计和清理涵盖两种缓冲。
    queue.push("one", 3, dst);
    queue.forward(batch, 0, dst);
    queue.push("two", 3, dst);
    assert(queue.pending_bytes() == 7);
    assert(queue.flush() == 0 && queue.pending_bytes() == 0);
    assert(batch.recv(rx) == 3);
    assert(batch.len(0) == 3 && std::memcmp(batch.data(0), "one", 3) == 0);
    assert(batch.len(1) == 1 && batch.data(1)[0] == 'a');
    assert(batch.len(2) == 3 && std::memcmp(batch.data(2), "two", 3) == 0);
    queue.forward(batch, 2, dst);
    queue.clear();
    assert(queue.empty() && queue.pending_bytes() == 0);
    // 即使内核启用双栈，也单独验证原生 IPv4 socket 的发送分支。
    int v4 = socket(AF_INET, SOCK_DGRAM, 0);
    assert(v4 >= 0);
    UdpSendQueue native(v4);
    native.push("v4", 2, dst);
    assert(native.flush() == 0 && batch.recv(rx) == 1);
    assert(batch.len(0) == 2 && std::memcmp(batch.data(0), "v4", 2) == 0);
    close(v4);

    // 复用队列跨批发送，完整收到且顺序不变。
    for (size_t i = 0; i <= kUdpBatchMax; ++i) {
        auto seq = static_cast<uint8_t>(i);
        queue.push(&seq, 1, dst);
    }
    assert(queue.flush() == 0);
    size_t received = 0;
    while (size_t n = batch.recv(rx)) {
        for (size_t i = 0; i < n; ++i) {
            assert(batch.len(i) == 1 && batch.data(i)[0] == received);
            ++received;
        }
    }
    assert(received == kUdpBatchMax + 1);

    // 验证 GRO 槽复用和混合长度，包括跨批次的最后一个短包。
    bool gro = batch.enable_gro(rx);
    for (bool offload : {false, true}) {
        UdpSendQueue q(tx, offload);
        for (int round = 0; round < 3; ++round) {
            std::array<uint8_t, 1200> bytes{};
            for (size_t i = 0; i < 42; ++i) {
                bytes.fill(i + round);
                q.push(bytes.data(), i == 41 ? 73 : bytes.size(), dst);
            }
            assert(q.flush() == 0);
            size_t got = 0;
            while (size_t n = batch.recv(rx)) {
                for (size_t i = 0; i < n; ++i) {
                    assert(batch.len(i) == (got == 41 ? 73 : bytes.size()));
                    assert(batch.from(i).ss_family == AF_INET);
                    for (size_t k = 0; k < batch.len(i); ++k)
                        assert(batch.data(i)[k] == got + round);
                    ++got;
                }
            }
            assert(got == 42);
        }
        if (!offload) assert(q.gso_packets() == 0);
        std::printf("offload=%d gso_packets=%llu gro_enabled=%d gro_packets=%llu\n", offload,
                    (unsigned long long)q.gso_packets(), gro, (unsigned long long)batch.gro_packets());
        // 即使首条内核消息包含多个分段，错误返回仍按逻辑包计数。
        for (int i = 0; i < 5; ++i) q.push("first", 5, dst);
        for (int i = 0; i < 3; ++i) q.push("error", 5, local);
        assert(q.flush() == 3);
        assert(batch.recv(rx) == 5 && batch.recv(rx) == 0);
    }

    UdpSendQueue invalid;
    invalid.push("d", 1, dst);
    assert(invalid.flush() == 1 && invalid.empty());
    close(rx);
    close(tx);
    std::puts("test_transport: all tests PASSED");
}
