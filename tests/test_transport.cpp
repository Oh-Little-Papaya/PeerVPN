#include "../src/transport.h"

#include <cassert>
#include <cstdio>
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

    UdpSendQueue queue;
    assert(queue.flush(tx) == 0);

    // 目的端口 0 使 sendmmsg 只成功发送首包，再次发送剩余部分时返回错误。
    // 失败计数只能包含两个未发送的包，否则调用方的 size - failed 会下溢。
    queue.push("a", 1, dst);
    queue.push("b", 1, local);
    queue.push("c", 1, dst);
    assert(queue.flush(tx) == 2);
    assert(queue.empty() && queue.pending_bytes() == 0);
    UdpBatchBuf batch;
    assert(batch.recv(rx) == 1);
    assert(batch.len(0) == 1 && batch.data(0)[0] == 'a');

    // 复用队列跨批发送，完整收到且顺序不变。
    for (size_t i = 0; i <= kUdpBatchMax; ++i) {
        auto seq = static_cast<uint8_t>(i);
        queue.push(&seq, 1, dst);
    }
    assert(queue.flush(tx) == 0);
    size_t received = 0;
    while (size_t n = batch.recv(rx)) {
        for (size_t i = 0; i < n; ++i) {
            assert(batch.len(i) == 1 && batch.data(i)[0] == received);
            ++received;
        }
    }
    assert(received == kUdpBatchMax + 1);

    queue.push("d", 1, dst);
    assert(queue.flush(-1) == 1 && queue.empty());
    close(rx);
    close(tx);
    std::puts("test_transport: all tests PASSED");
}
