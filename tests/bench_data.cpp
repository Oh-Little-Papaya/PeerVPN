// DATA 内存路径基准（不收发真实网络流量）。
// cmake --build build --target bench_data && ./build/bench_data
// 同一进程跑 vector 和原地接口。发送均含 UDP 入队，收包均含 AAD 构造和认证解密。
// TUN / UDP 输入预填充在计时区间外，避免原地解密后恢复密文影响结果。

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <sodium.h>

#include "../src/crypto.h"
#include "../src/proto.h"
#include "../src/transport.h"

using namespace pvpn;

namespace {
constexpr size_t kPackets = 200000;
constexpr size_t kPayload = 1200;

template <typename F>
double time_loop(F&& f) {
    auto t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < kPackets; i++) f();
    auto t1 = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(t1 - t0).count();
}

void report(const char* name, double sec, size_t bytes_per_pkt) {
    double pps = kPackets / sec;
    std::printf("%-26s %.3fs  %9.0f pps  %7.2f Gbps\n", name, sec, pps,
                pps * bytes_per_pkt * 8 / 1e9);
}
template <typename F>
double time_batches(std::span<const uint8_t> seed, F&& process) {
    using Clock = std::chrono::steady_clock;
    static_assert(kPackets % kUdpBatchMax == 0);
    std::vector<uint8_t> batch(seed.size() * kUdpBatchMax);
    Clock::duration elapsed{};
    for (size_t n = 0; n < kPackets; n += kUdpBatchMax) {
        for (size_t i = 0; i < batch.size(); i += seed.size())
            std::memcpy(batch.data() + i, seed.data(), seed.size());
        auto start = Clock::now();
        for (size_t i = 0; i < batch.size(); i += seed.size())
            process(std::span(batch).subspan(i, seed.size()));
        elapsed += Clock::now() - start;
    }
    return std::chrono::duration<double>(elapsed).count();
}

void bench_data(size_t bytes) {
    std::printf("\nDATA %zu bytes, %zu packets, batch %zu\n", bytes, kPackets, kUdpBatchMax);
    Header h{kMsgData};
    SessionKey key{};
    randombytes_buf(key.data(), key.size());
    uint64_t seq = 0;
    std::vector<uint8_t> seed(kDataOverhead + bytes, 0xab);
    UdpSendQueue queue;
    sockaddr_storage to{};
    to.ss_family = AF_INET;
    auto enqueue = [&](const uint8_t* pkt, size_t len) {
        if (len != seed.size()) std::exit(EXIT_FAILURE);
        queue.push(pkt, len, to);
        if (queue.size() == kUdpBatchMax) queue.clear();
    };

    report("TX vector + queue", time_batches(seed, [&](auto packet) {
        auto aad = encode_header(h);
        aad[kHeaderTtlOffset] = 0;
        auto payload = build_data_payload(key, 1, ++seq, aad.data(), aad.size(),
                                          packet.data() + kDataBodyOffset, bytes);
        auto pkt = encode_packet(h, payload);
        enqueue(pkt.data(), pkt.size());
    }), bytes);
    report("TX in-place + queue", time_batches(seed, [&](auto packet) {
        auto body = packet.subspan(kDataBodyOffset, bytes);
        size_t len = build_data_packet(h, key, 1, ++seq, body, packet);
        enqueue(packet.data(), len);
    }), bytes);

    auto body = std::span(seed).subspan(kDataBodyOffset, bytes);
    if (build_data_packet(h, key, 1, ++seq, body, seed) != seed.size())
        std::exit(EXIT_FAILURE);
    report("RX vector", time_batches(seed, [&](auto packet) {
        auto payload = packet.subspan(kHeaderLen);
        uint8_t aad[kHeaderLen];
        std::memcpy(aad, packet.data(), kHeaderLen);
        aad[kHeaderTtlOffset] = 0;
        uint64_t counter;
        std::vector<uint8_t> out;
        if (!parse_data_payload(payload.data(), payload.size(), key, 1, aad, sizeof(aad),
                                counter, out) || counter != seq || out.size() != bytes)
            std::exit(EXIT_FAILURE);
    }), bytes);
    report("RX in-place", time_batches(seed, [&](auto packet) {
        uint64_t counter;
        std::span<const uint8_t> out;
        if (!decrypt_data_in_place(packet.first(kHeaderLen), packet.subspan(kHeaderLen),
                                   key, 1, counter, out) || counter != seq || out.size() != bytes)
            std::exit(EXIT_FAILURE);
    }), bytes);
}
} // namespace

int main() {
    if (sodium_init() < 0) return 1;
    std::printf("libsodium %s  AVX2=%d SSSE3=%d SSE2=%d\n", sodium_version_string(),
                sodium_runtime_has_avx2(), sodium_runtime_has_ssse3(),
                sodium_runtime_has_sse2());
    std::printf("基准：%zu 包 × %zu 字节载荷（不含外层头部/AEAD tag）\n\n", kPackets, kPayload);

    SessionKey key{};
    randombytes_buf(key.data(), key.size());
    std::vector<uint8_t> plain(kPayload, 0xab);
    uint8_t aad[kHeaderLen]{};
    std::vector<uint8_t> ct(kPayload + crypto_aead_chacha20poly1305_IETF_ABYTES);
    std::vector<uint8_t> dec(kPayload);
    uint8_t nonce[crypto_aead_chacha20poly1305_IETF_NPUBBYTES]{};

    // 预热
    unsigned long long clen = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(ct.data(), &clen, plain.data(), plain.size(), aad,
                                              sizeof(aad), nullptr, nonce, key.data());

    // 1. 纯密码学上限（预分配缓冲，零堆分配）
    double t_enc = time_loop([&] {
        crypto_aead_chacha20poly1305_ietf_encrypt(ct.data(), &clen, plain.data(), plain.size(),
                                                  aad, sizeof(aad), nullptr, nonce, key.data());
    });
    report("raw AEAD 加密", t_enc, kPayload);
    double t_dec = time_loop([&] {
        unsigned long long plen = 0;
        if (crypto_aead_chacha20poly1305_ietf_decrypt(dec.data(), &plen, nullptr, ct.data(),
                                                      clen, aad, sizeof(aad), nonce,
                                                      key.data()) != 0)
            std::exit(EXIT_FAILURE);
    });
    if (dec != plain) return 1;
    report("raw AEAD 解密", t_dec, kPayload);

    // 2. 每包一次堆分配的裸开销（malloc 1.2KB + free）
    double t_alloc = time_loop([&] {
        // 指针本身可观察，否则 Release 会把整对分配和释放优化掉。
        auto* volatile p = std::malloc(kPayload);
        if (!p) std::exit(EXIT_FAILURE);
        std::free(p);
    });
    std::printf("malloc/free 1.2KB         %.1f ns/次\n", t_alloc * 1e9 / kPackets);

    bench_data(64);
    bench_data(kPayload);
    return 0;
}
