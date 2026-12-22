// 批次 8 项 13 基准：DATA 数据面逐包开销拆解（定位瓶颈在加解密、堆分配、拷贝还是 syscall）。
// 非单元测试，不接入 ctest：cmake --build build --target bench_data && ./build/bench_data
//
// 对照项（1200B 载荷，与 bench_mmsg 对齐）：
//   raw AEAD      —— libsodium chacha20poly1305 直接加解密到预分配缓冲（纯密码学上限）
//   当前发送路径   —— build_data_payload（分配）+ encode_packet（再分配+整体拷贝）+ UdpSendQueue push（第三次拷贝）
//   当前接收路径   —— parse_data_payload（分配 + 解密）
//   malloc/free    —— 每包一次 1.2KB 堆分配/释放的裸开销（评估"去分配"的收益上限）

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

    // 3. 当前发送路径：build_data_payload + encode_packet + UdpSendQueue push（不发包，纯内存路径）
    Header h;
    h.type = kMsgData;
    double t_tx = 0;
    {
        UdpSendQueue q;
        t_tx = time_loop([&] {
            auto payload = build_data_payload(key, 1, 42, aad, sizeof(aad), plain.data(),
                                              plain.size());
            auto pkt = encode_packet(h, payload);
            q.push(pkt.data(), pkt.size(), sockaddr_storage{});
            if (q.size() >= kUdpBatchMax) q.clear();  // 只测内存操作，不做系统调用
        });
    }
    report("当前发送路径（内存段）", t_tx, kPayload);

    // 4. 当前接收路径：parse_data_payload（含分配）
    auto payload = build_data_payload(key, 1, 42, aad, sizeof(aad), plain.data(), plain.size());
    double t_rx = time_loop([&] {
        uint64_t counter = 0;
        std::vector<uint8_t> out;
        if (!parse_data_payload(payload.data(), payload.size(), key, 1, aad, sizeof(aad),
                                counter, out) || counter != 42 || out.size() != plain.size())
            std::exit(EXIT_FAILURE);
    });
    report("当前接收路径（解密）", t_rx, kPayload);

    return 0;
}
