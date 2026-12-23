// 测量同一个固定槽批次的加密+认证解密，以及控制签名缓存的持续淘汰。
#include "../src/batch.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sodium.h>

using namespace pvpn;
using Clock = std::chrono::steady_clock;

void measure(unsigned workers, size_t count) {
    CryptoBatch batch(workers);
    SessionKey key{};
    randombytes_buf(key.data(), key.size());
    for (size_t i = 0; i < count; ++i) {
        auto& job = batch[i];
        job.header = Header{kMsgData};
        job.key = &key;
        job.index = 1;
        job.flow = i % 16;
        job.packet = batch.frame(i).first(kDataOverhead + 1200);
        std::memset(job.packet.data(), int(i), job.packet.size());
    }
    constexpr size_t total = 131072;
    auto start = Clock::now();
    for (size_t n = 0; n < total; n += count) {
        for (size_t i = 0; i < count; ++i) batch[i].counter = n + i + 1;
        batch.run(CryptoBatch::Mode::Encrypt, count);
        batch.run(CryptoBatch::Mode::Decrypt, count);
        for (size_t i = 0; i < count; ++i)
            if (!batch[i].ok || batch[i].counter != n + i + 1 ||
                batch[i].packet[kDataBodyOffset] != i) std::exit(EXIT_FAILURE);
    }
    double seconds = std::chrono::duration<double>(Clock::now() - start).count();
    std::printf("workers=%u packets/batch=%zu 1200B roundtrip=%.0f pps parallel=%llu\n",
                workers, count, total / seconds, (unsigned long long)batch.parallel_batches());
}

int main() {
    if (sodium_init() < 0) return 1;
    for (auto count : {16, 32, 64})
        for (auto workers : {1, 2, 4}) measure(workers, count);

    SeenSigCache cache;
    constexpr size_t total = 4 * kSeenSigDefaultCap;
    Ed25519Sig sig{};
    auto start = Clock::now();
    for (size_t i = 0; i < total; ++i) {
        std::memcpy(sig.data(), &i, sizeof(i));
        if (cache.seen_or_insert(sig, 100) || !cache.seen_or_insert(sig, 100))
            return 1;
    }
    double secs = std::chrono::duration<double>(Clock::now() - start).count();
    std::printf("signature insert + hit %.1f ns/pair\n", secs * 1e9 / total);
}
