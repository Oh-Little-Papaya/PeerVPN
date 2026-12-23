#include "../src/batch.h"

#include <algorithm>
#include <cassert>
#include <sodium.h>

using namespace pvpn;

static void exercise(unsigned workers) {
    CryptoBatch batch(workers);
    SessionKey keys[2]{};
    keys[1][0] = 42;
    uint64_t counter = 0;
    ReplayWindow replay;
    batch.run(CryptoBatch::Mode::Decrypt, 0);
    for (unsigned round = 0; round < 100; ++round) {
        size_t n = round % 3 == 0 ? 1 : kUdpBatchMax - round % 5;
        uint64_t first = counter + 1;
        for (size_t i = 0; i < n; ++i) {
            auto& j = batch[i];
            j.packet = batch.frame(i).first(kDataOverhead + 1200 + i);
            std::fill(j.packet.begin(), j.packet.end(), uint8_t(i + round));
            j.header = Header{kMsgData};
            j.key = &keys[i % 2];
            j.index = 101 + i % 2;
            j.counter = ++counter;
            j.flow = round % 2 ? i % 16 : 7;
        }
        auto before = batch.parallel_batches();
        batch.run(CryptoBatch::Mode::Encrypt, n);
        bool parallel = workers > 1 && n > 1 && (round % 2);
        assert(batch.parallel_batches() == before + parallel);
        for (size_t i = 0; i < n; ++i) {
            assert(batch[i].ok);
            batch[i].counter = 0;
        }
        // 一条报文的认证失败不能影响同批其他报文。
        if (n > 1) batch[1].packet.back() ^= 1;
        batch.run(CryptoBatch::Mode::Decrypt, n);
        for (size_t i = 0; i < n; ++i) {
            auto& j = batch[i];
            if (i == 1) {
                assert(!j.ok);
                continue;
            }
            assert(j.ok && j.counter == first + i);
            assert(replay.check_and_update(j.counter));
            assert(!replay.check_and_update(j.counter));
            for (auto b : j.packet.subspan(kDataBodyOffset, 1200 + i))
                assert(b == uint8_t(i + round));
        }
    }
    batch[0].packet = batch.frame(0).first(kDataOverhead - 1);
    batch.run(CryptoBatch::Mode::Decrypt, 1);
    assert(!batch[0].ok);
}

int main() {
    assert(sodium_init() >= 0);
    for (unsigned n : {1u, 2u, 3u, CryptoBatch::kMaxWorkers}) exercise(n);
}
