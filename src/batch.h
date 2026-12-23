#pragma once

#include <array>
#include <semaphore.h>
#include <memory>
#include <thread>

#include "crypto.h"
#include "transport.h"

namespace pvpn {

// 同步批处理。调用者独占会话状态和 counter 分配，工作线程只读密钥，
// 每个任务独占一段报文内存。run 返回后按原顺序消费结果。
class CryptoBatch {
public:
    static constexpr unsigned kMaxWorkers = 8;
    static constexpr size_t kCapacity = 2048;
    struct alignas(64) Job {
        const SessionKey* key;
        uint32_t index;
        uint32_t flow;
        uint64_t counter;
        std::span<uint8_t> packet;  // 完整线格式，含头部和认证标签位置
        Header header;              // 仅发送时使用
        bool ok;
    };
    enum class Mode { Encrypt, Decrypt };
    explicit CryptoBatch(unsigned workers);
    CryptoBatch(const CryptoBatch&) = delete;
    CryptoBatch& operator=(const CryptoBatch&) = delete;

    Job& operator[](size_t i) { return jobs_[i]; }
    std::span<uint8_t> frame(size_t i) { return frames_[i].bytes; }
    void run(Mode mode, size_t count);
    unsigned workers() const { return workers_; }
    uint64_t parallel_batches() const { return parallel_batches_; }

private:
    struct alignas(64) Frame { std::array<uint8_t, kCapacity + kDataOverhead> bytes; };
    struct Signal {
        sem_t event;
        Signal();
        ~Signal() { sem_destroy(&event); }
        void post() { sem_post(&event); }
        void wait();
    };
    struct alignas(64) Lane {
        Signal ready, done;
        bool stop = false;
        size_t size = 0;
        std::array<uint8_t, kUdpBatchMax> slots;
        std::thread thread;
        ~Lane();
    };
    void worker(Lane& lane);
    void process(Lane& lane);
    void transform(Job& job);

    unsigned workers_;
    uint64_t parallel_batches_ = 0;
    Mode mode_{};
    std::array<Job, kUdpBatchMax> jobs_;
    std::array<Frame, kUdpBatchMax> frames_;
    std::unique_ptr<Lane[]> lanes_;
};

} // namespace pvpn
