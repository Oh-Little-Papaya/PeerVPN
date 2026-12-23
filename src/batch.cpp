#include "batch.h"

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <system_error>

namespace pvpn {

CryptoBatch::Signal::Signal() {
    if (sem_init(&event, 0, 0) != 0) throw std::system_error(errno, std::generic_category());
}

// 每条通道的任务和完成通知各自计数。先到的信号会保留到对端取走。
// 短暂自旋吸收同批各线程的完成时间差，空闲时由内核挂起线程。
void CryptoBatch::Signal::wait() {
    for (int i = 0; i < 384; ++i) {
        if (sem_trywait(&event) == 0) return;
#if defined(__x86_64__) || defined(__i386__)
        __builtin_ia32_pause();
#elif defined(__aarch64__)
        asm volatile("yield");
#endif
    }
    while (sem_wait(&event) != 0)
        if (errno != EINTR) std::terminate();
}

CryptoBatch::CryptoBatch(unsigned workers)
    : workers_(std::clamp(workers, 1u, kMaxWorkers)),
      lanes_(workers_ > 1 ? new Lane[workers_] : nullptr) {
    // 事件循环参与计算，N 个工作单元只需额外创建 N-1 个线程。
    for (unsigned i = 1; i < workers_; ++i)
        lanes_[i].thread = std::thread([this, &lane = lanes_[i]] { worker(lane); });
}

CryptoBatch::Lane::~Lane() {
    if (!thread.joinable()) return;
    stop = true;
    ready.post();
    thread.join();
}

void CryptoBatch::worker(Lane& lane) {
    for (;;) {
        lane.ready.wait();
        if (lane.stop) return;
        process(lane);
        lane.done.post();
    }
}

void CryptoBatch::transform(Job& j) {
    if (j.packet.size() < kDataOverhead) {
        j.ok = false;
        return;
    }
    if (mode_ == Mode::Encrypt) {
        auto plain = j.packet.subspan(kDataBodyOffset, j.packet.size() - kDataOverhead);
        j.ok = build_data_packet(j.header, *j.key, j.index, j.counter, plain, j.packet) != 0;
    } else {
        std::span<const uint8_t> plain;
        j.ok = decrypt_data_in_place(j.packet.first(kHeaderLen), j.packet.subspan(kHeaderLen),
                                     *j.key, j.index, j.counter, plain);
    }
}

void CryptoBatch::process(Lane& lane) {
    for (size_t i = 0; i < lane.size; ++i) transform(jobs_[lane.slots[i]]);
}

void CryptoBatch::run(Mode mode, size_t count) {
    assert(count <= kUdpBatchMax);
    mode_ = mode;
    // 不等满批。小批次、短包走本线程，避免线程唤醒延迟。
    size_t bytes = 0;
    if (workers_ > 1 && count >= 8)
        for (size_t i = 0; i < count; ++i) bytes += jobs_[i].packet.size();
    if (bytes < 40 * 1024) {
        for (size_t i = 0; i < count; ++i) transform(jobs_[i]);
        return;
    }
    for (unsigned i = 0; i < workers_; ++i) lanes_[i].size = 0;
    for (size_t i = 0; i < count; ++i) {
        // 加密前可见内层五元组。解密前看不到内层流，按连续区间并行认证，
        // 认证完成后由调用者按序更新重放窗口，再按内层流选 TUN 队列。
        unsigned shard = mode == Mode::Encrypt ? jobs_[i].flow % workers_ : i * workers_ / count;
        auto& lane = lanes_[shard];
        lane.slots[lane.size++] = static_cast<uint8_t>(i);
    }
    unsigned active = 0;
    for (unsigned i = 0; i < workers_; ++i) active += lanes_[i].size != 0;
    if (active < 2) {
        for (size_t i = 0; i < count; ++i) transform(jobs_[i]);
        return;
    }
    ++parallel_batches_;
    for (unsigned i = 1; i < workers_; ++i) {
        auto& lane = lanes_[i];
        if (!lane.size) continue;
        lane.ready.post();
    }
    process(lanes_[0]);
    for (unsigned i = 1; i < workers_; ++i)
        if (lanes_[i].size) lanes_[i].done.wait();
}

} // namespace pvpn
