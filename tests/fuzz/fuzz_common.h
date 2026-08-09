#pragma once

// 简易 fuzz 驱动（批次 7 项 12）。宿主机只有 g++ 10.2（无 clang / -fsanitize=fuzzer），
// 故采用 AFL 风格手写驱动：内置合法种子 + 随机变异，循环调用被测解析器，
// 配合 -fsanitize=address,undefined -fno-sanitize-recover=all 捕获越界/UB/泄漏。
//
// 每个 fuzz 目标一个可执行文件，两种用法：
//   fuzz_xxx --fuzz <秒数>   变异循环；崩溃输入写入 $FUZZ_CRASH_DIR/crash-xxx.bin
//   fuzz_xxx <文件>...       逐文件回放（复现崩溃 / 回归语料）
//
// 崩溃捕获原理：每次调用被测解析器前把当前输入写入崩溃文件（ftruncate + pwrite，
// 只到页缓存，微秒级开销），进程被 sanitizer 中止后该文件即为触发输入。

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <string>
#include <vector>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

namespace pvpn {
namespace fuzz {

using Fn = void (*)(const uint8_t*, size_t);

constexpr size_t kMaxLen = 4096;  // 变异输入长度上限（解析器面对的都是单个 UDP 包/小文件）

// xorshift64 伪随机（变异用，无需密码学强度）
class Rng {
public:
    explicit Rng(uint64_t seed) : s_(seed != 0 ? seed : 0x9e3779b97f4a7c15ull) {}
    uint64_t next() {
        s_ ^= s_ << 13;
        s_ ^= s_ >> 7;
        s_ ^= s_ << 17;
        return s_;
    }
    size_t below(size_t n) { return n > 0 ? static_cast<size_t>(next() % n) : 0; }

private:
    uint64_t s_;
};

inline bool read_file(const char* path, std::vector<uint8_t>& out) {
    FILE* f = std::fopen(path, "rb");
    if (f == nullptr) return false;
    out.clear();
    uint8_t tmp[8192];
    size_t n;
    while ((n = std::fread(tmp, 1, sizeof(tmp), f)) > 0) out.insert(out.end(), tmp, tmp + n);
    std::fclose(f);
    return true;
}

// 变异：1/8 概率纯随机输入，其余以随机种子为底做 1~8 步随机修改
inline std::vector<uint8_t> mutate(Rng& rng, const std::vector<std::vector<uint8_t>>& seeds) {
    std::vector<uint8_t> buf;
    if (seeds.empty() || rng.below(8) == 0) {
        buf.resize(rng.below(256));
        for (auto& b : buf) b = static_cast<uint8_t>(rng.next());
    } else {
        buf = seeds[rng.below(seeds.size())];
    }
    int steps = 1 + static_cast<int>(rng.below(8));
    for (int i = 0; i < steps; i++) {
        switch (rng.below(6)) {
            case 0:  // 随机字节改写（加倍权重：最有效的变异）
            case 1:
                if (!buf.empty()) buf[rng.below(buf.size())] = static_cast<uint8_t>(rng.next());
                break;
            case 2:  // 单比特翻转
                if (!buf.empty())
                    buf[rng.below(buf.size())] ^= static_cast<uint8_t>(1u << rng.below(8));
                break;
            case 3:  // 截断（覆盖长度检查路径）
                if (!buf.empty()) buf.resize(rng.below(buf.size()));
                break;
            case 4: {  // 尾部追加随机字节
                size_t n = 1 + rng.below(16);
                for (size_t j = 0; j < n && buf.size() < kMaxLen; j++)
                    buf.push_back(static_cast<uint8_t>(rng.next()));
                break;
            }
            case 5: {  // 随机位置插入另一种子片段（拼接合法结构）
                if (seeds.empty()) break;
                const auto& s = seeds[rng.below(seeds.size())];
                if (s.empty()) break;
                size_t off = rng.below(s.size());
                size_t n = 1 + rng.below(std::min(s.size() - off, static_cast<size_t>(64)));
                size_t pos = buf.empty() ? 0 : rng.below(buf.size());
                buf.insert(buf.begin() + static_cast<ptrdiff_t>(pos),
                           s.begin() + static_cast<ptrdiff_t>(off),
                           s.begin() + static_cast<ptrdiff_t>(off + n));
                if (buf.size() > kMaxLen) buf.resize(kMaxLen);
                break;
            }
        }
    }
    if (buf.empty()) buf.push_back(0);  // 保证 data() 非空，解析器无需面对 nullptr
    return buf;
}

// 驱动入口：seeds 为合法报文语料，fn 为被测解析函数
inline int run(int argc, char** argv, const char* name,
               const std::vector<std::vector<uint8_t>>& seeds, Fn fn) {
    if (argc >= 3 && std::strcmp(argv[1], "--fuzz") == 0) {
        int seconds = std::atoi(argv[2]);
        if (seconds <= 0) seconds = 60;
        const char* dir = std::getenv("FUZZ_CRASH_DIR");
        std::string crash_dir = (dir != nullptr && *dir != '\0') ? dir : "fuzz-crashes";
        mkdir(crash_dir.c_str(), 0755);  // 已存在则忽略
        std::string crash_path = crash_dir + "/crash-" + name + ".bin";
        int fd = open(crash_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            perror("open crash file");
            return 2;
        }
        alarm(static_cast<unsigned>(seconds) * 2 + 30);  // 解析器死循环兜底
        Rng rng(static_cast<uint64_t>(
                    std::chrono::steady_clock::now().time_since_epoch().count()) ^
                (static_cast<uint64_t>(getpid()) << 32));
        uint64_t iters = 0;
        auto start = std::chrono::steady_clock::now();
        while (std::chrono::steady_clock::now() - start < std::chrono::seconds(seconds)) {
            std::vector<uint8_t> buf = mutate(rng, seeds);
            // 崩溃捕获：先把当前输入落盘，再调解析器
            if (ftruncate(fd, 0) == 0) {
                ssize_t w = pwrite(fd, buf.data(), buf.size(), 0);
                (void)w;
            }
            fn(buf.data(), buf.size());
            iters++;
        }
        close(fd);
        std::printf("fuzz %s: %llu iterations in %ds, no crash\n", name,
                    static_cast<unsigned long long>(iters), seconds);
        return 0;
    }
    if (argc >= 2) {  // 回放模式
        for (int i = 1; i < argc; i++) {
            std::vector<uint8_t> buf;
            if (!read_file(argv[i], buf)) {
                std::fprintf(stderr, "cannot read %s\n", argv[i]);
                return 2;
            }
            std::fprintf(stderr, "FUZZ-CASE %s (%zu bytes)\n", argv[i], buf.size());
            fn(buf.data(), buf.size());
        }
        return 0;
    }
    std::fprintf(stderr, "usage: %s --fuzz <seconds> | <file>...\n", argv[0]);
    return 2;
}

} // namespace fuzz
} // namespace pvpn
