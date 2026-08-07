#pragma once

// 简单日志：stdout + 级别前缀，不引第三方库。

#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>

namespace pvpn {

enum class LogLevel { Info, Warn, Error };

inline void log(LogLevel lvl, const char* fmt, ...) {
    const char* tag = lvl == LogLevel::Info ? "INFO" : (lvl == LogLevel::Warn ? "WARN" : "ERROR");
    std::fprintf(stdout, "[%s] ", tag);
    va_list ap;
    va_start(ap, fmt);
    std::vfprintf(stdout, fmt, ap);
    va_end(ap);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

// 简单日志限速（M7）：1s 窗口内首次调用放行，其余计数；
// 下次放行时 suppressed_out 给出被抑制条数（逐包类日志防刷爆）。
class LogThrottle {
public:
    bool allow(uint64_t& suppressed_out) {
        auto now = std::chrono::steady_clock::now();
        if (now - last_ >= std::chrono::seconds(1)) {
            last_ = now;
            suppressed_out = suppressed_;
            suppressed_ = 0;
            return true;
        }
        ++suppressed_;
        return false;
    }

private:
    std::chrono::steady_clock::time_point last_{};
    uint64_t suppressed_ = 0;
};

} // namespace pvpn
