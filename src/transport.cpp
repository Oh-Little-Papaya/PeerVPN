// recvmmsg/sendmmsg 与 struct mmsghdr 需要 _GNU_SOURCE（glibc >= 2.12 即有实现）。
// g++ 编译 C++ 时默认已定义，这里显式兜底以防其他编译器/环境未定义。
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "transport.h"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace pvpn {

bool parse_addr(const std::string& s, sockaddr_in& out) {
    auto colon = s.rfind(':');
    if (colon == std::string::npos) return false;
    std::string ip = s.substr(0, colon);
    std::string port = s.substr(colon + 1);
    if (ip.empty() || port.empty()) return false;
    char* end = nullptr;
    long p = std::strtol(port.c_str(), &end, 10);
    if (end == port.c_str() || *end != '\0' || p < 0 || p > 65535) return false;
    std::memset(&out, 0, sizeof(out));
    out.sin_family = AF_INET;
    if (inet_pton(AF_INET, ip.c_str(), &out.sin_addr) != 1) return false;
    out.sin_port = htons(static_cast<uint16_t>(p));
    return true;
}

sockaddr_in make_addr(uint32_t ip_host_order, uint16_t port_host_order) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(ip_host_order);
    a.sin_port = htons(port_host_order);
    return a;
}

std::string addr_to_string(const sockaddr_in& a) {
    char buf[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &a.sin_addr, buf, sizeof(buf)) == nullptr) return {};
    return std::string(buf) + ":" + std::to_string(ntohs(a.sin_port));
}

static void set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        throw std::runtime_error(std::string("fcntl(O_NONBLOCK): ") + std::strerror(errno));
}

int udp_socket_bind(const sockaddr_in& addr) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) throw std::runtime_error(std::string("socket: ") + std::strerror(errno));
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::string err = std::string("bind ") + addr_to_string(addr) + ": " + std::strerror(errno);
        close(fd);
        throw std::runtime_error(err);
    }
    try {
        set_nonblocking(fd);
    } catch (...) {
        close(fd);
        throw;
    }
    return fd;
}

ssize_t udp_send(int fd, const void* buf, size_t len, const sockaddr_in& to) {
    return sendto(fd, buf, len, 0, reinterpret_cast<const sockaddr*>(&to), sizeof(to));
}

ssize_t udp_recv(int fd, uint8_t* buf, size_t cap, sockaddr_in& from) {
    socklen_t slen = sizeof(from);
    return recvfrom(fd, buf, cap, 0, reinterpret_cast<sockaddr*>(&from), &slen);
}

// ---------- 批量收发（改进 15） ----------

struct UdpBatchBuf::Impl {
    // kUdpBatchMax × kUdpPacketCap（32 × 64KB = 2MB，堆上一次分配复用）
    std::vector<std::vector<uint8_t>> bufs{kUdpBatchMax, std::vector<uint8_t>(kUdpPacketCap)};
    std::vector<sockaddr_in> addrs{kUdpBatchMax};
    std::vector<iovec> iov{kUdpBatchMax};
    std::vector<mmsghdr> hdrs{kUdpBatchMax};

    Impl() {
        for (size_t i = 0; i < kUdpBatchMax; i++) {
            iov[i].iov_base = bufs[i].data();
            iov[i].iov_len = kUdpPacketCap;
            auto& mh = hdrs[i].msg_hdr;
            mh.msg_name = &addrs[i];
            mh.msg_namelen = sizeof(sockaddr_in);
            mh.msg_iov = &iov[i];
            mh.msg_iovlen = 1;
        }
    }
};

UdpBatchBuf::UdpBatchBuf() : impl_(new Impl()) {}
UdpBatchBuf::~UdpBatchBuf() = default;

size_t UdpBatchBuf::recv(int fd) {
    // MSG_DONTWAIT 显式保证非阻塞（fd 本身已是 O_NONBLOCK，双保险防误用阻塞 fd 挂死事件循环）
    int n = recvmmsg(fd, impl_->hdrs.data(), kUdpBatchMax, MSG_DONTWAIT, nullptr);
    n_ = n <= 0 ? 0 : static_cast<size_t>(n);
    return n_;
}

uint8_t* UdpBatchBuf::data(size_t i) { return impl_->bufs[i].data(); }

size_t UdpBatchBuf::len(size_t i) const { return impl_->hdrs[i].msg_len; }

const sockaddr_in& UdpBatchBuf::from(size_t i) const { return impl_->addrs[i]; }

void UdpSendQueue::push(const void* buf, size_t len, const sockaddr_in& to) {
    if (spans_.empty()) {
        // 首个包时预留一轮攒批的典型容量（32 × ~1.5KB），避免逐包扩容
        arena_.reserve(kUdpBatchMax * 2048);
        spans_.reserve(kUdpBatchMax);
    }
    Span s;
    s.to = to;
    s.off = static_cast<uint32_t>(arena_.size());
    s.len = static_cast<uint32_t>(len);
    const auto* p = static_cast<const uint8_t*>(buf);
    arena_.insert(arena_.end(), p, p + len);
    spans_.push_back(s);
}

size_t UdpSendQueue::flush(int fd) {
    size_t failed = 0;
    size_t done = 0;
    while (done < spans_.size()) {
        size_t chunk = spans_.size() - done;
        if (chunk > kUdpBatchMax) chunk = kUdpBatchMax;
        mmsghdr hdrs[kUdpBatchMax]{};
        iovec iov[kUdpBatchMax]{};
        for (size_t i = 0; i < chunk; i++) {
            const Span& s = spans_[done + i];
            iov[i].iov_base = arena_.data() + s.off;
            iov[i].iov_len = s.len;
            auto& mh = hdrs[i].msg_hdr;
            mh.msg_name = const_cast<sockaddr_in*>(&s.to);
            mh.msg_namelen = sizeof(sockaddr_in);
            mh.msg_iov = &iov[i];
            mh.msg_iovlen = 1;
        }
        int sent = sendmmsg(fd, hdrs, static_cast<unsigned int>(chunk), MSG_DONTWAIT);
        if (sent <= 0) {
            // EAGAIN（socket 发送缓冲打满）等：本批及剩余全部丢弃，UDP 尽力而为不重传
            failed += spans_.size() - done;
            break;
        }
        done += static_cast<size_t>(sent);
        failed += chunk - static_cast<size_t>(sent);  // 部分成功：未发出的丢弃计数
    }
    spans_.clear();
    arena_.clear();
    return failed;
}

// ---------- 信号 ----------

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int) { g_stop = 1; }

void install_signal_handlers() {
    struct sigaction sa {};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    // 写已关闭的对端不至于杀进程
    std::signal(SIGPIPE, SIG_IGN);
}

// ---------- 事件循环 ----------

EventLoop::EventLoop() {
    epfd_ = epoll_create1(0);
    if (epfd_ < 0)
        throw std::runtime_error(std::string("epoll_create1: ") + std::strerror(errno));
}

EventLoop::~EventLoop() {
    if (epfd_ >= 0) close(epfd_);
}

void EventLoop::add_fd(int fd, std::function<void()> on_readable) {
    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.fd = fd;
    if (epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &ev) < 0)
        throw std::runtime_error(std::string("epoll_ctl: ") + std::strerror(errno));
    fds_[fd] = std::move(on_readable);
}

void EventLoop::add_timer(std::chrono::milliseconds period, std::function<void()> cb) {
    Timer t;
    t.next = std::chrono::steady_clock::now() + period;
    t.period = period;
    t.cb = std::move(cb);
    timers_.push_back(std::move(t));
}

void EventLoop::run() {
    constexpr int kMaxEvents = 16;
    epoll_event events[kMaxEvents];
    while (running_ && !g_stop) {
        // 计算到最近定时器的等待时间（上限 1s，兜底）
        int timeout_ms = 1000;
        auto now = std::chrono::steady_clock::now();
        for (const auto& t : timers_) {
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t.next - now).count();
            if (ms < 0) ms = 0;
            if (ms < timeout_ms) timeout_ms = static_cast<int>(ms);
        }
        int n = epoll_wait(epfd_, events, kMaxEvents, timeout_ms);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; i++) {
            auto it = fds_.find(events[i].data.fd);
            if (it != fds_.end()) it->second();
        }
        now = std::chrono::steady_clock::now();
        for (auto& t : timers_) {
            if (now >= t.next) {
                t.next = now + t.period;
                t.cb();
            }
        }
    }
}

} // namespace pvpn
