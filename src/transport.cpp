// recvmmsg/sendmmsg 与 struct mmsghdr 需要 _GNU_SOURCE（glibc >= 2.12 即有实现）。
// g++ 编译 C++ 时默认已定义，这里显式兜底以防其他编译器/环境未定义。
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "transport.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netinet/udp.h>
#include <stdexcept>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace pvpn {

namespace {

// v4-mapped 判断/转换（双栈 socket 边界用；内部表示不出现 mapped 形式）
bool is_v4_mapped(const sockaddr_in6& a) { return IN6_IS_ADDR_V4MAPPED(&a.sin6_addr); }

sockaddr_in6 to_v4_mapped(const sockaddr_in& a) {
    sockaddr_in6 out{};
    out.sin6_family = AF_INET6;
    // ::ffff:a.b.c.d
    out.sin6_addr.s6_addr[10] = 0xff;
    out.sin6_addr.s6_addr[11] = 0xff;
    std::memcpy(out.sin6_addr.s6_addr + 12, &a.sin_addr, 4);
    out.sin6_port = a.sin_port;
    return out;
}

sockaddr_in from_v4_mapped(const sockaddr_in6& a) {
    sockaddr_in out{};
    out.sin_family = AF_INET;
    std::memcpy(&out.sin_addr, a.sin6_addr.s6_addr + 12, 4);
    out.sin_port = a.sin6_port;
    return out;
}

// 收包侧规范化：v4-mapped -> 普通 AF_INET（内部表示统一）
void normalize_addr(sockaddr_storage& a) {
    if (a.ss_family != AF_INET6) return;
    auto* sin6 = reinterpret_cast<sockaddr_in6*>(&a);
    if (!is_v4_mapped(*sin6)) return;
    sockaddr_in v4 = from_v4_mapped(*sin6);
    std::memcpy(&a, &v4, sizeof(v4));
}

// socket 是否是 AF_INET6（双栈）：发包侧据此决定 v4 目的地址是否转 mapped
bool sock_is_v6(int fd) {
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) < 0) return false;
    return ss.ss_family == AF_INET6;
}

} // namespace

bool parse_addr(const std::string& s, sockaddr_storage& out) {
    std::string ip, port;
    if (!s.empty() && s.front() == '[') {
        // IPv6 字面量必须带方括号："[2001:db8::1]:9000"
        auto rb = s.find("]:");
        if (rb == std::string::npos) return false;
        ip = s.substr(1, rb - 1);
        port = s.substr(rb + 2);
    } else {
        auto colon = s.rfind(':');
        if (colon == std::string::npos) return false;
        ip = s.substr(0, colon);
        port = s.substr(colon + 1);
        if (ip.find(':') != std::string::npos) return false;  // v6 字面量必须带方括号（消歧）
    }
    if (ip.empty() || port.empty() || s.find('\0') != s.npos ||
        port.find_first_not_of("0123456789") != port.npos) return false;
    char* end = nullptr;
    long p = std::strtol(port.c_str(), &end, 10);
    if (end == port.c_str() || *end != '\0' || p < 0 || p > 65535) return false;
    std::memset(&out, 0, sizeof(out));
    if (ip.find(':') != std::string::npos) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&out);
        sin6->sin6_family = AF_INET6;
        if (inet_pton(AF_INET6, ip.c_str(), &sin6->sin6_addr) != 1) return false;
        sin6->sin6_port = htons(static_cast<uint16_t>(p));
        return true;
    }
    auto* sin = reinterpret_cast<sockaddr_in*>(&out);
    sin->sin_family = AF_INET;
    if (inet_pton(AF_INET, ip.c_str(), &sin->sin_addr) != 1) return false;
    sin->sin_port = htons(static_cast<uint16_t>(p));
    return true;
}

sockaddr_storage make_addr(uint32_t ip_host_order, uint16_t port_host_order) {
    sockaddr_storage a{};
    auto* sin = reinterpret_cast<sockaddr_in*>(&a);
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = htonl(ip_host_order);
    sin->sin_port = htons(port_host_order);
    return a;
}

sockaddr_storage make_addr6(const std::array<uint8_t, 16>& ip, uint16_t port_host_order) {
    sockaddr_storage a{};
    auto* sin6 = reinterpret_cast<sockaddr_in6*>(&a);
    sin6->sin6_family = AF_INET6;
    std::memcpy(sin6->sin6_addr.s6_addr, ip.data(), 16);
    sin6->sin6_port = htons(port_host_order);
    return a;
}

std::string addr_to_string(const sockaddr_storage& a) {
    if (a.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&a);
        char buf[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf)) == nullptr) return {};
        return "[" + std::string(buf) + "]:" + std::to_string(ntohs(sin6->sin6_port));
    }
    const auto* sin = reinterpret_cast<const sockaddr_in*>(&a);
    char buf[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf)) == nullptr) return {};
    return std::string(buf) + ":" + std::to_string(ntohs(sin->sin_port));
}

uint16_t addr_port(const sockaddr_storage& a) {
    if (a.ss_family == AF_INET6)
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&a)->sin6_port);
    return ntohs(reinterpret_cast<const sockaddr_in*>(&a)->sin_port);
}

bool addr_is_v6(const sockaddr_storage& a) { return a.ss_family == AF_INET6; }

bool addr_equal(const sockaddr_storage& a, const sockaddr_storage& b) {
    if (a.ss_family != b.ss_family) return false;
    if (a.ss_family == AF_INET6) {
        const auto* x = reinterpret_cast<const sockaddr_in6*>(&a);
        const auto* y = reinterpret_cast<const sockaddr_in6*>(&b);
        return x->sin6_port == y->sin6_port &&
               std::memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(in6_addr)) == 0;
    }
    const auto* x = reinterpret_cast<const sockaddr_in*>(&a);
    const auto* y = reinterpret_cast<const sockaddr_in*>(&b);
    return x->sin_port == y->sin_port && x->sin_addr.s_addr == y->sin_addr.s_addr;
}

AddrCand addr_to_cand(const sockaddr_storage& a) {
    AddrCand c;
    c.port = addr_port(a);
    if (a.ss_family == AF_INET6) {
        c.is_v6 = true;
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&a);
        std::memcpy(c.ip.data(), sin6->sin6_addr.s6_addr, 16);
    } else {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&a);
        std::memcpy(c.ip.data(), &sin->sin_addr, 4);
    }
    return c;
}

sockaddr_storage addr_from_cand(const AddrCand& c) {
    if (c.is_v6) return make_addr6(c.ip, c.port);
    uint32_t be;
    std::memcpy(&be, c.ip.data(), 4);
    return make_addr(ntohl(be), c.port);
}

static void set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        throw std::runtime_error(std::string("fcntl(O_NONBLOCK): ") + std::strerror(errno));
}

int udp_socket_bind(const sockaddr_storage& addr) {
    // 优先 AF_INET6 双栈 socket（V6ONLY=0）：v4/v6 同端口一个 socket 收发。
    // v4 绑定地址转 v4-mapped；0.0.0.0 视为任意地址，直接绑 ::（v4+v6 通配）。
    sockaddr_storage bound = addr;
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd >= 0) {
        int zero = 0;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
        if (addr.ss_family == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(&addr);
            if (sin->sin_addr.s_addr == htonl(INADDR_ANY)) {
                auto* sin6 = reinterpret_cast<sockaddr_in6*>(&bound);
                *sin6 = sockaddr_in6{};
                sin6->sin6_family = AF_INET6;
                sin6->sin6_addr = in6addr_any;
                sin6->sin6_port = sin->sin_port;
            } else {
                sockaddr_in6 mapped = to_v4_mapped(*sin);
                std::memcpy(&bound, &mapped, sizeof(mapped));
            }
        }
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        socklen_t blen = bound.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
        if (bind(fd, reinterpret_cast<const sockaddr*>(&bound), blen) == 0) {
            try {
                set_nonblocking(fd);
            } catch (...) {
                close(fd);
                throw;
            }
            return fd;
        }
        int saved = errno;
        close(fd);
        // v6 地址绑定失败无法回退 v4，直接报错
        if (addr.ss_family == AF_INET6)
            throw std::runtime_error(std::string("bind ") + addr_to_string(addr) + ": " +
                                     std::strerror(saved));
    }
    // 回退：内核无 IPv6（或 v6 socket 创建失败），v4 地址走 AF_INET socket
    if (addr.ss_family != AF_INET)
        throw std::runtime_error("socket(AF_INET6) unavailable and addr is IPv6: " +
                                 addr_to_string(addr));
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) throw std::runtime_error(std::string("socket: ") + std::strerror(errno));
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(sockaddr_in)) < 0) {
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

ssize_t udp_send(int fd, const void* buf, size_t len, const sockaddr_storage& to) {
    sockaddr_storage dest = to;
    socklen_t dlen = to.ss_family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    if (to.ss_family == AF_INET && sock_is_v6(fd)) {
        // 双栈 socket 上发 v4：转 v4-mapped
        sockaddr_in6 mapped = to_v4_mapped(*reinterpret_cast<const sockaddr_in*>(&to));
        std::memcpy(&dest, &mapped, sizeof(mapped));
        dlen = sizeof(sockaddr_in6);
    }
    return sendto(fd, buf, len, 0, reinterpret_cast<const sockaddr*>(&dest), dlen);
}

ssize_t udp_recv(int fd, uint8_t* buf, size_t cap, sockaddr_storage& from) {
    socklen_t slen = sizeof(from);
    ssize_t n = recvfrom(fd, buf, cap, 0, reinterpret_cast<sockaddr*>(&from), &slen);
    if (n >= 0) normalize_addr(from);
    return n;
}

// ---------- 批量收发（改进 15） ----------

namespace {
struct alignas(cmsghdr) UdpControl {
    unsigned char bytes[CMSG_SPACE(sizeof(int))];
};
} // namespace

struct UdpBatchBuf::Impl {
    struct Packet { uint8_t* data; size_t len, slot; };
    std::vector<Packet> packets;
    std::array<UdpControl, kUdpBatchMax> controls;
    // 单块分配，包体由内核按实际长度写入。错开一条缓存行，避免
    // 64 KiB 步长让所有包头映射到同一组 L1 缓存。
    std::array<std::array<uint8_t, kUdpPacketCap + 64>, kUdpBatchMax> bufs;
    std::array<sockaddr_storage, kUdpBatchMax> addrs{};
    std::array<iovec, kUdpBatchMax> iov{};
    std::array<mmsghdr, kUdpBatchMax> hdrs{};

    Impl() {
        packets.reserve(kUdpBatchMax * kUdpBatchMax);
        for (size_t i = 0; i < kUdpBatchMax; i++) {
            iov[i].iov_base = bufs[i].data();
            iov[i].iov_len = kUdpPacketCap;
            auto& mh = hdrs[i].msg_hdr;
            mh.msg_name = &addrs[i];
            mh.msg_control = controls[i].bytes;
            mh.msg_controllen = sizeof(controls[i].bytes);
            mh.msg_namelen = sizeof(sockaddr_storage);
            mh.msg_iov = &iov[i];
            mh.msg_iovlen = 1;
        }
    }
};

UdpBatchBuf::UdpBatchBuf() : impl_(new Impl()) {}
UdpBatchBuf::~UdpBatchBuf() = default;

bool UdpBatchBuf::enable_gro(int fd) {
    int one = 1;
    return setsockopt(fd, IPPROTO_UDP, UDP_GRO, &one, sizeof(one)) == 0;
}

size_t UdpBatchBuf::recv(int fd) {
    auto& packets = impl_->packets;
    packets.clear();
    int n = recvmmsg(fd, impl_->hdrs.data(), kUdpBatchMax, MSG_DONTWAIT, nullptr);
    for (int i = 0; i < n; ++i) {
        auto& msg = impl_->hdrs[i].msg_hdr;
        int segment = 0;
        for (auto* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == IPPROTO_UDP && c->cmsg_type == UDP_GRO) {
                if (c->cmsg_len < CMSG_LEN(sizeof(segment))) segment = -1;
                else std::memcpy(&segment, CMSG_DATA(c), sizeof(segment));
                break;
            }
        }
        // recvmmsg 会缩短这两个输入输出字段，下次使用前必须恢复。
        msg.msg_namelen = sizeof(sockaddr_storage);
        msg.msg_controllen = sizeof(impl_->controls[i].bytes);
        if ((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || segment < 0) continue;
        normalize_addr(impl_->addrs[i]);
        auto* data = impl_->bufs[i].data();
        size_t len = impl_->hdrs[i].msg_len;
        size_t step = static_cast<size_t>(segment);
        if (!step || step >= len) {
            packets.push_back({data, len, size_t(i)});
            continue;
        }
        for (size_t off = 0; off < len; off += step) {
            packets.push_back({data + off, std::min(step, len - off), size_t(i)});
            ++gro_packets_;
        }
    }
    return packets.size();
}

uint8_t* UdpBatchBuf::data(size_t i) { return impl_->packets[i].data; }
size_t UdpBatchBuf::len(size_t i) const { return impl_->packets[i].len; }
const sockaddr_storage& UdpBatchBuf::from(size_t i) const {
    return impl_->addrs[impl_->packets[i].slot];
}

UdpSendQueue::UdpSendQueue(int fd, bool gso)
    : fd_(fd), v6_(fd >= 0 && sock_is_v6(fd)), gso_(gso) {
    arena_.reserve(kUdpBatchMax * 2048);
    spans_.reserve(kUdpBatchMax);
}

UdpSendQueue::Span& UdpSendQueue::append(size_t len, const sockaddr_storage& to) {
    // 入队时转成 socket 实际需要的格式，sendmmsg 直接引用紧凑的地址槽。
    auto& s = spans_.emplace_back();
    if (v6_ && to.ss_family == AF_INET) {
        const auto mapped = to_v4_mapped(*reinterpret_cast<const sockaddr_in*>(&to));
        std::memcpy(s.to.data(), &mapped, sizeof(mapped));
        s.addr_len = sizeof(mapped);
    } else if (to.ss_family == AF_INET6) {
        std::memcpy(s.to.data(), &to, sizeof(sockaddr_in6));
        s.addr_len = sizeof(sockaddr_in6);
    } else {
        std::memcpy(s.to.data(), &to, sizeof(sockaddr_in));
        s.addr_len = sizeof(sockaddr_in);
    }
    s.off = static_cast<uint32_t>(arena_.size());
    s.len = static_cast<uint32_t>(len);
    return s;
}

void UdpSendQueue::forward(UdpBatchBuf& batch, size_t slot, const sockaddr_storage& to) {
    borrow(batch.data(slot), batch.len(slot), to);
}

void UdpSendQueue::borrow(const uint8_t* buf, size_t len, const sockaddr_storage& to) {
    auto& s = append(len, to);
    s.borrowed = const_cast<uint8_t*>(buf);  // sendmmsg 的 iovec 接口不带 const
    borrowed_bytes_ += s.len;
}

void UdpSendQueue::push(const void* buf, size_t len, const sockaddr_storage& to) {
    append(len, to).borrowed = nullptr;
    const auto* p = static_cast<const uint8_t*>(buf);
    arena_.insert(arena_.end(), p, p + len);
}

size_t UdpSendQueue::flush() {
    size_t done = 0;
    bool group = gso_;
    while (done < spans_.size()) {
        const size_t chunk = std::min(kUdpBatchMax, spans_.size() - done);
        mmsghdr hdrs[kUdpBatchMax];
        UdpControl controls[kUdpBatchMax];
        iovec iov[kUdpBatchMax];
        unsigned messages = 0;
        for (size_t i = 0; i < chunk;) {
            auto& s = spans_[done + i];
            auto& mh = hdrs[messages].msg_hdr;
            mh = {};
            mh.msg_name = s.to.data();
            mh.msg_namelen = s.addr_len;
            mh.msg_iov = &iov[i];
            // 只合并同一目的地址的连续等长包。每个 iovec 仍是一条独立报文。
            size_t first = i;
            do {
                auto& part = spans_[done + i];
                iov[i] = {part.borrowed ? part.borrowed : arena_.data() + part.off, part.len};
                ++i;
                if (!group || !s.len || i == chunk || (i - first + 1) * s.len > 64000) break;
                const auto& next = spans_[done + i];
                if (next.len != s.len || next.addr_len != s.addr_len ||
                    std::memcmp(s.to.data(), next.to.data(), s.addr_len)) break;
            } while (true);
            mh.msg_iovlen = i - first;
            if (mh.msg_iovlen > 1) {
                auto& control = controls[messages];
                control = {};
                mh.msg_control = control.bytes;
                mh.msg_controllen = CMSG_SPACE(sizeof(uint16_t));
                auto* c = CMSG_FIRSTHDR(&mh);
                c->cmsg_level = IPPROTO_UDP;
                c->cmsg_type = UDP_SEGMENT;
                c->cmsg_len = CMSG_LEN(sizeof(uint16_t));
                uint16_t size = s.len;
                std::memcpy(CMSG_DATA(c), &size, sizeof(size));
            }
            ++messages;
        }
        int sent = sendmmsg(fd_, hdrs, messages, MSG_DONTWAIT);
        if (sent < 0 && errno == EINTR) continue;
        if (sent <= 0) {
            // 只重试尚未发送的部分。内核不支持 GSO 时永久回退，路径 MTU
            // 等错误只在本次 flush 回退，避免一个目的地址影响所有对端。
            if (group && hdrs[0].msg_hdr.msg_iovlen > 1) {
                if (errno == ENOPROTOOPT || errno == EOPNOTSUPP || errno == EINVAL) gso_ = false;
                group = false;
                continue;
            }
            break;
        }
        for (int i = 0; i < sent; ++i) {
            size_t count = hdrs[i].msg_hdr.msg_iovlen;
            if (count > 1) gso_packets_ += count;
            done += count;
        }
    }
    const size_t failed = spans_.size() - done;
    clear();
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

void EventLoop::remove_fd(int fd) {
    epoll_ctl(epfd_, EPOLL_CTL_DEL, fd, nullptr);  // best effort（fd 可能已不在 epoll 中）
    fds_.erase(fd);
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
