#pragma once

// UDP socket 封装 + 单线程 epoll 事件循环（TUN fd + UDP socket + 定时器）。

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <vector>

#include "proto.h"

namespace pvpn {

// 地址工具（改进 16 起 IPv4/IPv6 统一为 sockaddr_storage）。
// 内部约定：IPv4 一律用普通 AF_INET 表示，不用 v4-mapped——双栈 socket 收发包时
// 出现的 v4-mapped 地址由 socket 层转换为 AF_INET（见 udp_socket_bind 注释），
// 因此上层比较/编码无需考虑 mapped 形式。
bool parse_addr(const std::string& s, sockaddr_storage& out);  // "1.2.3.4:9000" / "[2001:db8::1]:9000"
sockaddr_storage make_addr(uint32_t ip_host_order, uint16_t port_host_order);       // IPv4
sockaddr_storage make_addr6(const std::array<uint8_t, 16>& ip, uint16_t port_host_order);  // IPv6（网络序）
std::string addr_to_string(const sockaddr_storage& a);  // "1.2.3.4:9000" / "[2001:db8::1]:9000"
uint16_t addr_port(const sockaddr_storage& a);          // 端口（主机字节序）
bool addr_is_v6(const sockaddr_storage& a);
bool addr_equal(const sockaddr_storage& a, const sockaddr_storage& b);  // family + IP + port
// AddrCand（协议层候选地址）与 sockaddr_storage 互转
AddrCand addr_to_cand(const sockaddr_storage& a);
sockaddr_storage addr_from_cand(const AddrCand& c);

// 创建非阻塞 UDP socket 并绑定；失败抛 std::runtime_error。
// 改进 16：优先创建 AF_INET6 双栈 socket（IPV6_V6ONLY=0）——一个 socket 同端口同时
// 收发 v4/v6；绑定 v4 地址时转为 v4-mapped 绑定（0.0.0.0 则绑 :: 双栈通配）。
// 内核无 IPv6 时回退 AF_INET socket（此时仅支持 v4 地址）。
int udp_socket_bind(const sockaddr_storage& addr);
ssize_t udp_send(int fd, const void* buf, size_t len, const sockaddr_storage& to);
// 返回读取字节数；无数据返回 -1（errno == EAGAIN）
ssize_t udp_recv(int fd, uint8_t* buf, size_t cap, sockaddr_storage& from);

// ---------- 批量收发（改进 15，recvmmsg/sendmmsg）----------

constexpr size_t kUdpBatchMax = 64;      // 每次 recvmmsg 最多读取的内核消息数，或单次加解密的包数
constexpr size_t kUdpPacketCap = 65536;  // 单包缓冲上限（与单包 recvfrom 时代的缓冲一致）

// UDP 批量收包缓冲（recvmmsg）。内部缓冲区堆上一次分配，对象长期复用（每个 UDP fd 一份）。
// GRO 合并的报文原地切成独立视图，返回的逻辑包数可能超过 kUdpBatchMax。
class UdpBatchBuf {
public:
    UdpBatchBuf();
    ~UdpBatchBuf();
    UdpBatchBuf(const UdpBatchBuf&) = delete;
    UdpBatchBuf& operator=(const UdpBatchBuf&) = delete;

    bool enable_gro(int fd);
    uint64_t gro_packets() const { return gro_packets_; }
    // 非阻塞批量收包，返回包数；0 = 无数据（EAGAIN）
    size_t recv(int fd);
    uint8_t* data(size_t i);                         // 第 i 个包的载荷（可写，转发时 ttl-1 用）
    size_t len(size_t i) const;                      // 第 i 个包的长度
    const sockaddr_storage& from(size_t i) const;    // 第 i 个包的来源地址

private:
    struct Impl;  // mmsghdr/iovec/缓冲区数组（仅 transport.cpp 内定义，头文件不暴露）
    std::unique_ptr<Impl> impl_;
    uint64_t gro_packets_ = 0;
};

// UDP 发送攒批队列（sendmmsg）。一个事件/定时器处理周期内的发送先入队，周期结束 flush
// 一次系统调用刷出（每 kUdpBatchMax 个包一次 sendmmsg），把"每包一次 sendto"降为摊销常数次。
// 语义不变：仍是非阻塞 UDP 尽力而为；socket 缓冲打满时整批丢弃并计数（调用方日志）。
// 内部用拼接缓冲（arena）存放排队包字节，push 均摊 O(1)、无逐包堆分配。
class UdpSendQueue {
public:
    // 借用发送 socket，不负责关闭。仅在构造时查询一次地址族。
    explicit UdpSendQueue(int fd = -1, bool gso = true);
    uint64_t gso_packets() const { return gso_packets_; }
    // 数据包槽必须保持有效直至 flush/clear，动态生成的控制包仍用 push 复制。
    void borrow(const uint8_t* buf, size_t len, const sockaddr_storage& to);
    void push(const void* buf, size_t len, const sockaddr_storage& to);
    // 转发本批收到的包时仅引用接收槽。在下一次 recv 前必须 flush 或 clear。
    void forward(UdpBatchBuf& batch, size_t slot, const sockaddr_storage& to);
    bool empty() const { return spans_.empty(); }
    size_t size() const { return spans_.size(); }            // 排队包数（改进 17 统计用）
    size_t pending_bytes() const { return arena_.size() + borrowed_bytes_; }   // 排队字节数
    // 刷出全部排队包，返回发送失败（丢弃）的包数
    size_t flush();
    void clear() { spans_.clear(); arena_.clear(); borrowed_bytes_ = 0; }

private:
    struct Span {
        alignas(sockaddr_in6) std::array<uint8_t, sizeof(sockaddr_in6)> to;
        socklen_t addr_len;
        uint8_t* borrowed;  // 非空时直接引用本批收包缓冲
        uint32_t off;  // 包字节在 arena_ 中的偏移
        uint32_t len;
    };
    int fd_;
    bool v6_, gso_;
    uint64_t gso_packets_ = 0;
    size_t borrowed_bytes_ = 0;
    Span& append(size_t len, const sockaddr_storage& to);
    std::vector<uint8_t> arena_;  // 全部排队包的字节拼接（一次性扩容复用）
    std::vector<Span> spans_;
};

// 安装 SIGINT/SIGTERM 处理器，事件循环据此退出
void install_signal_handlers();

// 单线程 epoll 事件循环：fd 可读回调 + 周期定时器
class EventLoop {
public:
    EventLoop();
    ~EventLoop();

    EventLoop(const EventLoop&) = delete;
    EventLoop& operator=(const EventLoop&) = delete;

    void add_fd(int fd, std::function<void()> on_readable);
    // 移除 fd（改进 25：多 socket 喷扫的临时 socket 动态开关）。在 fd 自己的可读回调内
    // 调用安全：run 按 epoll_wait 快照分发，摘除后同批残留事件查 fds_ 落空即跳过
    void remove_fd(int fd);
    void add_timer(std::chrono::milliseconds period, std::function<void()> cb);
    void run();
    void stop() { running_ = false; }

private:
    int epfd_ = -1;
    bool running_ = true;
    std::map<int, std::function<void()>> fds_;

    struct Timer {
        std::chrono::steady_clock::time_point next;
        std::chrono::milliseconds period;
        std::function<void()> cb;
    };
    std::vector<Timer> timers_;
};

} // namespace pvpn
