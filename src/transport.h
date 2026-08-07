#pragma once

// UDP socket 封装 + 单线程 epoll 事件循环（TUN fd + UDP socket + 定时器）。

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <netinet/in.h>
#include <string>
#include <vector>

namespace pvpn {

// 地址工具（IP/port 均为主机字节序）。仅支持 IPv4 字面量。
bool parse_addr(const std::string& s, sockaddr_in& out);  // "1.2.3.4:9000"
sockaddr_in make_addr(uint32_t ip_host_order, uint16_t port_host_order);
std::string addr_to_string(const sockaddr_in& a);

// 创建非阻塞 UDP socket 并绑定；失败抛 std::runtime_error
int udp_socket_bind(const sockaddr_in& addr);
ssize_t udp_send(int fd, const void* buf, size_t len, const sockaddr_in& to);
// 返回读取字节数；无数据返回 -1（errno == EAGAIN）
ssize_t udp_recv(int fd, uint8_t* buf, size_t cap, sockaddr_in& from);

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
