// accept4 需要 _GNU_SOURCE（g++ 编译 C++ 默认已定义，显式兜底，同 transport.cpp）
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "status.h"

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace pvpn {

namespace {

sockaddr_un make_sun(const std::string& path) {
    sockaddr_un un{};
    if (path.size() >= sizeof(un.sun_path))
        throw std::invalid_argument("status socket path too long: " + path);
    un.sun_family = AF_UNIX;
    std::memcpy(un.sun_path, path.c_str(), path.size() + 1);
    return un;
}

} // namespace

void StatusServer::start(const std::string& path, std::function<std::string()> provider,
                         EventLoop& loop) {
    stop();
    sockaddr_un un = make_sun(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        throw std::runtime_error(std::string("status socket: ") + std::strerror(errno));
    unlink(path.c_str());  // 清掉上次异常退出的残留文件
    if (bind(fd, reinterpret_cast<sockaddr*>(&un), sizeof(un)) < 0 || listen(fd, 4) < 0) {
        std::string err = std::string("status socket ") + path + ": " + std::strerror(errno);
        close(fd);
        throw std::runtime_error(err);
    }
    fd_ = fd;
    path_ = path;
    provider_ = std::move(provider);
    loop.add_fd(fd_, [this] { on_readable(); });
}

void StatusServer::stop() {
    if (fd_ >= 0) {
        close(fd_);
        fd_ = -1;
    }
    if (!path_.empty()) {
        unlink(path_.c_str());
        path_.clear();
    }
}

void StatusServer::on_readable() {
    for (;;) {
        int c = accept4(fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (c < 0) return;  // EAGAIN：没有更多排队连接
        std::string snap;
        try {
            snap = provider_();
        } catch (const std::exception& e) {
            snap = std::string("error=") + e.what() + "\n";
        }
        // 快照只有几 KB，远小于 unix socket 默认缓冲，一次 write 后关闭即可（best effort）
        ssize_t w = write(c, snap.data(), snap.size());
        (void)w;
        close(c);
    }
}

std::string status_query(const std::string& path) {
    sockaddr_un un = make_sun(path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        throw std::runtime_error(std::string("socket: ") + std::strerror(errno));
    // 读超时兜底：服务端正常会立即响应，异常时不至于挂住 status 命令
    timeval tv{};
    tv.tv_sec = 5;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (connect(fd, reinterpret_cast<const sockaddr*>(&un), sizeof(un)) < 0) {
        std::string err = std::string("connect ") + path + ": " + std::strerror(errno) +
                          "（peervpn 在运行吗？--socket 路径对吗？）";
        close(fd);
        throw std::runtime_error(err);
    }
    std::string out;
    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            std::string err = std::string("read status: ") + std::strerror(errno);
            close(fd);
            throw std::runtime_error(err);
        }
        out.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return out;
}

} // namespace pvpn
