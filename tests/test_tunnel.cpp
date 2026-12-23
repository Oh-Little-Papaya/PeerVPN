// 无特权端到端测试。一个 supernode、两个 edge 各跑自己的事件循环。
// 用 socketpair 替代 TUN 与状态通道，保留真实的 UDP、注册、握手、加解密和路径选择。
#include "../src/edge.h"
#include "../src/supernode.h"
#include "../src/tun.h"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <ifaddrs.h>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

// 只让节点使用 supernode 观察到的回环地址，不枚举宿主机的局域网候选。
extern "C" int getifaddrs(ifaddrs**) noexcept {
    errno = ENODEV;
    return -1;
}

namespace pvpn {
static int test_tun = -1;
int tun_open(const std::string&, bool multi_queue) {
    if (multi_queue) throw std::runtime_error("mock single-queue device");
    return test_tun;
}

// 前两条数据报向测试进程报告实际分到的地址，后续数据报是解密后的 IP 包。
void tun_config_addr(const std::string&, uint32_t ip, int) {
    ip = htonl(ip);
    if (write(test_tun, &ip, 4) != 4) _exit(1);
}
void tun_config_addr6(const std::string&, const std::array<uint8_t, 16>& ip, int) {
    if (write(test_tun, ip.data(), 16) != 16) _exit(1);
}
// 状态快照仍由节点实时生成，测试通过继承的 socketpair 查询，无需在文件系统上监听。
static int test_status = -1;
void StatusServer::start(const std::string&, std::function<std::string()> snapshot,
                         EventLoop& loop) {
    loop.add_fd(test_status, [snapshot] {
        char c;
        if (read(test_status, &c, 1) != 1) return;
        auto data = snapshot();
        if (write(test_status, data.data(), data.size()) != ssize_t(data.size())) _exit(1);
    });
}
void StatusServer::stop() {}
} // namespace pvpn

namespace {
using namespace pvpn;

void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

struct Node {
    pid_t pid;
    int tun = -1;
    int control;
    std::array<uint8_t, 4> ip{};
    std::array<uint8_t, 16> ip6{};

    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;

    explicit Node(const Config& cfg) {
        int channel[2];
        check(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, channel) == 0, "socketpair");
        int pair[2] = {-1, -1};
        if (cfg.role == Role::Edge)
            check(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair) == 0, "socketpair");
        pid = fork();
        check(pid >= 0, "fork");
        if (pid == 0) {
            alarm(20);  // 父进程异常退出时也不会留下常驻进程
            install_signal_handlers();
            close(channel[0]);
            test_status = channel[1];
            try {
                if (cfg.role == Role::Supernode) _exit(Supernode(cfg).run());
                close(pair[0]);
                test_tun = pair[1];
                _exit(Edge(cfg).run());
            } catch (const std::exception& e) {
                std::fprintf(stderr, "test node: %s\n", e.what());
                _exit(1);
            }
        }
        close(channel[1]);
        control = channel[0];
        if (pair[1] >= 0) close(pair[1]);
        tun = pair[0];
    }
    ~Node() {
        kill(pid, SIGTERM);
        while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
        close(control);
        if (tun >= 0) close(tun);
    }

    std::string status() const {
        check(write(control, "?", 1) == 1, "status request");
        pollfd event{control, POLLIN, 0};
        check(poll(&event, 1, 3000) == 1, "status timeout");
        char buf[4096];
        auto n = recv(control, buf, sizeof(buf), MSG_TRUNC);
        check(n > 0 && n <= ssize_t(sizeof(buf)), "status response");
        return std::string(buf, n);
    }

    bool ready(int ms) const {
        pollfd event{tun, POLLIN, 0};
        return poll(&event, 1, ms) == 1 && (event.revents & POLLIN);
    }
    void receive(auto& data) const {
        check(ready(3000), "timed out waiting for TUN");
        check(recv(tun, data.data(), data.size(), MSG_TRUNC) == ssize_t(data.size()),
              "unexpected TUN datagram length");
    }
    void send_packet(const auto& data) const {
        check(write(tun, data.data(), data.size()) == ssize_t(data.size()), "write TUN");
    }
};

unsigned long relay_count(const Node& sn) {
    std::string status = sn.status();
    auto at = status.find("relay_pkts=");
    check(at != std::string::npos, "missing relay count");
    return std::stoul(status.substr(at + std::strlen("relay_pkts=")));
}

void scenario(const std::string& root, bool relay) {

    int fd = udp_socket_bind(make_addr(INADDR_LOOPBACK, 0));
    sockaddr_storage bound{};
    socklen_t len = sizeof(bound);
    check(getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0, "getsockname");
    std::string endpoint = "127.0.0.1:" + std::to_string(addr_port(bound));
    auto path = root + (relay ? "/relay.conf" : "/direct.conf");
    init_network(endpoint, root + "/sn", path);
    auto config = [&](std::string role) {
        std::string program = "peervpn", flag = "--config";
        char* argv[] = {program.data(), role.data(), flag.data(), path.data()};
        return parse_args(4, argv);
    };
    auto cfg = config("supernode");
    cfg.data_dir = root + "/sn";
    cfg.pool_v6 = "fd00:10::/64";
    cfg.listen = endpoint;  // 测试仅在本地回环地址监听
    close(fd);
    Node sn(cfg);
    check(sn.status().find("role=supernode") != std::string::npos, "supernode not ready");

    cfg = config("edge");
    cfg.relay_only = relay;
    cfg.workers = relay ? 2 : 1;
    cfg.data_dir = root + "/a";
    Node a(cfg);
    a.receive(a.ip);
    a.receive(a.ip6);
    cfg.data_dir = root + "/b";
    Node b(cfg);
    b.receive(b.ip);
    b.receive(b.ip6);
    check(a.ip != b.ip && a.ip6 != b.ip6, "duplicate virtual IP");

    // A 先注册，发往 B 的首包触发发现。仅在冷启动期间重试。
    std::array<uint8_t, 32> v4{0x45, 0, 0, 32, 0, 0, 0, 0, 64, 253};
    std::memcpy(v4.data() + 12, a.ip.data(), 4);
    std::memcpy(v4.data() + 16, b.ip.data(), 4);
    uint32_t sum = 0;
    for (size_t i = 0; i < 20; i += 2) sum += (v4[i] << 8) | v4[i + 1];
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    v4[10] = uint8_t(~sum >> 8);
    v4[11] = uint8_t(~sum);
    v4.back() = 0x81;
    for (int i = 0; i < 60; ++i) {
        a.send_packet(v4);
        if (b.ready(50)) break;
    }
    decltype(v4) got4{};
    b.receive(got4);
    check(got4 == v4, "IPv4 payload changed");
    for (const auto* edge : {&a, &b}) {
        auto status = edge->status();
        check(status.find("tun_queues=1") != std::string::npos, "single-queue fallback");
        check(status.find("session=established") != std::string::npos, "no session");
        bool direct = status.find("path=direct") != std::string::npos;
        check(direct == !relay, "wrong path");
    }

    // 会话稳定后反向单发一包，核对带载荷的真实转发次数，避免握手包造成误判。
    auto before = relay_count(sn);
    std::array<uint8_t, 1200> v6{0x60, 0, 0, 0, 0x04, 0x88, 253, 64};
    std::memcpy(v6.data() + 8, b.ip6.data(), 16);
    std::memcpy(v6.data() + 24, a.ip6.data(), 16);
    v6.back() = 0xfe;
    b.send_packet(v6);
    decltype(v6) got6{};
    a.receive(got6);
    check(got6 == v6, "IPv6 payload changed");
    auto after = relay_count(sn);
    check(relay ? after > before : after == before, "wrong DATA relay count");
}
} // namespace

int main() {
    char dir[] = "/tmp/peervpn-test-XXXXXX";
    if (!mkdtemp(dir)) return 1;
    int rc = 0;
    try {
        scenario(dir, false);
        scenario(dir, true);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "test_tunnel: %s\n", e.what());
        rc = 1;
    }
    std::filesystem::remove_all(dir);
    return rc;
}
