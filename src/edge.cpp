#include "edge.h"

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <unistd.h>
#include "tun.h"

namespace pvpn {

namespace {
constexpr auto kRegisterInterval = std::chrono::milliseconds(10000);
constexpr auto kPunchTick = std::chrono::milliseconds(200);  // 打洞/保活 tick 周期
constexpr auto kMaintenanceTick = std::chrono::seconds(1);          // 路由维护 tick 周期
constexpr auto kRoamingCheck = std::chrono::seconds(5);
} // namespace

Edge::Edge(const Config& cfg) : cfg_(cfg) {}

// 发送攒批队列刷出：一个事件/定时器处理周期结束时调用
void Edge::flush_udp_tx() {
    if (udp_tx_.empty()) return;
    size_t n = udp_tx_.size();
    size_t bytes = udp_tx_.pending_bytes();
    size_t failed = udp_tx_.flush();
    // 统计：失败批被整批丢弃，字节数无法精确到包，只在全部成功时计字节
    st_udp_tx_pkts_ += n - failed;
    if (failed == 0) st_udp_tx_bytes_ += bytes;
    if (failed > 0)
        log(LogLevel::Warn, "udp send: %zu packet(s) dropped (socket send buffer full?)", failed);
}

void Edge::on_udp() {
    // 一次 recvmmsg 最多取 kUdpBatchMax 条内核消息，GRO 拆包后按小批次处理。
    // 若队列仍有数据，水平触发的 epoll 会再次唤醒。
    size_t pkts = udp_rx_.recv(udp_fd_);
    st_udp_rx_pkts_ += pkts;  // 统计
    for (size_t i = 0; i < pkts; i++) {
        st_udp_rx_bytes_ += udp_rx_.len(i);
        handle_udp_packet(udp_rx_.data(i), udp_rx_.len(i), udp_rx_.from(i));
    }
    drain_data();
    flush_udp_tx();  // 本批收包产生的全部发送一次刷出
}

// 单报文分发（on_udp 主 socket / on_sym_udp 临时与专用 socket 共用，改进 25）
void Edge::handle_udp_packet(uint8_t* buf, size_t n, const sockaddr_storage& from) {
    Header h;
    if (!decode_header(buf, n, h)) return;
    if (h.type == kMsgData && h.dst == identity_.id) {
        handle_data(h, {buf, n}, from);
        return;
    }
    // 控制消息可能更新路由、地址或轮换密钥。先完成此前的 DATA，禁止跨会话借用。
    drain_data();
    uint8_t* payload = buf + kHeaderLen;
    size_t plen = n - kHeaderLen;

    // dst 不是本节点：转发（M5 多跳）；全零是发给 supernode 的控制消息，edge 不处理
    if (h.dst != identity_.id) {
        NodeId zero{};
        if (h.dst != zero) forward_packet(buf, n, h);
        return;
    }

    if (h.type == kMsgRegisterAck) {
        handle_register_ack(h, payload, plen, from);
    } else if (h.type == kMsgPeerInfo) {
        handle_peer_info(h, payload, plen, from);
    } else if (h.type == kMsgRouteUpdate) {
        handle_route_update(h, payload, plen, from);
    } else if (h.type == kMsgEcho) {
        handle_echo(h, payload, plen);
    } else if (h.type == kMsgEchoReply) {
        handle_echo_reply(h, payload, plen);
    } else if (h.type == kMsgHandshakeInit) {
        handle_handshake_init(h, payload, plen, from);
    } else if (h.type == kMsgHandshakeResp) {
        handle_handshake_resp(h, payload, plen, from);
    } else if (h.type == kMsgPunch) {
        handle_punch(h, from);
    }
    // 其余类型不认识，忽略
}

uint64_t Edge::timestamp_ms() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count());
}

int Edge::run() {
    try {
        start();
        loop_.run();
    } catch (...) {
        shutdown();
        throw;
    }
    shutdown();
    return 0;
}

void Edge::configure() {
    identity_ = load_or_create_identity(cfg_.data_dir);
    // 多 supernode（M7）：可配多个，向全部注册（地址支持 v4/v6，改进 16）
    for (const auto& s : cfg_.supernodes) {
        sockaddr_storage a{};
        if (!parse_addr(s, a)) throw std::invalid_argument("invalid --supernode addr: " + s);
        sn_addrs_.push_back(a);
    }
    if (sn_addrs_.empty()) throw std::invalid_argument("edge requires --supernode");
    sn_ack_.assign(sn_addrs_.size(), std::chrono::steady_clock::time_point{});
    tofu_.emplace(cfg_.data_dir);  // supernode 公钥 TOFU 存储
    // 预置 supernode 公钥指纹（--sn-fingerprint <addr>=<64hex>）。addr 必须与某个
    // --supernode 相同（按解析后的地址比较，等价写法不影响匹配）；配了指纹的 SN 不走
    // TOFU 首信——其 ACK 携带的公钥必须匹配指纹，否则拒绝信任并告警（见 check_sn_auth）
    for (const auto& f : cfg_.sn_fingerprints) {
        auto eq = f.rfind('=');
        sockaddr_storage fa{};
        Ed25519Pk fpk{};
        if (eq == std::string::npos || !parse_addr(f.substr(0, eq), fa) ||
            !pubkey_from_hex(f.substr(eq + 1), fpk))
            throw std::invalid_argument("invalid --sn-fingerprint (expect <addr>=<64hex>): " + f);
        bool matched = false;
        for (const auto& sn : sn_addrs_) {
            if (addr_equal(sn, fa)) {
                tofu_->pin(addr_to_string(sn), fpk);
                matched = true;
            }
        }
        if (!matched)
            throw std::invalid_argument("--sn-fingerprint matches no --supernode addr: " + f);
    }
    started_ = std::chrono::steady_clock::now();
    if (!cfg_.exit_via.empty() && !ip_from_string(cfg_.exit_via, exit_via_vip_))
        throw std::invalid_argument("invalid --exit-via vip: " + cfg_.exit_via);
    if (!ip_from_string(cfg_.exit_probe, exit_probe_ip_))
        throw std::invalid_argument("invalid --exit-probe ip: " + cfg_.exit_probe);
    // --route 宣告的内网网段（cidr 解析 + 前缀校验，启动期快速报错）
    for (const auto& s : cfg_.routes) {
        SubnetKey sk;
        if (!cidr_from_string(s, sk.is_v6, sk.net, sk.prefix))
            throw std::invalid_argument("invalid --route cidr (expect <ip>/<prefix>): " + s);
        if (sk.prefix == 0)
            throw std::invalid_argument("--route /0 is meaningless (use --exit-node): " + s);
        bool dup = false;
        for (const auto& e : local_subnets_)
            if (e == sk) dup = true;
        if (!dup) local_subnets_.push_back(sk);
    }
    if (cfg_.acl.configured)
        log(LogLevel::Info, "acl: %zu allow rule(s), default %s", cfg_.acl.rules.size(),
            cfg_.acl.default_accept ? "accept" : "deny");
}

void Edge::start() {
    configure();
    batch_ = std::make_unique<CryptoBatch>(cfg_.workers);
    tun_fds_.reserve(batch_->workers());
    // 带 %d 的动态名称不能保证每次打开的是同一块网卡。
    if (batch_->workers() > 1 && !cfg_.tun_name.empty() &&
        cfg_.tun_name.find('%') == std::string::npos) {
        try {
            for (unsigned i = 0; i < batch_->workers(); ++i)
                tun_fds_.push_back(tun_open(cfg_.tun_name, true));
        } catch (const std::runtime_error& e) {
            for (int fd : tun_fds_) close(fd);
            tun_fds_.clear();
            log(LogLevel::Warn, "multi-queue TUN unavailable (%s), retrying single queue", e.what());
        }
    }
    if (tun_fds_.empty()) tun_fds_.push_back(tun_open(cfg_.tun_name));
    log(LogLevel::Info, "workers=%u tun_queues=%zu", batch_->workers(), tun_fds_.size());
    // edge 的 UDP 端口无需固定：supernode 按 REGISTER 来源地址记录并下发给其他 peer
    udp_fd_ = udp_socket_bind(make_addr(0, 0));
    udp_rx_.enable_gro(udp_fd_);
    udp_tx_ = UdpSendQueue(udp_fd_);
    // 与 use-exit 策略路由配套：自身 UDP 打 SO_MARK 留在主表，防回环进隧道
    int mark = static_cast<int>(kSelfFwmark);
    if (setsockopt(udp_fd_, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0)
        log(LogLevel::Warn, "SO_MARK failed: %s（--use-exit 时自身流量会回环进隧道）",
            std::strerror(errno));

    std::string sns;
    for (const auto& a : sn_addrs_) sns += (sns.empty() ? "" : ",") + addr_to_string(a);
    log(LogLevel::Info, "edge %sstarting: node_id=%s tun=%s supernodes=%s%s%s%s",
        cfg_.name.empty() ? "" : ("'" + cfg_.name + "' ").c_str(),
        node_id_hex(identity_.id).c_str(), cfg_.tun_name.c_str(), sns.c_str(),
        cfg_.relay_only ? " relay-only" : "", cfg_.psk.has_value() ? " psk" : "",
        cfg_.symmetric_spray ? "" : " no-sym-spray");

    for (int fd : tun_fds_) loop_.add_fd(fd, [this, fd] { on_tun(fd); });
    loop_.add_fd(udp_fd_, [this] { on_udp(); });
    // 定时器处理周期内产生的发送同样攒批，周期结束统一刷出
    loop_.add_timer(kRegisterInterval, [this] { send_register(); flush_udp_tx(); });
    loop_.add_timer(kPunchTick, [this] { on_punch_tick(); flush_udp_tx(); });
    loop_.add_timer(kMaintenanceTick, [this] {
        rekey_sessions();
        on_route_tick();
        flush_udp_tx();
    });
    loop_.add_timer(kRoamingCheck, [this] { check_roaming(); flush_udp_tx(); });  // 漫游主动检测
    // 状态查询 IPC。默认 <data-dir>/peervpn.sock，--status-socket 覆盖，"off" 关闭；
    // 启动失败（如目录不可写）只告警不影响主流程
    {
        std::string sock = cfg_.status_socket.empty() ? cfg_.data_dir + "/peervpn.sock"
                                                      : cfg_.status_socket;
        if (sock != "off") {
            try {
                status_.start(sock, [this] { return build_status(); }, loop_);
                log(LogLevel::Info, "status socket: %s", sock.c_str());
            } catch (const std::exception& e) {
                log(LogLevel::Warn, "status socket disabled: %s", e.what());
            }
        }
    }
    last_local_addrs_ = enum_local_addrs();  // 漫游检测基线快照
    send_register();  // 首次立即注册
    flush_udp_tx();
}

void Edge::shutdown() noexcept {
    log(LogLevel::Info, "shutting down");
    status_.stop();
    rules_.clear();
    if (exit_probe_fd_ >= 0) close(exit_probe_fd_);
    for (auto& [fd, s] : sym_socks_) {  // 临时/专用 socket 全部关闭
        (void)s;
        close(fd);
    }
    sym_socks_.clear();
    batch_.reset();
    for (int fd : tun_fds_) close(fd);
    tun_fds_.clear();
    if (udp_fd_ >= 0) close(udp_fd_);
}

} // namespace pvpn
