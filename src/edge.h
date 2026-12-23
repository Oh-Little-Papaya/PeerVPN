#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <vector>

#include "batch.h"
#include "config.h"
#include "network_rules.h"
#include "crypto.h"
#include "log.h"
#include "peer.h"
#include "proto.h"
#include "routing.h"
#include "status.h"
#include "transport.h"

namespace pvpn {

struct IpPacket;

// 单线程事件循环拥有所有会话和路由。按事件来源与职责拆分实现文件。
class Edge {
public:
    explicit Edge(const Config& cfg);
    int run();

private:
    using TimePoint = std::chrono::steady_clock::time_point;
    static constexpr uint32_t kSelfFwmark = 0x70;  // VPN 自身流量查主表，避免回环
    static constexpr auto kRouteExpire = std::chrono::seconds(60);
    static constexpr auto kPoisonHold = std::chrono::seconds(30);
    static uint64_t timestamp_ms();

    void configure();
    void start();
    void shutdown() noexcept;
    void rekey_sessions();
    void send_handshake_init(Peer& peer, bool rekey);
    Peer* resolve_destination(const IpPacket& ip);
    bool acl_allows(const IpPacket& ip, uint32_t peer_vip);
    bool allow_delivery(const IpPacket& ip);
    void on_tun(int fd);
    void drain_data();
    void deliver_data(size_t i);
    void on_udp();
    void on_punch_tick();  // 200ms 打洞/保活 tick
    void on_route_tick();  // 1s 路由维护 tick（过期/级联删除/通告/出口选择/探测）
    void send_register();
    void handle_register_ack(const Header& h, const uint8_t* payload, size_t len,
                             const sockaddr_storage& from);
    // 校验 supernode 控制消息——来源是配置的 SN 地址、TOFU 公钥一致（首次信任并
    // 持久化）、签名 + 时间戳合法。通过返回 true。
    bool check_sn_auth(const Header& h, const char* domain, uint8_t msg_type,
                       const Ed25519Pk& sn_pk, const uint8_t* payload, size_t len,
                       const sockaddr_storage& from);
    // 学习 peer（REGISTER_ACK 只入表；PEER_INFO 推送另由调用方触发打洞）。
    // 返回表内条目；是自己是 nullptr。
    Peer* learn_peer(const PeerInfo& p);
    // 本地发出的报文按优先级选路发往 peer；is_data=true 时 Punching 状态下丢弃（返回 false）
    bool route_send(Peer& peer, const uint8_t* data, size_t len, bool is_data);
    // 经某个一跳 peer 转发：Direct 直发，否则经 supernode 转给它
    void send_via_peer(Peer& next, const uint8_t* data, size_t len, bool borrow = false);
    // 转发 dst 不是本节点的包（ttl-1，payload 不动）
    void forward_packet(uint8_t* buf, size_t n, const Header& h);
    // 路由通告
    void advertise_routes();
    void handle_route_update(const Header& h, const uint8_t* payload, size_t len,
                             const sockaddr_storage& from);
    // 路由/可达性失效 => 持有不可达通告（hops=kMaxHops）传播窗口，触发更新
    void poison_route(const NodeId& dest);
    // 周期性检查本机接口地址集变化（漫游），变化则立即重注册 + 对 Direct peer 重打洞
    void check_roaming();
    // 出口节点
    void setup_exit_node();    // --exit-node：ip_forward + MASQUERADE
    std::string pool_cidr(bool v6) const;
    void setup_exit_client();  // --use-exit：策略路由
    void select_exit();        // 自动出口选择
    // 子网路由
    void setup_subnet_router();  // --route：ip_forward + 宣告网段的 SNAT（--route-snat）
    // 目的地址是否落在本机宣告的网段内（子网路由器据此放行转发）
    bool local_subnet_covers_v4(uint32_t ip) const;
    bool local_subnet_covers_v6(const std::array<uint8_t, 16>& ip) const;
    // 重算各网段的最优 origin（安装/撤销对应的内核路由，冲突告警）；路由变化后调用
    void refresh_subnet_routes();
    void remove_subnet_route(const SubnetKey& sk);    // 撤销内核路由 + 清理登记
    // 宣告网段与本机接口网段重叠检测（重叠时不装内核路由，避免抢走本地直连路由）
    bool subnet_overlaps_local(const SubnetKey& sk) const;
    // 出口和子网共享 ECHO 探测，每个目标保留最近一次请求。
    void send_echo_probes();   // 向候选出口发 ECHO 测 RTT
    void handle_echo(const Header& h, const uint8_t* payload, size_t len);
    void handle_echo_reply(const Header& h, const uint8_t* payload, size_t len);
    void subnet_origin_dead(const NodeId& origin);  // 判死：删全部宣告 + 毒化传播
    // 出口连通性自测 tick（探测失败停止宣告，恢复重新宣告）
    void exit_probe_tick();
    // 是否有通往 id 的路径（Direct/Relayed peer 或多跳路由——数据面口径，中继兜底；
    // 注意路由平面通告只用 Direct 链路，见 peer.h routing_plane_peer）
    bool has_path_to(const NodeId& id) const;
    // 子网路由的更严路径判定——Relayed（经中继"可达"）不算：子网转发流量本不应
    // 占用中继带宽，且 Relayed 链路不进路由平面（批次 9 起整个路由平面都是 Direct 限定，
    // 见 peer.h routing_plane_peer）。只认 Direct peer 或多跳路由
    bool has_real_path_to(const NodeId& id) const;
    // 按需查询 vip 对应的 peer（每 vip 限速 2s）
    void query_peer(uint32_t vip);
    void handle_peer_info(const Header& h, const uint8_t* payload, size_t len,
                          const sockaddr_storage& from);
    // 发送攒批队列刷出：一个事件/定时器处理周期结束时调用；
    // 失败包计数告警（UDP 尽力而为，不重传）
    void flush_udp_tx();
    // 状态查询快照（StatusServer 每次客户端连接时调用；纯文本 kv 行）
    std::string build_status() const;
    // 打洞
    void start_punch(Peer& peer);
    void send_punch(Peer& peer);
    void handle_punch(const Header& h, const sockaddr_storage& from);
    // 端口预测喷扫——向对端观察 IP 的一批预测端口发 PUNCH（源端口固定）
    void send_spray(Peer& peer);
    // 真·对称 NAT 多 socket 生日悖论喷扫（普通打洞 + 单 socket 喷扫超时未通后
    // 自动升级，--no-symmetric-spray 关闭）。开 kSymSockets 个临时 UDP socket 同时向对端
    // 观察地址发 PUNCH（各占一个 NAT 映射端口，作为对端喷扫的命中目标）；任一临时 socket
    // 收到对端合法包即命中——该 socket 保留为该 peer 的专用通道（对称 NAT 的映射绑定在
    // socket 上，主 socket 换目的会换端口，所以必须继续用命中 socket 与该 peer 收发），
    // 其余临时 socket 立即关闭。窗口 kSymSprayWindow 内未命中则全部关闭、回退中继。
    // 开临时 socket 并立即首轮 PUNCH；一个都没开成（fd 耗尽等）返回 false（调用方回退中继）
    bool sym_spray_begin(Peer& peer);
    void sym_spray_punch(Peer& peer);    // 各未命中临时 socket 向对端观察地址发一轮 PUNCH
    void on_sym_udp(int fd);             // 临时/专用 socket 收包（命中识别 + 共用报文分发）
    // 命中认领：保留 fd 为专用通道，立即从它回 PUNCH（绕过节流，让对端在窗口关闭前确认
    // 反向通道），关闭该 peer 其余临时 socket
    void sym_adopt(int fd, Peer& peer, const sockaddr_storage& from);
    // 关闭该 peer 的全部多 socket 喷扫 socket（except_fd 除外，-1 表示全关）
    void close_sym_sockets(const NodeId& id, int except_fd);
    void close_peer_socket(Peer& peer);  // 关闭已认领的专用 socket（直连失效时）
    // 向 peer 当前锁定地址发包：有专用 socket（ded_fd）时必须经它直发（NAT 映射绑在该
    // socket 上），否则入主 socket 攒批队列
    void peer_xmit(Peer& peer, const uint8_t* data, size_t len, bool borrow = false);
    // on_udp/on_sym_udp 共用的单报文分发（解码头 + 按类型处理/转发）
    void handle_udp_packet(uint8_t* buf, size_t n, const sockaddr_storage& from);
    // 枚举本机局域网候选地址（v4 + v6 全球地址；排除回环/链路本地/本 VPN TUN 网卡），注册时上报
    std::vector<AddrCand> enum_local_addrs();
    // 当前使用的 supernode（最近有响应的；中继/查询目标）
    const sockaddr_storage& sn_addr() const { return sn_addrs_[sn_cur_]; }
    bool is_sn_addr(const sockaddr_storage& a) const;
    // 来自 peer 真实地址（非中继、非其他 peer 转发）的合法包 => 确认直连可用
    void note_peer_packet(Peer& peer, const sockaddr_storage& from);
    // 向未建立会话的 peer 发起握手（1s 内不重复发起）
    void maybe_initiate_handshake(Peer& peer);
    void handle_handshake_init(const Header& h, const uint8_t* payload, size_t len,
                               const sockaddr_storage& from);
    void handle_handshake_resp(const Header& h, const uint8_t* payload, size_t len,
                               const sockaddr_storage& from);
    void handle_data(const Header& h, std::span<uint8_t> packet, const sockaddr_storage& from);

    Config cfg_;
    Identity identity_{};
    std::vector<int> tun_fds_;
    std::unique_ptr<CryptoBatch> batch_;
    struct PacketContext {
        Peer* peer;
        ReplayWindow* window;
        const sockaddr_storage* from;
    };
    std::array<PacketContext, kUdpBatchMax> contexts_;
    size_t pending_rx_ = 0;
    int udp_fd_ = -1;
    EventLoop loop_;
    UdpBatchBuf udp_rx_;   // UDP 批量收包缓冲（含 GRO 拆包视图）
    UdpSendQueue udp_tx_;  // UDP 发送攒批队列（处理周期结束 flush_udp_tx 一次刷出）
    PeerTable peers_;
    RouteTable routes_;
    bool routes_dirty_ = false;                        // 有路由变化待通告
    uint64_t route_ts_ = 0;                            // 本端通告时间戳（墙钟毫秒，单调递增，改进 9）
    std::map<NodeId, uint64_t> route_ts_accepted_;     // 各通告者最近接受的时间戳（毫秒）
    // 失效目的 -> 不可达通告持有截止时间（触发更新：窗口内随通告以 hops=kMaxHops 传播）
    std::map<NodeId, TimePoint> poisoned_routes_;
    TimePoint last_advertise_{};
    // 上次枚举到的本机接口地址集快照（漫游检测基线）
    std::vector<AddrCand> last_local_addrs_;
    // 多 supernode（M7）：向全部注册，中继/查询用最近有响应的一个
    std::vector<sockaddr_storage> sn_addrs_;
    std::vector<TimePoint> sn_ack_;
    size_t sn_cur_ = 0;
    uint32_t my_vip_ = 0;        // 主机字节序；0 表示尚未分配
    bool vip_configured_ = false;
    // v6 虚拟网段（supernode --pool-v6 经 POOL_CIDR6 下发）。
    // v6 虚拟地址 = 池前缀 | v4 虚拟 IP 低 32 位（确定性派生）；未下发时纯 v4 行为不变
    bool pool6_set_ = false;
    std::array<uint8_t, 16> pool6_net_{};   // 已掩码（网络序）
    int pool6_prefix_len_ = 0;
    std::array<uint8_t, 16> my_vip6_{};     // 本节点 v6 虚拟地址（pool6_set_ 时有效）
    bool in_pool6(const std::array<uint8_t, 16>& ip) const {
        return pool6_set_ && ip6_in_pool(ip, pool6_net_, pool6_prefix_len_);
    }
    // VPN 网段以 supernode 在 REGISTER_ACK 下发的地址池为准（POOL_CIDR TLV）；
    // 旧 supernode 未下发时回退与 vip 同段的 /24（默认 10.0.0.0/24 兼容）
    uint32_t pool_net_ = 0;              // 网段地址（主机序，已掩码），0 = 未学习到
    uint32_t pool_mask_ = 0xffffff00u;   // 网段掩码（主机序）
    int pool_prefix_ = 24;               // 网段前缀长度
    // 多 SN：其余 SN 下发的地址段（各自预划分不重叠）。段外 peer 的 vip 不在本段
    // connected 路由里，须显式加 TUN 路由，否则内核把包丢给默认路由而不进隧道
    struct VpnNet {
        uint32_t net;   // 主机序，已掩码
        int prefix;
    };
    std::vector<VpnNet> extra_vpn_nets_;
    // 网段是否已被主网段或附加段覆盖
    bool covers_vpn_net(uint32_t net, int prefix) const;
    // 学习其他 SN 的地址段：加 TUN 路由（exit 节点顺带补 MASQUERADE），幂等
    void learn_vpn_net(uint32_t net, int prefix, const sockaddr_storage& from);
    // peer 的 vip 不在任何已知 VPN 网段（来自本节点未注册的 SN 段）时补 /32 TUN 路由，幂等
    void ensure_peer_route(uint32_t vip);
    std::set<uint32_t> peer_vip_routes_;  // 已补 /32 路由的段外 peer vip
    // 目的 IP 是否在本 VPN 网段内（主机序；主网段 + 全部附加段）
    bool in_vpn_net(uint32_t ip) const;
    std::map<uint32_t, TimePoint> last_query_;  // vip 查询限速
    std::optional<TofuStore> tofu_;                    // supernode 公钥 TOFU+ 指纹预置
    SeenSigCache seen_sigs_;  // supernode 控制消息签名查重（窗口内重放直接拒）
    LogThrottle echo_auth_throttle_;  // ECHO 认证失败日志限速
    TimePoint started_{};  // 启动时间（注册无应答告警用）
    TimePoint last_noack_log_{};  // 注册无应答告警限速

    // M6 出口
    struct ExitCand {
        // 按通告者分别记录到该出口的路径（有效跳数取最小，不再 last-writer-wins）
        ExitPathBook paths;
        float rtt_ms = 0;
        bool rtt_valid = false;
    };
    std::map<NodeId, ExitCand> exit_cands_;  // 候选出口（key = 出口节点 id / origin）
    // 出口撤回（origin -> 不可达宣告持有截止时间），触发更新传播窗口
    std::map<NodeId, TimePoint> poisoned_exits_;
    // ECHO 判死出口的防复活墓碑（批次 6）：origin -> 持有截止时间。
    // 判死后邻居的距离矢量通告在其路由过期（对端 keepalive 15s 超时 + 级联删除）前仍携带该死出口，
    // 不挡会让死候选立刻被重新学到——"当前出口仍在候选且有路径则不切"的滞后检查会把
    // 节点粘回死出口整一轮探测周期（m7_failover 恢复时间 21s~41s 抖动的根因）。
    // 持有期取 kRouteExpire（60s），覆盖邻居路由过期
    std::map<NodeId, TimePoint> echo_dead_exits_;
    NodeId exit_selected_{};                 // 全零 = 未选
    uint32_t exit_via_vip_ = 0;              // --exit-via 解析结果（主机序），0 = 无
    // 出口连通性自测（TCP connect 到 --exit-probe:53，非阻塞，1s tick 驱动）
    uint32_t exit_probe_ip_ = 0;             // --exit-probe 解析结果（主机序）
    bool exit_self_ok_ = false;              // 最近自测结果（false = 不宣告出口/主动撤回）
    int exit_probe_fd_ = -1;                 // 进行中的探测 socket（-1 = 空闲）
    TimePoint exit_probe_started_{};
    TimePoint last_exit_probe_{};
    int exit_probe_fails_ = 0;               // 连续失败次数
    TimePoint last_noexit_log_{};
    uint64_t echo_cookie_ = 0;
    struct Probe {
        uint64_t cookie = 0;
        TimePoint sent{};
        int missed = 0;
    };
    std::map<NodeId, Probe> probes_;
    TimePoint last_echo_{};
    std::set<std::pair<uint32_t, uint32_t>> exit_fwd_seen_;  // 出口/子网转发日志去重
    LogThrottle fwd_log_throttle_;                           // 转发日志限速（M7）

    LogThrottle acl_throttle_;  // ACL 拒绝日志限速

    // 子网路由
    std::vector<SubnetKey> local_subnets_;   // --route 解析结果（启动时校验，已掩码）
    SubnetRouteTable subnet_routes_;          // 学到的网段路由（网段 -> origin -> 各通告者记录）
    // 网段撤回持有窗口（(网段, origin) -> 不可达通告持有截止时间），触发更新传播用
    std::map<std::pair<SubnetKey, NodeId>, TimePoint>
        poisoned_subnets_;
    struct SubnetHash {
        size_t operator()(const SubnetKey& sk) const noexcept {
            return NodeHash{}(sk.net) ^ (size_t(sk.prefix) << 1) ^ sk.is_v6;
        }
    };
    std::unordered_map<SubnetKey, NodeId, SubnetHash> subnet_best_;   // 各网段当前生效的最优 origin（全零行不出现）
    std::set<SubnetKey> subnet_conflict_logged_;  // 多 origin 冲突已告警的网段（去重）

    // 状态查询 IPC（unix socket，默认 <data-dir>/peervpn.sock）+ 收发计数
    StatusServer status_;
    uint64_t st_udp_rx_pkts_ = 0, st_udp_rx_bytes_ = 0;  // UDP 收包计数
    uint64_t st_udp_tx_pkts_ = 0, st_udp_tx_bytes_ = 0;  // UDP 发包计数
    uint64_t st_tun_rx_pkts_ = 0, st_tun_tx_pkts_ = 0;   // TUN 读/写包计数
    // 多 socket 生日悖论喷扫的临时/专用 socket（fd -> 归属 peer 与认领状态）。
    // 命中认领后仍留在表内（作为该 peer 的长期专用通道），直连失效/停机时关闭
    struct SymSock {
        NodeId peer;
        bool adopted = false;
    };
    std::map<int, SymSock> sym_socks_;
    UdpBatchBuf sym_rx_;  // 临时/专用 socket 批量收包缓冲（单线程内逐 fd 顺序复用）
    // 多 socket 窗口耗尽后的关闭宽限（peer -> 到期时间）：宽限内临时 socket 只收不发，
    // 迟到命中/反向确认仍可认领打通；到期关闭（已认领的专用 socket 不受影响）
    std::map<NodeId, TimePoint> sym_close_after_;
    NetworkRules rules_;
};

} // namespace pvpn
