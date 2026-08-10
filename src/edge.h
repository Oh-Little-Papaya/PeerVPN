#pragma once

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <vector>

#include "config.h"
#include "acl.h"
#include "crypto.h"
#include "log.h"
#include "peer.h"
#include "proto.h"
#include "routing.h"
#include "status.h"
#include "transport.h"

namespace pvpn {

// M6 edge：M5（多跳路由）基础上增加出口节点。
// - --exit-node：开 ip_forward + MASQUERADE（fork/exec iptables），ROUTE_UPDATE 宣告出口条目；
//   解密出的非 VPN 网段 IP 包写 TUN 交内核转发，回包反向。
// - --use-exit：策略路由（表 100 默认进 TUN，peervpn 自身 UDP 打 SO_MARK 走主表防回环）；
//   出口自动选择：跳数最少优先，同跳数比 ECHO RTT，当前出口不失联不切换；--exit-via 手动覆盖。
// 改进 23 子网路由（subnet router）：
// - --route <cidr>：ROUTE_UPDATE 宣告"经我可访问该网段"（跳数 0，签名传播，随距离矢量扩散）；
//   开 ip_forward；--route-snat（默认开）对"VPN 网段 -> 宣告网段"的流量做 MASQUERADE，
//   内网主机免配回程路由。解密出的目的落在本机宣告网段的包写 TUN 交内核转发到内网。
// - 使用侧零配置：学到网段路由的节点自动把该网段导入 TUN——独立路由表 101
//   （priority 250 规则先于主表查阅；peervpn 自身 UDP 打 SO_MARK 0x70 经 priority 150
//   规则永远走主表，防止打洞/注册包被网段路由劫回 TUN 形成环路）；网段撤销/全 origin
//   失联时删路由。规则与路由在添加成功时登记撤销命令，优雅停机清理（改进 18 同机制）。
//   on_tun 按最长前缀匹配网段路由簿取最优 origin（跳数最小、并列 node_id 小者）作为
//   DATA 目的节点——之后复用既有选路（Direct > 多跳 > 中继），多跳子网路由天然成立。
//   网段与本机接口网段重叠时不安装内核路由（告警），避免抢走本地直连路由。
class Edge {
public:
    explicit Edge(const Config& cfg);
    int run();

private:
    int run_inner();  // run() 的主体（异常时由 run() 统一清理后重抛，改进 18）
    void on_tun();
    void on_udp();
    void on_punch_tick();  // 200ms 打洞/保活 tick
    void on_route_tick();  // 1s 路由维护 tick（过期/级联删除/通告/出口选择/探测）
    void send_register();
    void handle_register_ack(const Header& h, const uint8_t* payload, size_t len,
                             const sockaddr_storage& from);
    // 改进 3：校验 supernode 控制消息——来源是配置的 SN 地址、TOFU 公钥一致（首次信任并
    // 持久化）、签名 + 时间戳合法。通过返回 true。
    bool check_sn_auth(const Header& h, const char* domain, uint8_t msg_type,
                       const Ed25519Pk& sn_pk, const uint8_t* payload, size_t len,
                       const sockaddr_storage& from);
    // 学习 peer（REGISTER_ACK 只入表；PEER_INFO 推送另由调用方触发打洞）。
    // 返回表内条目；是自己是 nullptr。
    Peer* learn_peer(const PeerInfo& p);
    // 本地发出的报文按优先级选路发往 dst；is_data=true 时 Punching 状态下丢弃（返回 false）
    bool route_send(const NodeId& dst, const uint8_t* data, size_t len, bool is_data);
    // 经某个一跳 peer 转发：Direct 直发，否则经 supernode 转给它
    void send_via_peer(Peer& next, const uint8_t* data, size_t len);
    // 转发 dst 不是本节点的包（ttl-1，payload 不动）
    void forward_packet(uint8_t* buf, size_t n, const Header& h);
    // 路由通告
    void advertise_routes();
    void handle_route_update(const Header& h, const uint8_t* payload, size_t len,
                             const sockaddr_storage& from);
    // 改进 8：路由/可达性失效 => 持有不可达通告（hops=kMaxHops）传播窗口，触发更新
    void poison_route(const NodeId& dest);
    // 改进 7：周期性检查本机接口地址集变化（漫游），变化则立即重注册 + 对 Direct peer 重打洞
    void check_roaming();
    // 出口节点
    void setup_exit_node();    // --exit-node：ip_forward + MASQUERADE
    // 对指定网段确保 POSTROUTING MASQUERADE 规则存在；返回是否成功
    bool ensure_masquerade(uint32_t net, int prefix);
    // 改进 16：v6 池网段的 NAT66（ip6tables MASQUERADE），best effort；返回是否成功
    bool ensure_masquerade6();
    void setup_exit_client();  // --use-exit：策略路由
    void select_exit();        // 自动出口选择
    // 改进 23 子网路由
    void setup_subnet_router();  // --route：ip_forward + 宣告网段的 SNAT（--route-snat）
    // 对"VPN 网段 -> 宣告网段"的流量确保 MASQUERADE 规则存在（免配内网回程路由）；幂等
    bool ensure_subnet_masquerade(const SubnetKey& sk);
    // 目的地址是否落在本机宣告的网段内（子网路由器据此放行转发）
    bool local_subnet_covers_v4(uint32_t ip) const;
    bool local_subnet_covers_v6(const std::array<uint8_t, 16>& ip) const;
    // 重算各网段的最优 origin（安装/撤销对应的内核路由，冲突告警）；路由变化后调用
    void refresh_subnet_routes();
    // 网段路由的策略规则（fwmark 0x70 -> 主表防自身流量回环 + 查阅表 101），幂等
    void ensure_subnet_rules(bool v6);
    void install_subnet_route(const SubnetKey& sk);   // ip route replace <cidr> dev tun table 101
    void remove_subnet_route(const SubnetKey& sk);    // 撤销内核路由 + 清理登记
    // 宣告网段与本机接口网段重叠检测（重叠时不装内核路由，避免抢走本地直连路由）
    bool subnet_overlaps_local(const SubnetKey& sk) const;
    // ECHO 出口探测（改进 20 起 E2E 会话密钥 HMAC 认证；无会话的候选先握手、跳数兜底）
    void send_echo_probes();   // 向候选出口发 ECHO 测 RTT
    void handle_echo(const Header& h, const uint8_t* payload, size_t len);
    void handle_echo_reply(const Header& h, const uint8_t* payload, size_t len);
    // 改进 23：网段 origin 存活探测（复用 ECHO/HMAC 机制）。死 origin 必须主动判死删除——
    // 否则 peer 状态 Relayed 的幻影可达会让死 origin 的网段宣告在节点间互相刷新、永不消失
    void send_subnet_probes();          // 向全部已知网段 origin 发 ECHO（无会话先握手）
    void subnet_origin_dead(const NodeId& origin);  // 判死：删全部宣告 + 毒化传播
    // 改进 10：出口连通性自测 tick（探测失败停止宣告，恢复重新宣告）
    void exit_probe_tick();
    // 是否有通往 id 的路径（Direct/Relayed peer 或多跳路由——数据面口径，中继兜底；
    // 注意路由平面通告只用 Direct 链路，见 peer.h routing_plane_peer）
    bool has_path_to(const NodeId& id) const;
    // 改进 23：子网路由的更严路径判定——Relayed（经中继"可达"）不算：子网转发流量本不应
    // 占用中继带宽，且 Relayed 链路不进路由平面（批次 9 起整个路由平面都是 Direct 限定，
    // 见 peer.h routing_plane_peer）。只认 Direct peer 或多跳路由
    bool has_real_path_to(const NodeId& id) const;
    // 按需查询 vip 对应的 peer（每 vip 限速 2s）
    void query_peer(uint32_t vip);
    void handle_peer_info(const Header& h, const uint8_t* payload, size_t len,
                          const sockaddr_storage& from);
    // 发送攒批队列刷出（改进 15）：一个事件/定时器处理周期结束时调用；
    // 失败包计数告警（UDP 尽力而为，不重传）
    void flush_udp_tx();
    // 改进 17：状态查询快照（StatusServer 每次客户端连接时调用；纯文本 kv 行）
    std::string build_status() const;
    // 改进 18：优雅停机——逆序执行已登记的清理命令（撤销策略路由/MASQUERADE 等系统配置）
    void run_cleanup() noexcept;
    // 打洞
    void start_punch(Peer& peer);
    void send_punch(Peer& peer);
    void handle_punch(const Header& h, const sockaddr_storage& from);
    // 改进 5：端口预测喷扫——向对端观察 IP 的一批预测端口发 PUNCH（源端口固定）
    void send_spray(Peer& peer);
    // 改进 25：真·对称 NAT 多 socket 生日悖论喷扫（普通打洞 + 单 socket 喷扫超时未通后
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
    void peer_xmit(Peer& peer, const uint8_t* data, size_t len);
    // on_udp/on_sym_udp 共用的单报文分发（解码头 + 按类型处理/转发）
    void handle_udp_packet(uint8_t* buf, size_t n, const sockaddr_storage& from);
    // 改进 6/16：枚举本机局域网候选地址（v4 + v6 全球地址；排除回环/链路本地/本 VPN TUN 网卡），注册时上报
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
    // raw_header 指向报文起始的 34B 外层头部（作为 AAD）
    void handle_data(const Header& h, const uint8_t* raw_header, const uint8_t* payload,
                     size_t len, const sockaddr_storage& from);

    Config cfg_;
    Identity identity_{};
    int tun_fd_ = -1;
    int udp_fd_ = -1;
    EventLoop loop_;
    UdpBatchBuf udp_rx_;   // UDP 批量收包缓冲（改进 15，每 epoll 唤醒最多收 kUdpBatchMax 包）
    UdpSendQueue udp_tx_;  // UDP 发送攒批队列（处理周期结束 flush_udp_tx 一次刷出）
    PeerTable peers_;
    RouteTable routes_;
    bool routes_dirty_ = false;                        // 有路由变化待通告
    uint64_t route_ts_ = 0;                            // 本端通告时间戳（墙钟毫秒，单调递增，改进 9）
    std::map<NodeId, uint64_t> route_ts_accepted_;     // 各通告者最近接受的时间戳（毫秒）
    // 改进 8：失效目的 -> 不可达通告持有截止时间（触发更新：窗口内随通告以 hops=kMaxHops 传播）
    std::map<NodeId, std::chrono::steady_clock::time_point> poisoned_routes_;
    std::chrono::steady_clock::time_point last_advertise_{};
    // 改进 7：上次枚举到的本机接口地址集快照（漫游检测基线）
    std::vector<AddrCand> last_local_addrs_;
    // 多 supernode（M7）：向全部注册，中继/查询用最近有响应的一个
    std::vector<sockaddr_storage> sn_addrs_;
    std::vector<std::chrono::steady_clock::time_point> sn_ack_;
    size_t sn_cur_ = 0;
    uint32_t my_vip_ = 0;        // 主机字节序；0 表示尚未分配
    bool vip_configured_ = false;
    // 改进 16：v6 虚拟网段（supernode --pool-v6 经 POOL_CIDR6 下发）。
    // v6 虚拟地址 = 池前缀 | v4 虚拟 IP 低 32 位（确定性派生）；未下发时纯 v4 行为不变
    bool pool6_set_ = false;
    std::array<uint8_t, 16> pool6_net_{};   // 已掩码（网络序）
    int pool6_prefix_len_ = 0;
    std::array<uint8_t, 16> my_vip6_{};     // 本节点 v6 虚拟地址（pool6_set_ 时有效）
    bool in_pool6(const std::array<uint8_t, 16>& ip) const {
        return pool6_set_ && ip6_in_pool(ip, pool6_net_, pool6_prefix_len_);
    }
    // 改进 12：VPN 网段以 supernode 在 REGISTER_ACK 下发的地址池为准（POOL_CIDR TLV）；
    // 旧 supernode 未下发时回退与 vip 同段的 /24（默认 10.0.0.0/24 兼容）
    uint32_t pool_net_ = 0;              // 网段地址（主机序，已掩码），0 = 未学习到
    uint32_t pool_mask_ = 0xffffff00u;   // 网段掩码（主机序）
    int pool_prefix_ = 24;               // 网段前缀长度
    // 改进 12 多 SN：其余 SN 下发的地址段（各自预划分不重叠）。段外 peer 的 vip 不在本段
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
    std::map<uint32_t, std::chrono::steady_clock::time_point> last_query_;  // vip 查询限速
    std::optional<TofuStore> tofu_;                    // supernode 公钥 TOFU（改进 3）+ 指纹预置（改进 21）
    SeenSigCache seen_sigs_;  // 改进 22：supernode 控制消息签名查重（窗口内重放直接拒）
    LogThrottle echo_auth_throttle_;  // 改进 20：ECHO 认证失败日志限速
    std::chrono::steady_clock::time_point started_{};  // 启动时间（注册无应答告警用）
    std::chrono::steady_clock::time_point last_noack_log_{};  // 注册无应答告警限速

    // M6 出口
    struct ExitCand {
        // 改进 11：按通告者分别记录到该出口的路径（有效跳数取最小，不再 last-writer-wins）
        ExitPathBook paths;
        float rtt_ms = 0;
        bool rtt_valid = false;
        uint64_t outstanding = 0;  // 未应答的 ECHO cookie（0 = 无），连续未应答判死
        int fail_count = 0;
    };
    std::map<NodeId, ExitCand> exit_cands_;  // 候选出口（key = 出口节点 id / origin）
    // 改进 10/11：出口撤回（origin -> 不可达宣告持有截止时间），触发更新传播窗口
    std::map<NodeId, std::chrono::steady_clock::time_point> poisoned_exits_;
    // ECHO 判死出口的防复活墓碑（批次 6）：origin -> 持有截止时间。
    // 判死后邻居的距离矢量通告在其路由过期（对端 keepalive 15s 超时 + 级联删除）前仍携带该死出口，
    // 不挡会让死候选立刻被重新学到——"当前出口仍在候选且有路径则不切"的滞后检查会把
    // 节点粘回死出口整一轮探测周期（m7_failover 恢复时间 21s~41s 抖动的根因）。
    // 持有期取 kRouteExpire（60s），覆盖邻居路由过期
    std::map<NodeId, std::chrono::steady_clock::time_point> echo_dead_exits_;
    NodeId exit_selected_{};                 // 全零 = 未选
    uint32_t exit_via_vip_ = 0;              // --exit-via 解析结果（主机序），0 = 无
    // 改进 10：出口连通性自测（TCP connect 到 --exit-probe:53，非阻塞，1s tick 驱动）
    uint32_t exit_probe_ip_ = 0;             // --exit-probe 解析结果（主机序）
    bool exit_self_ok_ = false;              // 最近自测结果（false = 不宣告出口/主动撤回）
    int exit_probe_fd_ = -1;                 // 进行中的探测 socket（-1 = 空闲）
    std::chrono::steady_clock::time_point exit_probe_started_{};
    std::chrono::steady_clock::time_point last_exit_probe_{};
    int exit_probe_fails_ = 0;               // 连续失败次数
    std::chrono::steady_clock::time_point last_noexit_log_{};
    uint64_t echo_cookie_ = 0;
    std::map<uint64_t, std::chrono::steady_clock::time_point> echo_pending_;  // cookie -> 发出时间
    std::chrono::steady_clock::time_point last_echo_{};
    std::set<std::pair<uint32_t, uint32_t>> exit_fwd_seen_;  // 出口/子网转发日志去重
    LogThrottle fwd_log_throttle_;                           // 转发日志限速（M7）

    // 改进 24：ACL 访问控制（配置文件 [acl] 节；handle_data 解密后执行，语义见 acl.h）
    Acl acl_;
    LogThrottle acl_throttle_;  // ACL 拒绝日志限速

    // 改进 23：子网路由
    std::vector<SubnetKey> local_subnets_;   // --route 解析结果（启动时校验，已掩码）
    SubnetRouteTable subnet_routes_;          // 学到的网段路由（网段 -> origin -> 各通告者记录）
    // 网段撤回持有窗口（(网段, origin) -> 不可达通告持有截止时间），触发更新传播用
    std::map<std::pair<SubnetKey, NodeId>, std::chrono::steady_clock::time_point>
        poisoned_subnets_;
    std::map<SubnetKey, NodeId> subnet_best_;   // 各网段当前生效的最优 origin（全零行不出现）
    std::set<SubnetKey> subnet_conflict_logged_;  // 多 origin 冲突已告警的网段（去重）
    bool subnet_rules_installed_ = false;    // 表 101 策略规则（v4）已配置
    bool subnet_rules6_installed_ = false;   // 同上（v6）
    // 网段 origin 的 ECHO 存活探测状态（origin -> 未应答 cookie / 连续失败数）
    struct SubnetProbe {
        uint64_t outstanding = 0;
        int fail_count = 0;
    };
    std::map<NodeId, SubnetProbe> subnet_probes_;
    std::chrono::steady_clock::time_point last_subnet_echo_{};

    // 改进 17：状态查询 IPC（unix socket，默认 <data-dir>/peervpn.sock）+ 收发计数
    StatusServer status_;
    uint64_t st_udp_rx_pkts_ = 0, st_udp_rx_bytes_ = 0;  // UDP 收包计数
    uint64_t st_udp_tx_pkts_ = 0, st_udp_tx_bytes_ = 0;  // UDP 发包计数
    uint64_t st_tun_rx_pkts_ = 0, st_tun_tx_pkts_ = 0;   // TUN 读/写包计数
    // 改进 25：多 socket 生日悖论喷扫的临时/专用 socket（fd -> 归属 peer 与认领状态）。
    // 命中认领后仍留在表内（作为该 peer 的长期专用通道），直连失效/停机时关闭
    struct SymSock {
        NodeId peer;
        bool adopted = false;
    };
    std::map<int, SymSock> sym_socks_;
    UdpBatchBuf sym_rx_;  // 临时/专用 socket 批量收包缓冲（单线程内逐 fd 顺序复用）
    // 多 socket 窗口耗尽后的关闭宽限（peer -> 到期时间）：宽限内临时 socket 只收不发，
    // 迟到命中/反向确认仍可认领打通；到期关闭（已认领的专用 socket 不受影响）
    std::map<NodeId, std::chrono::steady_clock::time_point> sym_close_after_;
    // 改进 18：本进程添加的系统配置的撤销命令（添加成功时登记，退出时逆序执行）
    std::vector<std::string> cleanup_cmds_;
};

} // namespace pvpn
