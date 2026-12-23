#pragma once

// peer 表：supernode 与 edge 共用。
// supernode 侧记录 node_id -> (虚拟 IP, 真实 UDP 地址, 长期公钥, 最近注册时间)；
// edge 侧由 REGISTER_ACK 的 peer 列表刷新，并维护每个 peer 的加密会话状态（M2）。

#include <chrono>
#include <cstdint>
#include <map>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unordered_map>
#include <vector>

#include "crypto.h"
#include "node_hash.h"
#include "proto.h"

namespace pvpn {

// M4：peer 直连路径状态机（NAT 打洞）
enum class PathState {
    Idle,      // 未开始（relay_only 下恒为此态）
    Punching,  // 打洞中：周期向对方地址发 PUNCH；DATA 丢弃，控制消息走中继
    Direct,    // 直连已验证：DATA 直发，PUNCH 兼作 keepalive
    Relayed,   // 打洞超时：走中继，定期重试打洞
};

// 打洞状态机参数（edge 的 200ms 打洞 tick 驱动）
constexpr auto kPunchInterval = std::chrono::milliseconds(500);  // PUNCH 发送间隔
constexpr auto kPunchTimeout = std::chrono::seconds(5);          // 打洞超时 -> 回退中继
// 批次 9（项 14 评估后增强）：心跳 15s/45s -> 5s/15s（3 次心跳未确认判死，与原 3x15 同构）。
// 杀节点收敛的瓶颈是检测而非传播（触发更新已把传播压到秒级），检测 45s->15s 使
// m5 类场景收敛 39s -> ~15s（docker s7 断言）；空闲开销每 peer 每 5s 一个 34B PUNCH，可忽略
constexpr auto kDirectKeepalive = std::chrono::seconds(5);       // 直连空闲多久发 PUNCH 心跳
constexpr auto kDirectTimeout = std::chrono::seconds(15);        // 直连多久无确认判失效
constexpr auto kRelayRetry = std::chrono::seconds(30);           // 中继状态下打洞重试周期

// 批次 9（项 14）：路由平面只用 Direct 链路——ROUTE_UPDATE 只向 Direct peer 发送、
// 只有 Direct peer 算"一跳可达"（与改进 23 子网路由的严格路径同一规则）。理由：
// (a) 幻影路径从构造上消除——Relayed（走中继）没有 PUNCH 心跳，死 peer 的中继"1 跳可达"
//     通告曾被邻居学到后互相刷新、永不消失（曾考虑用 ROUTE_UPDATE 兼作 Relayed 存活证明，
//     实测仍留 15s 检测窗口，窗口内的幻影通告足以喂环，见 (b)，故弃用改为 Direct 限定）；
// (b) 非相邻的 Relayed 对互换路由通告会把距离矢量信息连成环——s7 实测：三跳链杀中间
//     节点后，A-B-D（互为中继可达）经中继学到的备份路由形成三环计数到无穷大，跳数
//     涨到 16 才清除（收敛 >30s；毒化逆转只防双节点环）。限定 Direct 后路由平面退化为
//     真实链路图，上述环不存在。Relayed 目的由 route_send 回退 supernode 中继覆盖
//     （经中继的多跳本就要付中继带宽，路由平面 Direct 化只损失这条等价路径）
inline bool routing_plane_peer(PathState state) { return state == PathState::Direct; }
constexpr auto kSprayInterval = std::chrono::milliseconds(200);  // 喷扫轮间隔（改进 5）
// 改进 25：真·对称 NAT 多 socket 生日悖论喷扫（普通打洞 + 单 socket 喷扫超时未通后自动升级，
// 可用 --no-symmetric-spray 关闭升级）。对称 NAT 下同一 socket 换目的地址会换映射端口且伪随机
// 不可预测，单 socket 喷扫无能为力；多 socket 解法以数量换概率：本端开 kSymSockets 个临时
// UDP socket（各占一个映射端口）同时向对端观察地址发 PUNCH，对端同时向本端观察 IP 的伪随机
// 端口喷扫，任一对（本端某 socket 的映射端口, 对端某喷扫包的目的端口）命中即打通——生日悖论下
// 单方向命中率 ≈ 1-exp(-N×M/65535)，双向独立叠加后单次窗口约 92%（N=128, M=640）。
constexpr auto kSymSprayWindow = std::chrono::seconds(10);  // 多 socket 阶段窗口（过后回退中继）
// 窗口耗尽后临时 socket 的保留宽限（只收不发）：对端可能在窗口尾声才命中认领，其反向确认
// 包到达时本端 socket 若已关闭会形成单边死直连；宽限期内迟到命中仍可认领打通
constexpr auto kSymSprayGrace = std::chrono::seconds(10);
constexpr uint32_t kSymSprayRounds = 15;   // 含普通阶段的总喷扫轮数上限（生日碰撞的 "M" 侧）
constexpr int kSymSockets = 128;           // 每 peer 临时 socket 数（生日碰撞的 "N" 侧，fd 占用上限）

struct PeerPath {
    PathState state = PathState::Idle;
    std::chrono::steady_clock::time_point punch_started{};    // 本轮 Punching 开始时间
    std::chrono::steady_clock::time_point last_punch{};       // 最近发出 PUNCH 的时间
    std::chrono::steady_clock::time_point direct_verified{};  // 最近确认直连可用的时间
    std::chrono::steady_clock::time_point last_tx{};          // 最近向该 peer 直连发包的时间
    std::chrono::steady_clock::time_point relay_retry{};      // Relayed 状态下次重试打洞时间
    uint32_t spray_round = 0;                                 // 已喷扫轮数（改进 5）
    std::chrono::steady_clock::time_point last_spray{};       // 最近一轮喷扫时间
    // 改进 25：多 socket 喷扫阶段状态（edge 侧使用；supernode 不用）
    bool sym_active = false;                                  // 处于多 socket 喷扫窗口内
    std::chrono::steady_clock::time_point sym_started{};      // 多 socket 阶段开始时间
    std::chrono::steady_clock::time_point last_sym_punch{};   // 最近一轮临时 socket PUNCH 时间
    int ded_fd = -1;  // 命中后保留的专用 socket（对称 NAT 的映射绑定在该 socket 上，必须经它收发）；-1 = 走主 socket
};

struct Peer {
    NodeId id{};
    uint32_t vip = 0;
    sockaddr_storage addr{};  // 真实 UDP 地址（v4 为 AF_INET，v6 为 AF_INET6；改进 16）
    Ed25519Pk pk{};  // 长期 Ed25519 公钥（经 REGISTER 上报 / REGISTER_ACK 下发）
    std::chrono::steady_clock::time_point last_seen{};
    PeerSession session{};  // edge 侧使用；supernode 不建会话
    PeerPath path{};        // edge 侧打洞状态；supernode 不用
    // 打洞候选地址（改进 6）：addr（supernode 观察到的映射地址）置顶 + edge 上报的
    // 局域网地址等（v4/v6 均可，改进 16），去重限量（merge_candidate_addrs）。
    // edge 打洞并行尝试；supernode 注册表同样记录
    std::vector<sockaddr_storage> cand_addrs;
};

class PeerTable {
public:
    PeerTable() = default;
    PeerTable(const PeerTable&) = delete;
    PeerTable& operator=(const PeerTable&) = delete;
    Peer& upsert(const NodeId& id, uint32_t vip, const sockaddr_storage& addr, const Ed25519Pk& pk);
    // 索引字段统一由表更新，漫游和候选地址刷新走相同的索引维护逻辑。
    void update_vip(Peer& peer, uint32_t vip);
    void update_addr(Peer& peer, const sockaddr_storage& addr);
    void update_candidates(Peer& peer, std::vector<sockaddr_storage> candidates);
    Peer* find_by_id(const NodeId& id);
    const Peer* find_by_id(const NodeId& id) const;
    Peer* find_by_vip(uint32_t vip);
    const Peer* find_by_vip(uint32_t vip) const;
    // 按真实 UDP 地址找 peer（识别"包是经某个已知 peer 转发的"）；无则 nullptr
    const Peer* find_by_addr(const sockaddr_storage& addr) const;
    // 可变遍历（edge 的打洞 tick 用）
    template <typename F>
    void for_each(F&& f) {
        for (auto& [id, p] : peers_) {
            (void)id;
            f(p);
        }
    }
    // 删除 last_seen 早于 timeout 的 peer，返回删除数量
    size_t expire(std::chrono::seconds timeout);
    const auto& entries() const { return peers_; }
    size_t size() const { return peers_.size(); }

private:
    struct Endpoint {
        explicit Endpoint(const sockaddr_storage& addr);
        NodeId ip;
        uint16_t port;
        sa_family_t family;
        bool operator==(const Endpoint&) const = default;
    };
    struct EndpointHash {
        size_t operator()(const Endpoint& key) const noexcept {
            return NodeHash{}(key.ip) ^ (size_t(key.port) << 1) ^ key.family;
        }
    };
    void index_candidates(Peer& peer, bool add);
    // 主表保持节点地址稳定、遍历顺序确定。辅助索引只引用节点，不复制会话。
    std::map<NodeId, Peer> peers_;
    std::unordered_map<NodeId, Peer*, NodeHash> by_id_;
    std::unordered_multimap<uint32_t, Peer*> by_vip_;
    std::unordered_multimap<Endpoint, Peer*, EndpointHash> by_addr_;
};

// 改进 4：中继源端认证——src 必须已注册，且其注册 UDP 地址 == 包来源地址
// （防伪造外层头部注入定向垃圾流量；supernode 中继转发前调用）
bool relay_source_ok(const PeerTable& peers, const NodeId& src, const sockaddr_storage& from);

// 改进 6：候选地址数量上限（supernode 注册表与 edge 打洞共用）
constexpr size_t kMaxCandidateAddrs = 8;

// 候选地址合并（改进 6）：primary 置顶，随后并入 extra，按 (family,IP,port) 去重，截断到上限
std::vector<sockaddr_storage> merge_candidate_addrs(
    const sockaddr_storage& primary, const std::vector<sockaddr_storage>& extra);

// 改进 5：对称/受限 NAT 端口预测喷扫的参数与端口生成。
// 思路：打洞期间本端源端口固定（同一 UDP socket，Linux MASQUERADE 下出向端口不变），
// 向对端观察 IP 的一批预测端口发 PUNCH；对端任一喷扫包入向收到即锁定本端真实映射端口，
// 回 PUNCH 到该地址即打通。规模受限（5 轮 × 64 端口），避免变成端口扫描器。
constexpr uint32_t kSprayRounds = 5;        // 每轮打洞最多喷扫轮数
constexpr size_t kSprayPortsPerRound = 64;  // 每轮喷扫端口数

// 生成第 round 轮要喷扫的目的端口（base = 对端被观察到的映射端口）：
// - round 0：base±1..±32（顺序/小步长分配型 NAT 改判的端口通常在观察端口附近，跳过越界值）；
// - round >= 1：由 (seed, round) 确定性派生的伪随机端口 64 个（[1024,65535]，不含 base）。
// 确定性输出便于单元测试复现；seed 调用方按 peer 取（如 node_id 前 4 字节）。
std::vector<uint16_t> spray_ports(uint16_t base, uint32_t round, uint32_t seed);

// ---------- 打洞 tick 决策（改进 14：从 edge 抽出的纯逻辑，无 socket 依赖可单测）----------

// 一次打洞 tick 发生的状态迁移（None = 无迁移）
enum class PunchTransition {
    None,
    PunchTimeout,   // Punching 超时 -> Relayed（调用方停止毒化并触发路由通告）
    DirectTimeout,  // Direct kDirectTimeout（15s）无确认 -> Punching 重打洞（调用方毒化传播）
    RelayRetry,     // Relayed 到点重试 -> Punching
};

// 打洞 tick 决策结果：状态迁移（已在 path 上就地完成）+ 本 tick 应执行的收发动作
struct PunchActions {
    PunchTransition transition = PunchTransition::None;
    bool send_punch = false;  // 发 PUNCH（打洞周期发送 / Direct keepalive / 迁移后立即发）
    bool send_spray = false;  // 发一轮端口预测喷扫（改进 5，Punching 中限时限量）
    // 改进 25：多 socket 喷扫阶段动作
    bool sym_start = false;  // 进入多 socket 阶段（调用方开临时 socket 并立即首轮 PUNCH）
    bool sym_stop = false;   // 离开多 socket 阶段（调用方关闭全部临时 socket）
    bool sym_punch = false;  // 从每个临时 socket 向对端观察地址发一轮 PUNCH
};

// 打洞状态机 tick 决策：按当前状态与各计时点就地迁移 path（含 relay_retry/punch_started/
// 喷扫进度复位等），返回本 tick 的收发动作。各状态语义见 PathState 注释。
// sym_spray_enabled = false 时普通打洞超时直接回退中继（不进入多 socket 阶段；
// 调用方对 v6 peer 也传 false——v6 无 NAT，喷扫无意义）。
PunchActions punch_tick(PeerPath& path, std::chrono::steady_clock::time_point now,
                        bool sym_spray_enabled);

} // namespace pvpn
