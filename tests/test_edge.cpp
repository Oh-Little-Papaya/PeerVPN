// 改进 14 单元测试：edge 抽出的纯逻辑——打洞 tick 状态机决策（peer.cpp::punch_tick）
// 与出口选择比较（routing.cpp::select_best_exit）。两者无 socket/系统调用依赖。
// 改进 25：多 socket 生日悖论喷扫阶段（sym）的状态机决策用例。

#include <cassert>
#include <cstdio>

#include "../src/peer.h"
#include "../src/routing.h"

using namespace pvpn;
using Clock = std::chrono::steady_clock;

static NodeId make_id(uint8_t seed) {
    NodeId id{};
    for (size_t i = 0; i < id.size(); i++) id[i] = static_cast<uint8_t>(seed + i);
    return id;
}

// 打洞 tick：Punching 状态——周期 PUNCH、喷扫窗口、超时回退中继（多 socket 升级关闭时）
static void test_punch_tick_punching() {
    const Clock::time_point t0{};
    PeerPath p;
    p.state = PathState::Punching;
    p.punch_started = t0;

    // 刚发完 PUNCH / 刚喷扫完：本 tick 无动作
    p.last_punch = t0;
    p.last_spray = t0;
    auto a = punch_tick(p, t0 + std::chrono::milliseconds(100), /*sym_spray_enabled=*/false);
    assert(a.transition == PunchTransition::None && !a.send_punch && !a.send_spray);
    assert(p.state == PathState::Punching);

    // PUNCH 间隔到点：发 PUNCH；喷扫间隔到点（round < 上限）：发喷扫
    a = punch_tick(p, t0 + kPunchInterval, false);
    assert(a.transition == PunchTransition::None && a.send_punch && a.send_spray);

    // 喷扫轮数用完（kSprayRounds）：不再喷扫，PUNCH 照常
    p.spray_round = kSprayRounds;
    a = punch_tick(p, t0 + kPunchInterval, false);
    assert(a.transition == PunchTransition::None && a.send_punch && !a.send_spray);

    // 喷扫间隔未到：不喷扫
    p.spray_round = 0;
    p.last_spray = t0 + kPunchInterval;  // 上一轮刚扫完
    a = punch_tick(p, t0 + kPunchInterval + kSprayInterval / 2, false);
    assert(a.transition == PunchTransition::None && !a.send_spray);

    // 打洞超时（> kPunchTimeout）且多 socket 升级关闭：迁移 Relayed，本 tick 不再发
    p.punch_started = t0;
    auto now = t0 + kPunchTimeout + std::chrono::milliseconds(1);
    a = punch_tick(p, now, false);
    assert(a.transition == PunchTransition::PunchTimeout);
    assert(!a.send_punch && !a.send_spray && !a.sym_start && !a.sym_stop && !a.sym_punch);
    assert(p.state == PathState::Relayed);
    assert(p.relay_retry == now + kRelayRetry);

    // 恰好未超时（== kPunchTimeout）：仍在打洞
    PeerPath p2;
    p2.state = PathState::Punching;
    p2.punch_started = t0;
    p2.last_punch = t0;
    p2.last_spray = t0;
    a = punch_tick(p2, t0 + kPunchTimeout, false);
    assert(a.transition == PunchTransition::None && a.send_punch);
    assert(p2.state == PathState::Punching);
}

// 打洞 tick：多 socket 生日悖论喷扫阶段（改进 25）——普通打洞超时自动升级、
// 窗口内 PUNCH/喷扫/临时 socket PUNCH 并行、窗口耗尽回退中继
static void test_punch_tick_sym_spray() {
    const Clock::time_point t0{};
    PeerPath p;
    p.state = PathState::Punching;
    p.punch_started = t0;
    p.last_punch = t0;
    p.last_spray = t0;

    // 普通打洞 + 单 socket 喷扫超时未通 => 升级多 socket 阶段（保持 Punching，不迁移）
    auto t_sym = t0 + kPunchTimeout + std::chrono::milliseconds(1);
    auto a = punch_tick(p, t_sym, /*sym_spray_enabled=*/true);
    assert(a.transition == PunchTransition::None);
    assert(a.sym_start && !a.sym_stop && !a.sym_punch);
    assert(!a.send_punch && !a.send_spray);
    assert(p.state == PathState::Punching && p.sym_active);
    assert(p.sym_started == t_sym);

    // 升级后下一 tick：普通 PUNCH 到点、喷扫继续（普通轮数已用完但 sym 阶段放宽到
    // kSymSprayRounds）、临时 socket PUNCH 到点
    p.spray_round = kSprayRounds;  // 普通阶段 5 轮已扫完
    p.last_spray = t_sym;
    auto t1 = t_sym + kSprayInterval;
    a = punch_tick(p, t1, true);
    assert(a.transition == PunchTransition::None && !a.sym_start && !a.sym_stop);
    assert(a.send_punch);    // last_punch 远在 t0，早过期间隔
    assert(a.send_spray);    // sym 阶段喷扫轮数上限放宽（对端临时 socket 的命中源）
    assert(a.sym_punch);     // 各临时 socket 周期 PUNCH 维持映射
    assert(p.state == PathState::Punching && p.sym_active);

    // sym 喷扫轮数也用完：不再喷扫，PUNCH / 临时 socket PUNCH 照常
    p.spray_round = kSymSprayRounds;
    p.last_punch = t1;
    p.last_sym_punch = t1;
    a = punch_tick(p, t1 + kPunchInterval, true);
    assert(a.send_punch && !a.send_spray && a.sym_punch);

    // 临时 socket PUNCH 间隔未到：不发（上一轮发送时间推进到上一 tick）
    p.last_punch = t1 + kPunchInterval;
    p.last_sym_punch = t1 + kPunchInterval;
    a = punch_tick(p, t1 + kPunchInterval + kPunchInterval / 2, true);
    assert(!a.send_punch && !a.sym_punch);

    // 窗口恰好未耗尽（== kSymSprayWindow）：仍在多 socket 阶段
    a = punch_tick(p, t_sym + kSymSprayWindow, true);
    assert(a.transition == PunchTransition::None);
    assert(p.state == PathState::Punching && p.sym_active);

    // 窗口耗尽（> kSymSprayWindow）未命中：回退中继，调用方关临时 socket
    auto t_end = t_sym + kSymSprayWindow + std::chrono::milliseconds(1);
    a = punch_tick(p, t_end, true);
    assert(a.transition == PunchTransition::PunchTimeout);
    assert(a.sym_stop && !a.sym_start);
    assert(!a.send_punch && !a.send_spray && !a.sym_punch);
    assert(p.state == PathState::Relayed && !p.sym_active);
    assert(p.relay_retry == t_end + kRelayRetry);

    // Relayed 到点重试：sym 状态复位（防御，下一轮打洞可再次升级）
    p.sym_active = true;  // 残留状态应被复位
    a = punch_tick(p, t_end + kRelayRetry, true);
    assert(a.transition == PunchTransition::RelayRetry);
    assert(p.state == PathState::Punching && !p.sym_active);
    assert(p.spray_round == 0);

    // Direct 超时回 Punching：sym 状态同样复位
    PeerPath d;
    d.state = PathState::Direct;
    d.direct_verified = t0;
    d.last_tx = t0;
    d.sym_active = true;  // 残留状态应被复位
    a = punch_tick(d, t0 + kDirectTimeout + std::chrono::milliseconds(1), true);
    assert(a.transition == PunchTransition::DirectTimeout);
    assert(d.state == PathState::Punching && !d.sym_active);
}

// 打洞 tick：Direct 状态——keepalive、kDirectTimeout（15s）无确认回退重打洞
static void test_punch_tick_direct() {
    const Clock::time_point t0{};
    PeerPath p;
    p.state = PathState::Direct;
    p.direct_verified = t0;
    p.last_tx = t0;

    // 直连活跃：无动作
    auto a = punch_tick(p, t0 + std::chrono::seconds(1), false);
    assert(a.transition == PunchTransition::None && !a.send_punch && !a.send_spray);
    assert(p.state == PathState::Direct);

    // 空闲超 keepalive：发 PUNCH 心跳（维持 NAT 映射），状态不变
    a = punch_tick(p, t0 + kDirectKeepalive + std::chrono::milliseconds(1), false);
    assert(a.transition == PunchTransition::None && a.send_punch);
    assert(p.state == PathState::Direct);

    // kDirectTimeout 无确认：迁移 Punching 重打洞（喷扫进度复位），立即发 PUNCH
    p.spray_round = 3;  // 旧喷扫进度应被复位
    auto now = t0 + kDirectTimeout + std::chrono::milliseconds(1);
    a = punch_tick(p, now, false);
    assert(a.transition == PunchTransition::DirectTimeout);
    assert(a.send_punch && !a.send_spray);
    assert(p.state == PathState::Punching);
    assert(p.punch_started == now);
    assert(p.spray_round == 0);
    assert(p.last_spray == Clock::time_point{});
}

// 打洞 tick：Relayed 状态——到点重试打洞；Idle 状态——无动作
static void test_punch_tick_relayed_idle() {
    const Clock::time_point t0{};
    PeerPath p;
    p.state = PathState::Relayed;
    p.relay_retry = t0 + kRelayRetry;

    // 未到重试点：无动作
    auto a = punch_tick(p, t0 + kRelayRetry - std::chrono::milliseconds(1), false);
    assert(a.transition == PunchTransition::None && !a.send_punch);
    assert(p.state == PathState::Relayed);

    // 到点：迁移 Punching（喷扫进度复位），立即发 PUNCH
    p.spray_round = 5;
    a = punch_tick(p, t0 + kRelayRetry, false);
    assert(a.transition == PunchTransition::RelayRetry);
    assert(a.send_punch && !a.send_spray);
    assert(p.state == PathState::Punching);
    assert(p.punch_started == t0 + kRelayRetry);
    assert(p.spray_round == 0);

    // Idle（relay_only / 无流量）：永远无动作
    PeerPath idle;  // 默认 Idle
    a = punch_tick(idle, t0 + std::chrono::hours(1), false);
    assert(a.transition == PunchTransition::None && !a.send_punch && !a.send_spray);
    assert(idle.state == PathState::Idle);
}

// 出口选择：空候选 / 不可达跳过 / 跳数优先 / 同跳数比 RTT / 无 RTT 排后 / 并列取 id 小者
static void test_select_best_exit() {
    NodeId zero{};

    // 空候选 => 全零
    assert(select_best_exit({}) == zero);
    // 全部不可达 => 全零
    assert(select_best_exit({{make_id(0x10), ExitScore{1, 5.0f, true, false}}}) == zero);

    NodeId a = make_id(0x10), b = make_id(0x20), c = make_id(0x30);

    // 跳数最少优先（RTT 更差也赢）
    auto best = select_best_exit({
        {a, ExitScore{2, 1.0f, true, true}},
        {b, ExitScore{1, 99.0f, true, true}},
    });
    assert(best == b);

    // 同跳数比 RTT
    best = select_best_exit({
        {a, ExitScore{1, 30.0f, true, true}},
        {b, ExitScore{1, 10.0f, true, true}},
    });
    assert(best == b);

    // 同跳数：无 RTT 的候选排后（即使有 RTT 的很大）
    best = select_best_exit({
        {a, ExitScore{1, 0.0f, false, true}},   // 无 RTT
        {b, ExitScore{1, 500.0f, true, true}},  // 有 RTT
    });
    assert(best == b);

    // 全部无 RTT 的同跳数候选：并列取 node_id 小者（确定性）
    best = select_best_exit({
        {c, ExitScore{1, 0.0f, false, true}},
        {a, ExitScore{1, 0.0f, false, true}},
        {b, ExitScore{1, 0.0f, false, true}},
    });
    assert(best == a);

    // 不可达候选即使跳数最优也被跳过
    best = select_best_exit({
        {a, ExitScore{0, 1.0f, true, false}},  // 不可达
        {b, ExitScore{3, 1.0f, true, true}},
    });
    assert(best == b);
}

// 批次 9：路由平面口径——只有 Direct peer 进路由平面（ROUTE_UPDATE 交换/一跳可达）；
// Relayed（幻影路径/DV 环风险，见 peer.h）、Punching、Idle 都不算
static void test_routing_plane_peer() {
    assert(routing_plane_peer(PathState::Direct));
    assert(!routing_plane_peer(PathState::Relayed));
    assert(!routing_plane_peer(PathState::Punching));
    assert(!routing_plane_peer(PathState::Idle));
}

int main() {
    test_punch_tick_punching();
    test_punch_tick_sym_spray();
    test_punch_tick_direct();
    test_punch_tick_relayed_idle();
    test_select_best_exit();
    test_routing_plane_peer();
    std::printf("all edge tests passed\n");
    return 0;
}
