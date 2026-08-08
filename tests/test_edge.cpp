// 改进 14 单元测试：edge 抽出的纯逻辑——打洞 tick 状态机决策（peer.cpp::punch_tick）
// 与出口选择比较（routing.cpp::select_best_exit）。两者无 socket/系统调用依赖。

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

// 打洞 tick：Punching 状态——周期 PUNCH、喷扫窗口、超时回退中继
static void test_punch_tick_punching() {
    const Clock::time_point t0{};
    PeerPath p;
    p.state = PathState::Punching;
    p.punch_started = t0;

    // 刚发完 PUNCH / 刚喷扫完：本 tick 无动作
    p.last_punch = t0;
    p.last_spray = t0;
    auto a = punch_tick(p, t0 + std::chrono::milliseconds(100));
    assert(a.transition == PunchTransition::None && !a.send_punch && !a.send_spray);
    assert(p.state == PathState::Punching);

    // PUNCH 间隔到点：发 PUNCH；喷扫间隔到点（round < 上限）：发喷扫
    a = punch_tick(p, t0 + kPunchInterval);
    assert(a.transition == PunchTransition::None && a.send_punch && a.send_spray);

    // 喷扫轮数用完（kSprayRounds）：不再喷扫，PUNCH 照常
    p.spray_round = kSprayRounds;
    a = punch_tick(p, t0 + kPunchInterval);
    assert(a.transition == PunchTransition::None && a.send_punch && !a.send_spray);

    // 喷扫间隔未到：不喷扫
    p.spray_round = 0;
    p.last_spray = t0 + kPunchInterval;  // 上一轮刚扫完
    a = punch_tick(p, t0 + kPunchInterval + kSprayInterval / 2);
    assert(a.transition == PunchTransition::None && !a.send_spray);

    // 打洞超时（> kPunchTimeout）：迁移 Relayed，relay_retry 设定，本 tick 不再发
    p.punch_started = t0;
    auto now = t0 + kPunchTimeout + std::chrono::milliseconds(1);
    a = punch_tick(p, now);
    assert(a.transition == PunchTransition::PunchTimeout);
    assert(!a.send_punch && !a.send_spray);
    assert(p.state == PathState::Relayed);
    assert(p.relay_retry == now + kRelayRetry);

    // 恰好未超时（== kPunchTimeout）：仍在打洞
    PeerPath p2;
    p2.state = PathState::Punching;
    p2.punch_started = t0;
    p2.last_punch = t0;
    p2.last_spray = t0;
    a = punch_tick(p2, t0 + kPunchTimeout);
    assert(a.transition == PunchTransition::None && a.send_punch);
    assert(p2.state == PathState::Punching);
}

// 打洞 tick：Direct 状态——keepalive、45s 无确认回退重打洞
static void test_punch_tick_direct() {
    const Clock::time_point t0{};
    PeerPath p;
    p.state = PathState::Direct;
    p.direct_verified = t0;
    p.last_tx = t0;

    // 直连活跃：无动作
    auto a = punch_tick(p, t0 + std::chrono::seconds(1));
    assert(a.transition == PunchTransition::None && !a.send_punch && !a.send_spray);
    assert(p.state == PathState::Direct);

    // 空闲超 keepalive：发 PUNCH 心跳（维持 NAT 映射），状态不变
    a = punch_tick(p, t0 + kDirectKeepalive + std::chrono::milliseconds(1));
    assert(a.transition == PunchTransition::None && a.send_punch);
    assert(p.state == PathState::Direct);

    // 45s 无确认：迁移 Punching 重打洞（喷扫进度复位），立即发 PUNCH
    p.spray_round = 3;  // 旧喷扫进度应被复位
    auto now = t0 + kDirectTimeout + std::chrono::milliseconds(1);
    a = punch_tick(p, now);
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
    auto a = punch_tick(p, t0 + kRelayRetry - std::chrono::milliseconds(1));
    assert(a.transition == PunchTransition::None && !a.send_punch);
    assert(p.state == PathState::Relayed);

    // 到点：迁移 Punching（喷扫进度复位），立即发 PUNCH
    p.spray_round = 5;
    a = punch_tick(p, t0 + kRelayRetry);
    assert(a.transition == PunchTransition::RelayRetry);
    assert(a.send_punch && !a.send_spray);
    assert(p.state == PathState::Punching);
    assert(p.punch_started == t0 + kRelayRetry);
    assert(p.spray_round == 0);

    // Idle（relay_only / 无流量）：永远无动作
    PeerPath idle;  // 默认 Idle
    a = punch_tick(idle, t0 + std::chrono::hours(1));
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

int main() {
    test_punch_tick_punching();
    test_punch_tick_direct();
    test_punch_tick_relayed_idle();
    test_select_best_exit();
    std::printf("all edge tests passed\n");
    return 0;
}
