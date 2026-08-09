// 改进 24：ACL 单元测试——规则解析（含畸形输入）、匹配逻辑（网段/端口/通配/顺序/协议）、
// 默认策略。ACL 语义见 src/acl.h。

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>

#include "../src/acl.h"

using namespace pvpn;

// "a.b.c.d" -> 16B 数组（前 4 字节网络序，与 AclEndpoint 约定一致）
static std::array<uint8_t, 16> v4(const char* s) {
    std::array<uint8_t, 16> a{};
    in_addr x{};
    assert(inet_pton(AF_INET, s, &x) == 1);
    std::memcpy(a.data(), &x, 4);
    return a;
}

static std::array<uint8_t, 16> v6(const char* s) {
    std::array<uint8_t, 16> a{};
    in6_addr x{};
    assert(inet_pton(AF_INET6, s, &x) == 1);
    std::memcpy(a.data(), &x, 16);
    return a;
}

// 规则解析：合法形式
static void test_parse_valid() {
    AclRule r;
    assert(acl_parse_rule("10.0.0.2 -> 10.0.0.3", r));
    assert(!r.src.any && !r.src.is_v6 && r.src.prefix == 32);
    assert(!r.dst.any && !r.dst.is_v6 && r.dst.prefix == 32 && !r.has_port);

    assert(acl_parse_rule("10.0.0.0/24 -> 192.168.50.0/24", r));
    assert(r.src.prefix == 24 && r.dst.prefix == 24);

    assert(acl_parse_rule("* -> 10.0.0.4:22", r));
    assert(r.src.any && r.has_port && r.port == 22);

    assert(acl_parse_rule("* -> *:443", r));  // 任意目的 IP 的 443 端口
    assert(r.dst.any && r.has_port && r.port == 443);

    assert(acl_parse_rule("  10.0.0.2   ->   *  ", r));  // 空白容忍
    assert(!r.src.any && r.dst.any && !r.has_port);

    assert(acl_parse_rule("fd00:10::2 -> fd00:20::/64", r));
    assert(r.src.is_v6 && r.src.prefix == 128 && r.dst.is_v6 && r.dst.prefix == 64);

    assert(acl_parse_rule("* -> [fd00:10::4]:22", r));  // v6 带端口必须加方括号
    assert(r.dst.is_v6 && r.has_port && r.port == 22);

    assert(acl_parse_rule("* -> [fd00:10::/64]:53", r));
    assert(r.dst.is_v6 && r.dst.prefix == 64 && r.has_port && r.port == 53);

    // 网段地址未对齐前缀时按前缀掩码规范化
    assert(acl_parse_rule("10.0.0.55/24 -> *", r));
    assert(r.src.net[3] == 0 && r.src.prefix == 24);
}

// 规则解析：畸形输入一律拒绝
static void test_parse_malformed() {
    AclRule r;
    const char* bad[] = {
        "",                      // 空
        "10.0.0.2",              // 缺 ->
        "-> 10.0.0.2",           // 缺源
        "10.0.0.2 ->",           // 缺目的
        "abc -> 10.0.0.2",       // 非法地址
        "10.0.0.2 -> 10.0.0.x",  // 非法目的地址
        "10.0.0.2/33 -> *",      // v4 前缀越界
        "fd00::1/129 -> *",      // v6 前缀越界
        "10.0.0.0/24x -> *",     // 前缀非法字符
        "10.0.0.2 -> 10.0.0.3:0",      // 端口 0
        "10.0.0.2 -> 10.0.0.3:65536",  // 端口越界
        "10.0.0.2 -> 10.0.0.3:abc",    // 端口非数字
        "10.0.0.2:22 -> 10.0.0.3",     // 源端点不允许带端口
        "* -> [fd00::1:22",            // 方括号未闭合
        "* -> [fd00::1]:",             // 方括号后空端口
        "* -> [10.0.0.1]:22",          // 方括号内不是 v6
    };
    for (const char* s : bad) assert(!acl_parse_rule(s, r));
}

// 默认策略与 configured 语义
static void test_default_policy() {
    Acl acl;
    assert(acl.allow(false, v4("10.0.0.2"), false, v4("10.0.0.3"), 0));  // 未配置：全放行

    acl.configured = true;
    acl.default_accept = false;  // 配了 [acl] 缺省 deny
    assert(!acl.allow(false, v4("10.0.0.2"), false, v4("10.0.0.3"), 0));

    acl.default_accept = true;
    assert(acl.allow(false, v4("10.0.0.2"), false, v4("10.0.0.3"), 0));

    bool accept = true;
    assert(acl_parse_default("accept", accept) && accept);
    assert(acl_parse_default("deny", accept) && !accept);
    assert(!acl_parse_default("drop", accept));
    assert(!acl_parse_default("", accept));
}

// 匹配：单 IP / 网段 / 通配 / 端口 / 协议退化 / 规则顺序
static void test_match() {
    Acl acl;
    acl.configured = true;
    acl.default_accept = false;

    AclRule r;
    // 规则 1：10.0.0.0/24 任意 -> 10.0.0.4 的 22 端口
    assert(acl_parse_rule("10.0.0.0/24 -> 10.0.0.4:22", r));
    acl.rules.push_back(r);
    // 规则 2：10.0.0.2 -> 任意目的
    assert(acl_parse_rule("10.0.0.2 -> *", r));
    acl.rules.push_back(r);

    // 规则 2 命中：任意协议任意端口（dport=0 表示 ICMP 等无端口协议）
    assert(acl.allow(false, v4("10.0.0.2"), false, v4("10.0.0.9"), 0));
    assert(acl.allow(false, v4("10.0.0.2"), false, v4("192.168.50.10"), 0));
    // 规则 1 命中：网段内其他源到 10.0.0.4:22
    assert(acl.allow(false, v4("10.0.0.7"), false, v4("10.0.0.4"), 22));
    // 同一源到 10.0.0.4 的其他端口：规则 1 端口不符、规则 2 源不符 => 默认 deny
    assert(!acl.allow(false, v4("10.0.0.7"), false, v4("10.0.0.4"), 80));
    // 无端口协议（ICMP）不命中端口规则 => 默认 deny
    assert(!acl.allow(false, v4("10.0.0.7"), false, v4("10.0.0.4"), 0));
    // 网段外的源不命中规则 1
    assert(!acl.allow(false, v4("10.0.1.7"), false, v4("10.0.0.4"), 22));

    // v4 规则不匹配 v6 地址（family 不同直接不命中）
    assert(!acl.allow(true, v6("fd00:10::2"), true, v6("fd00:10::4"), 22));

    // v6 规则：网段 + 端口
    Acl acl6;
    acl6.configured = true;
    acl6.default_accept = false;
    assert(acl_parse_rule("fd00:10::/64 -> [fd00:20::/64]:53", r));
    acl6.rules.push_back(r);
    assert(acl6.allow(true, v6("fd00:10::abcd"), true, v6("fd00:20::1"), 53));
    assert(!acl6.allow(true, v6("fd00:10::abcd"), true, v6("fd00:20::1"), 54));
    assert(!acl6.allow(true, v6("fd00:11::1"), true, v6("fd00:20::1"), 53));
    // v6 规则不匹配 v4 地址
    assert(!acl6.allow(false, v4("10.0.0.2"), false, v4("10.0.0.3"), 53));

    // 顺序语义：allow 规则首个命中即放行；把宽规则放前面后同一包同样放行（规则间无覆盖）
    Acl acl2;
    acl2.configured = true;
    acl2.default_accept = false;
    assert(acl_parse_rule("10.0.0.2 -> *", r));
    acl2.rules.push_back(r);
    assert(acl_parse_rule("10.0.0.0/24 -> 10.0.0.4:22", r));
    acl2.rules.push_back(r);
    assert(acl2.allow(false, v4("10.0.0.2"), false, v4("10.0.0.4"), 80));  // 首个规则命中
}

int main() {
    test_parse_valid();
    test_parse_malformed();
    test_default_policy();
    test_match();
    std::printf("test_acl: all tests PASSED\n");
    return 0;
}
