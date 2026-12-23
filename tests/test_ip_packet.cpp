#include <cassert>
#include <cstdio>

#include "../src/acl.h"
#include "../src/ip_packet.h"

using namespace pvpn;

static void test_ipv4() {
    // 24B IPv4 头（含 4B 选项）+ 8B UDP 头。端口须从选项之后取。
    uint8_t bytes[] = {0x46, 0, 0, 32, 0, 0, 0x20, 0, 64, IPPROTO_UDP, 0, 0,
                       192, 168, 1, 10, 10, 0, 0, 3, 1, 1, 1, 0,
                       0xca, 0xfe, 0x01, 0xbb, 0, 8, 0, 0};
    IpPacket ip;
    assert(parse_ip_packet(bytes, sizeof(bytes), ip));
    assert(!ip.is_v6 && ip.low32(ip.src) == 0xc0a8010a && ip.low32(ip.dst) == 0x0a000003);
    assert(ip.dport == 443);  // 首片有端口

    // 子网回包的源地址与 peer 的绑定地址不同，ACL 只依据认证的绑定匹配。
    Acl acl;
    acl.configured = true;
    acl.default_accept = false;
    AclRule rule;
    assert(acl_parse_rule("10.0.0.2 -> 10.0.0.3:443", rule));
    acl.rules.push_back(rule);
    auto bound = ip.peer_address(0x0a000002, nullptr);
    assert(acl.allow(false, bound, false, ip.dst, ip.dport));
    assert(!acl.allow(false, ip.src, false, ip.dst, ip.dport));

    auto first = ip.flow_hash();
    bytes[7] = 1;
    assert(parse_ip_packet(bytes, sizeof(bytes), ip) && ip.dport == 0);
    assert(!acl.allow(false, bound, false, ip.dst, ip.dport));
    assert(first == ip.flow_hash());
    bytes[7] = 0;
    bytes[9] = IPPROTO_ICMP;
    assert(parse_ip_packet(bytes, sizeof(bytes), ip) && ip.dport == 0);
    bytes[9] = IPPROTO_TCP;
    assert(parse_ip_packet(bytes, sizeof(bytes), ip) && ip.dport == 443);
    bytes[3] = 27;  // 不足以读端口
    assert(parse_ip_packet(bytes, 27, ip) && ip.dport == 0);
}

static void test_ipv6() {
    uint8_t bytes[48] = {0x60, 0, 0, 0, 0, 8, IPPROTO_UDP, 64};
    IpPacket::Address pool{0xfd, 0x00, 0x00, 0x10};
    auto dst = vip6_from_vip4(pool, 0x0a000003);
    std::memcpy(bytes + 24, dst.data(), dst.size());
    bytes[43] = 53;
    IpPacket ip;
    assert(parse_ip_packet(bytes, sizeof(bytes), ip));
    assert(ip.is_v6 && ip.dst == dst && ip.low32(ip.dst) == 0x0a000003 && ip.dport == 53);
    assert(ip.peer_address(0x0a000002, &pool) == vip6_from_vip4(pool, 0x0a000002));
    assert(ip.peer_address(0x0a000002, nullptr) == IpPacket::Address{});
    auto flow = ip.flow_hash();
    bytes[41] = 1;
    assert(parse_ip_packet(bytes, sizeof(bytes), ip) && ip.flow_hash() != flow);
    assert(ip.sport == 1);
    bytes[6] = IPPROTO_FRAGMENT;
    assert(parse_ip_packet(bytes, sizeof(bytes), ip) && ip.dport == 0);
}

static void test_malformed() {
    IpPacket ip;
    uint8_t bytes[40] = {0x45, 0, 0, 40};
    for (size_t n = 0; n < sizeof(bytes); ++n)
        assert(!parse_ip_packet(bytes, n, ip));
    bytes[0] = 0x44;  // IHL 小于最短头部
    assert(!parse_ip_packet(bytes, sizeof(bytes), ip));
    bytes[0] = 0x4f;  // IHL 超出报文
    assert(!parse_ip_packet(bytes, sizeof(bytes), ip));
    bytes[0] = 0x50;
    assert(!parse_ip_packet(bytes, sizeof(bytes), ip));
    bytes[0] = 0x60;
    for (size_t n = 0; n < sizeof(bytes); ++n)
        assert(!parse_ip_packet(bytes, n, ip));
    assert(parse_ip_packet(bytes, sizeof(bytes), ip));
    bytes[5] = 1;
    assert(!parse_ip_packet(bytes, sizeof(bytes), ip));
}

int main() {
    test_ipv4();
    test_ipv6();
    test_malformed();
    std::puts("test_ip_packet: all tests PASSED");
}
