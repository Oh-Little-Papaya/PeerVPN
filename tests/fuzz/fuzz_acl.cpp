// fuzz 目标：ACL 规则解析（acl）——acl_parse_rule / acl_parse_default 文本解析；
// 规则解析成功时构造 Acl 并用输入字节派生的地址跑匹配（覆盖 endpoint_match 位运算）。

#include "fuzz_common.h"

#include "acl.h"

using namespace pvpn;

static void fn(const uint8_t* d, size_t n) {
    std::string s(reinterpret_cast<const char*>(d), n);
    AclRule rule;
    if (acl_parse_rule(s, rule)) {
        Acl acl;
        acl.configured = true;
        acl.default_accept = false;
        acl.rules.push_back(rule);
        // 用输入前 32 字节派生源/目的地址（v4/v6 两种解释都跑）
        std::array<uint8_t, 16> src{}, dst{};
        for (size_t i = 0; i < 16 && i < n; i++) src[i] = d[i];
        for (size_t i = 0; i < 16 && i + 16 < n; i++) dst[i] = d[i + 16];
        uint16_t port = n >= 34 ? static_cast<uint16_t>((d[32] << 8) | d[33]) : 0;
        acl.allow(false, src, false, dst, port);
        acl.allow(true, src, true, dst, port);
        acl.allow(false, src, true, dst, port);  // v4 源 v6 目的（跨族不命中路径）
    }
    bool accept = false;
    acl_parse_default(s, accept);
}

static std::vector<std::vector<uint8_t>> make_seeds() {
    const char* texts[] = {
        "10.0.0.2 -> 10.0.0.3",
        "10.0.0.0/24 -> 192.168.50.0/24",
        "* -> 10.0.0.4:22",
        "* -> [fd00:10::4]:22",
        "fd00:10::/64 -> *",
        "[fd00:10::]/64 -> 10.0.0.0/24:65535",
        "  *  ->  *  ",
        "accept",
        "deny",
    };
    std::vector<std::vector<uint8_t>> seeds;
    for (const char* t : texts)
        seeds.emplace_back(t, t + std::strlen(t));
    return seeds;
}

int main(int argc, char** argv) {
    return fuzz::run(argc, argv, "acl", make_seeds(), fn);
}
