// 模拟命令执行结果，覆盖部分失败、既有规则和撤销顺序。测试不更改主机网络。
#include "../src/network_rules.h"

#include <cassert>
#include <cstdio>

using namespace pvpn;

struct FakeRunner {
    std::vector<NetworkCommand> calls;
    size_t fail_at = 0;
    bool existing_nat = false;

    bool operator()(const NetworkCommand& args) {
        calls.push_back(args);
        if (args.at(3) == "-C") return existing_nat;
        return calls.size() != fail_at;
    }
};

static void test_exit() {
    for (size_t fail = 1; fail <= 3; ++fail) {
        FakeRunner run;
        NetworkRules rules(std::ref(run));
        assert(rules.use_exit(false, "10.0.0.0/24", "pvpn0"));
        auto& calls = run.calls;
        assert(calls.size() == 3);
        auto v4 = calls;
        calls.clear();
        run.fail_at = fail;
        assert(!rules.use_exit(true, "fd00:10::/64", "pvpn0"));
        assert(calls.size() == fail + fail - 1);
        for (size_t i = 0; i < fail - 1; ++i) {
            auto del = calls[fail - 2 - i];
            del[3] = "del";
            assert(del[1] == "-6" && calls[fail + i] == del);
        }
        calls.clear();
        run.fail_at = 0;
        rules.clear();
        rules.clear();
        assert(calls.size() == 3);
        for (size_t i = 0; i < v4.size(); ++i) {
            auto del = v4[2 - i];
            del[3] = "del";
            assert(calls[i] == del);
        }
        assert(calls.back() == NetworkCommand({"ip", "-4", "route", "del", "default", "dev",
                                                "pvpn0", "table", "100"}));
    }
}

static void test_masquerade() {
    FakeRunner run;
    NetworkRules rules(std::ref(run));
    run.existing_nat = true;
    assert(rules.masquerade(false, "10.0.0.0/24"));
    rules.clear();
    assert(run.calls.size() == 1 && run.calls[0][3] == "-C");
    run.existing_nat = false;
    assert(rules.masquerade(true, "fd00:1::/64", "fd00:2::/64"));
    rules.clear();
    assert(run.calls.size() == 4 && run.calls[2][3] == "-A");
    assert(run.calls[3] == NetworkCommand({"ip6tables", "-t", "nat", "-D", "POSTROUTING", "-s",
                                           "fd00:1::/64", "-d", "fd00:2::/64", "-j", "MASQUERADE"}));
}

static void test_subnets() {
    FakeRunner run;
    NetworkRules rules(std::ref(run));
    auto& calls = run.calls;
    run.fail_at = 2;
    assert(!rules.add_subnet(false, "192.168.1.0/24", "pvpn0"));
    assert(calls.size() == 3 && calls.back()[3] == "del");
    calls.clear();
    run.fail_at = 0;
    assert(rules.add_subnet(false, "192.168.1.0/24", "pvpn0"));
    assert(rules.add_subnet(false, "192.168.1.0/24", "pvpn0"));
    assert(rules.add_subnet(false, "192.168.2.0/24", "pvpn0"));
    assert(calls.size() == 4);  // 两个网段共用两条策略规则
    rules.remove_subnet(false, "192.168.1.0/24", "pvpn0");
    rules.remove_subnet(false, "192.168.1.0/24", "pvpn0");
    rules.remove_subnet(false, "192.168.3.0/24", "pvpn0");
    assert(calls.size() == 5 && calls.back()[4] == "192.168.1.0/24");
    assert(rules.add_vpn_route("10.1.0.2/32", "tun;test"));
    assert(calls.back().size() == 7 && calls.back()[6] == "tun;test");
    rules.clear();
    assert(calls.size() == 10 && calls[7][4] == "192.168.2.0/24");
}

int main() {
    test_exit();
    test_masquerade();
    test_subnets();
    std::puts("test_network_rules: all tests PASSED");
}
