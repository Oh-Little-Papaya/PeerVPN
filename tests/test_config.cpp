// 配置文件解析器 + --config 集成单元测试（改进 19，覆盖 src/configfile.cpp / src/config.cpp）
#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>
#include <unistd.h>

#include "../src/config.h"
#include "../src/crypto.h"
#include "../src/configfile.h"

using namespace pvpn;

static std::string g_tmpdir;

static std::string write_conf(const std::string& name, const std::string& content) {
    std::string path = g_tmpdir + "/" + name;
    std::ofstream out(path, std::ios::trunc);
    out << content;
    out.close();
    return path;
}

// ConfFile -> "section.key" -> ConfValue，便于断言
static std::map<std::string, ConfValue> to_map(const ConfFile& cf) {
    std::map<std::string, ConfValue> m;
    cf.for_each([&](const std::string& sec, const std::string& key, const ConfValue& v) {
        m[sec + "." + key] = v;
    });
    return m;
}

// argv 风格调用 parse_args
static Config run_args(std::vector<std::string> args) {
    std::vector<char*> av;
    for (auto& s : args) av.push_back(s.data());
    return parse_args(static_cast<int>(av.size()), av.data());
}

// 期望解析抛 invalid_argument
static void expect_bad(const std::string& name, const std::string& content) {
    bool threw = false;
    try {
        parse_config_file(write_conf(name, content));
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    if (!threw) std::fprintf(stderr, "expect parse failure: %s\n", name.c_str());
    assert(threw);
}

// 基础语法：裸值/引号/注释/节/数组
static void test_parser_basic() {
    ConfFile cf = parse_config_file(write_conf("basic.conf", R"(
# 整行注释
listen = 0.0.0.0:9000   # 行内注释
pool = "10.99.0.0/16"
name = "has # inside"   # 引号内的 # 不是注释
relay_only = true
supernode = ["1.2.3.4:9000", "[2001:db8::1]:9000"]

[edge]
tun = pvpn9
empty_arr = []
)"));
    auto m = to_map(cf);
    assert(m.size() == 7);
    assert(m[".listen"].str == "0.0.0.0:9000");
    assert(m[".pool"].str == "10.99.0.0/16");
    assert(m[".name"].str == "has # inside");
    assert(m[".relay_only"].str == "true");
    assert(m[".supernode"].is_array);
    assert(m[".supernode"].arr.size() == 2);
    assert(m[".supernode"].arr[1] == "[2001:db8::1]:9000");
    assert(m["edge.tun"].str == "pvpn9");
    assert(m["edge.empty_arr"].is_array && m["edge.empty_arr"].arr.empty());
}

// 以 [ 开头的标量（v6 监听地址）不误判为数组
static void test_parser_v6_listen_scalar() {
    ConfFile cf = parse_config_file(write_conf("v6.conf", "listen = [::]:9000\n"));
    auto m = to_map(cf);
    assert(!m[".listen"].is_array);
    assert(m[".listen"].str == "[::]:9000");
}

// 同 key 重复出现后者覆盖前者
static void test_parser_duplicate_key() {
    ConfFile cf = parse_config_file(write_conf("dup.conf", "pool = 10.0.0.0/24\npool = 10.9.0.0/24\n"));
    auto m = to_map(cf);
    assert(m.size() == 1);
    assert(m[".pool"].str == "10.9.0.0/24");
}

// 畸形输入全部抛 invalid_argument
static void test_parser_malformed() {
    expect_bad("m1.conf", "no equals sign\n");
    expect_bad("m2.conf", "key =\n");                        // 缺值
    expect_bad("m3.conf", "bad key = 1\n");                  // key 含空格
    expect_bad("m4.conf", "key = \"unterminated\n");         // 引号未闭合
    expect_bad("m5.conf", "arr = [unquoted]\n");             // 数组元素未带引号
    expect_bad("m6.conf", "arr = [\"a\" \"b\"]\n");          // 数组缺逗号
    expect_bad("m7.conf", "key = two words\n");              // 裸值含空格
    expect_bad("m8.conf", "[bad section]\nx = 1\n");         // 节名含空格
    expect_bad("m9.conf", "[unclosed\nx = 1\n");             // 节头未闭合
    // 文件不存在
    bool threw = false;
    try {
        parse_config_file(g_tmpdir + "/no-such.conf");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
}

// --config 集成：配置文件提供默认值，CLI 覆盖同名项；[edge]/[supernode] 节按角色过滤
static void test_config_file_integration() {
    std::string conf = write_conf("edge.conf", R"(
supernode = ["172.32.0.2:9000", "172.32.0.3:9000"]
name = "cfg-name"
data_dir = "/data"
exit_node = true

[edge]
tun = pvpn7
unknown_key = 1   # 未知 key 告警忽略，不报错

[supernode]
listen = 1.2.3.4:9000   # 其他角色的节不生效
)");

    // 纯配置文件启动 edge
    {
        Config cfg = run_args({"peervpn", "edge", "--config", conf});
        assert(cfg.supernodes.size() == 2);
        assert(cfg.supernodes[0] == "172.32.0.2:9000");
        assert(cfg.name == "cfg-name");
        assert(cfg.data_dir == "/data");
        assert(cfg.exit_node);
        assert(cfg.tun_name == "pvpn7");       // [edge] 节生效
        assert(cfg.listen == "0.0.0.0:9000");  // [supernode] 节未污染
    }
    // CLI 覆盖标量；CLI --supernode 整体替换配置文件数组
    {
        Config cfg = run_args({"peervpn", "edge", "--config", conf, "--name", "cli-name",
                               "--supernode", "9.9.9.9:9000", "--status-socket", "/tmp/x.sock"});
        assert(cfg.name == "cli-name");
        assert(cfg.supernodes.size() == 1 && cfg.supernodes[0] == "9.9.9.9:9000");
        assert(cfg.status_socket == "/tmp/x.sock");
        assert(cfg.exit_node);  // 未覆盖的项保留配置文件的值
    }
    // supernode 角色：[supernode] 节生效、[edge] 节不生效
    {
        Config cfg = run_args({"peervpn", "supernode", "--config", conf});
        assert(cfg.listen == "1.2.3.4:9000");
        assert(cfg.tun_name == "pvpn0");  // 默认值，[edge] 节未生效
        assert(cfg.pool == "10.0.0.0/24");
    }
}

static std::string args_error(std::vector<std::string> args) {
    try {
        run_args(args);
    } catch (const std::invalid_argument& e) {
        return e.what();
    }
    assert(false);
    return {};
}

// 配置文件的值类型、语法错误应指出具体字段。
static void expect_config_error(const std::string& body, const std::string& key) {
    auto conf = write_conf("invalid.conf", "supernode = [\"1.1.1.1:9000\"]\n" + body);
    auto msg = args_error({"peervpn", "edge", "--config", conf});
    assert(msg.find(key) != std::string::npos);
}

static void test_config_bad_values() {
    expect_config_error("exit_node = yes", "exit_node");
    expect_config_error("psk = zz", "psk");
    expect_config_error("tun = [\"pvpn0\"]", "tun");
    expect_config_error("route = \"10.0.0.0/24\"", "route");
    auto conf = write_conf("nosn.conf", "name = x\n");
    assert(!args_error({"peervpn", "edge", "--config", conf}).empty());
}

// 改进 21：--sn-fingerprint / --show-fingerprint 解析（CLI、配置文件、非法值）
static void test_sn_fingerprint_args() {
    std::string fp128(128, 'a');  // 非法：不是 64hex
    std::string fp64(64, 'a');
    // CLI 解析
    {
        Config cfg = run_args({"peervpn", "edge", "--supernode", "1.2.3.4:9000",
                               "--sn-fingerprint", "1.2.3.4:9000=" + fp64});
        assert(cfg.sn_fingerprints.size() == 1);
        assert(cfg.sn_fingerprints[0] == "1.2.3.4:9000=" + fp64);
    }
    // 配置文件数组 + CLI 整体替换
    {
        std::string conf = write_conf("fp.conf", "supernode = [\"1.2.3.4:9000\"]\n"
                                                 "sn_fingerprint = [\"1.2.3.4:9000=" + fp64 + "\"]\n");
        Config cfg = run_args({"peervpn", "edge", "--config", conf});
        assert(cfg.sn_fingerprints.size() == 1);
        Config cfg2 = run_args({"peervpn", "edge", "--config", conf, "--sn-fingerprint",
                                "5.6.7.8:9000=" + fp64});
        assert(cfg2.sn_fingerprints.size() == 1);
        assert(cfg2.sn_fingerprints[0] == "5.6.7.8:9000=" + fp64);
    }
    // supernode --show-fingerprint
    {
        Config cfg = run_args({"peervpn", "supernode", "--show-fingerprint"});
        assert(cfg.show_fingerprint);
    }
    for (const auto& spec : {fp128, "1.2.3.4:9000=" + fp128, std::string("1.2.3.4:9000")}) {
        assert(args_error({"peervpn", "edge", "1.2.3.4", "--sn-fingerprint", spec})
                   .find("--sn-fingerprint") != std::string::npos);
    }
    assert(!args_error({"peervpn", "supernode", "--sn-fingerprint", "1.2.3.4:9000=" + fp64}).empty());
    assert(!args_error({"peervpn", "edge", "1.2.3.4", "--show-fingerprint"}).empty());
    expect_config_error("sn_fingerprint = [\"bad\"]", "sn_fingerprint");
}

// 改进 24：[acl] 节集成——edge 生效（规则和策略直接编译到 Config），
// supernode 忽略；畸形规则/非法 default 抛 invalid_argument
static void test_acl_config() {
    std::string conf = write_conf("acl.conf", R"(
supernode = ["172.33.0.2:9000"]

[acl]
default = "accept"
allow = ["10.0.0.2 -> 10.0.0.3", "* -> 10.0.0.4:22", "10.0.0.0/24 -> 192.168.50.0/24"]
unknown_acl_key = 1   # 未知 key 告警忽略，不报错
)");
    {
        Config cfg = run_args({"peervpn", "edge", "--config", conf});
        assert(cfg.acl.configured);
        assert(cfg.acl.default_accept);
        assert(cfg.acl.rules.size() == 3);
        assert(cfg.acl.rules[1].has_port && cfg.acl.rules[1].port == 22);
        assert(cfg.acl.rules[1].src.any && cfg.acl.rules[1].dst.net[3] == 4);
        assert(cfg.acl.rules[2].dst.prefix == 24);
    }
    // supernode 角色忽略 [acl]（中继不解密 DATA，无执行点）
    {
        Config cfg = run_args({"peervpn", "supernode", "--config", conf});
        assert(!cfg.acl.configured);
        assert(cfg.acl.rules.empty());
    }
    for (const auto* body : {"[acl]", "[acl]\n# no rules\n[edge]\nname = test"}) {
        auto path = write_conf("empty-acl.conf", body);
        auto edge = run_args({"peervpn", "edge", "192.0.2.1", "--config", path});
        assert(edge.acl.configured && !edge.acl.default_accept && edge.acl.rules.empty());
        assert(!edge.acl.allow(false, {}, false, {}, 22));
        assert(!run_args({"peervpn", "supernode", "--config", path}).acl.configured);
    }
    auto path = write_conf("absent-acl.conf", "# [acl]\n");
    assert(!run_args({"peervpn", "edge", "192.0.2.1", "--config", path}).acl.configured);
    expect_config_error("[acl]\nallow = [\"10.0.0.2\"]", "acl.allow");
    expect_config_error("[acl]\ndefault = \"drop\"", "acl.default");
    expect_config_error("[acl]\nallow = \"* -> 10.0.0.4\"", "acl.allow");
}

// CLI 先收集再覆盖，--config 出现在中间或末尾也不改变优先级。
static void test_option_precedence() {
    const std::string conf = write_conf("options.conf", R"(
data_dir = "/common"
[edge]
supernode = ["10.1.2.3:9000"]
route = ["10.2.0.0/16"]
route_snat = true
symmetric_spray = false
exit_via = "10.0.0.2"
[supernode]
listen = [::]:9000
pool_v6 = fd00:10::/64
[acl]
allow = ["* -> 10.0.0.4:22"]
)");
    auto cfg = run_args({"peervpn", "edge", "--route", "10.9.0.0/16", "--route-snat",
                         "--config", conf, "--route", "fd00:1::/64", "--no-route-snat",
                         "--symmetric-spray", "--supernode", "10.1.2.4:9000",
                         "--supernode", "[2001:db8::1]:9000", "--psk", std::string(64, 'A')});
    assert(!cfg.route_snat && cfg.symmetric_spray);
    assert(cfg.use_exit && cfg.exit_via == "10.0.0.2");
    assert(cfg.supernodes == std::vector<std::string>({"10.1.2.4:9000", "[2001:db8::1]:9000"}));
    assert(cfg.routes == std::vector<std::string>({"10.9.0.0/16", "fd00:1::/64"}));
    assert(cfg.psk && cfg.psk->front() == 0xaa && cfg.psk->back() == 0xaa);
    assert(cfg.acl.configured && !cfg.acl.default_accept);
    std::array<uint8_t, 16> src{10, 0, 0, 3}, dst{10, 0, 0, 4};
    assert(cfg.acl.allow(false, src, false, dst, 22));
    assert(!cfg.acl.allow(false, src, false, dst, 80));

    auto sn = run_args({"peervpn", "supernode", "--pool-v6", "fd00:20::/64", "--config", conf});
    assert(sn.data_dir == "/common" && sn.listen == "[::]:9000" && sn.pool_v6 == "fd00:20::/64");
    assert(!sn.acl.configured && sn.routes.empty());
    auto edge = run_args({"peervpn", "edge", "--no-symmetric-spray", "--config", conf});
    assert(edge.route_snat && !edge.symmetric_spray && edge.routes.size() == 1);

    auto placeholder = write_conf("override.conf", R"(supernode = ["placeholder"])");
    auto replacement = run_args({"peervpn", "edge", "192.0.2.1", "--config", placeholder});
    assert(replacement.supernodes == std::vector<std::string>{"192.0.2.1:9000"});
    assert(run_args({"peervpn", "supernode", "--config", placeholder}).role == Role::Supernode);
    assert(!args_error({"peervpn", "edge", "--config", placeholder}).empty());
    auto pins = write_conf("override-pin.conf", R"(sn_fingerprint = ["placeholder"])");
    auto pinned = run_args({"peervpn", "edge", "--config", pins, "--supernode", "192.0.2.1",
                            "--sn-fingerprint", "192.0.2.1=" + std::string(64, 'b')});
    assert(pinned.sn_fingerprints == std::vector<std::string>{"192.0.2.1:9000=" + std::string(64, 'b')});
}

static void test_quick_start() {
    auto sn = run_args({"peervpn", "supernode"});
    assert(sn.listen == "0.0.0.0:9000" && sn.pool == "10.0.0.0/24");
    const std::map<std::string, std::string> addresses = {
        {"192.0.2.1", "192.0.2.1:9000"},
        {"192.0.2.1:9001", "192.0.2.1:9001"},
        {"2001:db8::1", "[2001:db8::1]:9000"},
        {"[2001:db8::1]", "[2001:db8::1]:9000"},
        {"[2001:db8::1]:9001", "[2001:db8::1]:9001"},
    };
    for (const auto& [input, expected] : addresses) {
        auto conf = write_conf("simple.conf", "supernode = \"" + input + "\"\n");
        auto simple = run_args({"peervpn", "edge", input});
        auto flags = run_args({"peervpn", "edge", "--supernode", input});
        auto file = run_args({"peervpn", "edge", "--config", conf});
        assert(simple.supernodes == std::vector<std::string>{expected});
        assert(flags.supernodes == simple.supernodes && file.supernodes == simple.supernodes);
    }
    auto conf = write_conf("many.conf", R"(supernode = ["192.0.2.1", "::1"])");
    auto file = run_args({"peervpn", "edge", "--config", conf});
    assert(file.supernodes == std::vector<std::string>({"192.0.2.1:9000", "[::1]:9000"}));
    auto override = run_args({"peervpn", "edge", "192.0.2.2", "--config", conf,
                              "--supernode", "192.0.2.3", "--sn-fingerprint",
                              "192.0.2.2=" + std::string(64, 'a')});
    assert(override.supernodes == std::vector<std::string>({"192.0.2.2:9000", "192.0.2.3:9000"}));
    assert(override.sn_fingerprints.at(0) == "192.0.2.2:9000=" + std::string(64, 'a'));
    for (const auto* bad : {"", "host", "1.2.3.4:", "1.2.3.4:0", "1.2.3.4:65536", "[::1"})
        assert(args_error({"peervpn", "edge", bad}).find("--supernode") != std::string::npos);
    assert(!args_error({"peervpn", "supernode", "192.0.2.1"}).empty());
}

static void test_help_and_errors() {
    assert(usage().find("peervpn edge") != std::string::npos);
    assert(usage("status").find("--socket") != std::string::npos);
    assert(usage("edge").find("--no-route-snat") != std::string::npos);
    assert(usage("edge").find("--pool") == std::string::npos);
    assert(usage("supernode").find("--pool-v6") != std::string::npos);
    assert(usage("supernode").find("--route") == std::string::npos);
    assert(args_error({"peervpn", "edge", "--supernode", "--relay-only"})
               .find("missing value for --supernode") != std::string::npos);
    assert(args_error({"peervpn", "edge", "--bad-flag"}).find("--bad-flag") != std::string::npos);
    auto error = args_error({"peervpn", "supernode", "--psk", "sensitive-key"});
    assert(error.find("--psk") != std::string::npos && error.find("sensitive-key") == std::string::npos);
    assert(args_error({"peervpn", "supernode", "--psk=sensitive-key"}).find("sensitive-key")
           == std::string::npos);
    assert(args_error({"peervpn", "--psk=sensitive-key"}).find("sensitive-key") == std::string::npos);
    auto conf = write_conf("typed.conf", "[edge]\nroute_snat = off\n");
    assert(args_error({"peervpn", "edge", "--config", conf}).find("typed.conf:2: edge.route_snat")
           != std::string::npos);
}

static void test_init_network() {
    auto path = g_tmpdir + "/peervpn.conf";
    init_network("192.0.2.1", g_tmpdir, path);
    struct stat info{};
    assert(stat(path.c_str(), &info) == 0 && (info.st_mode & 0777) == 0600);
    // 旧版 edge 只接受数组，生成的文件也应能用于滚动升级。
    assert(to_map(parse_config_file(path)).at("edge.supernode").is_array);
    auto server = run_args({"peervpn", "supernode", "--config", path});
    auto client = run_args({"peervpn", "edge", "--config", path});
    assert(server.listen == "0.0.0.0:9000");
    assert(server.psk && client.psk == server.psk);
    assert(client.supernodes == std::vector<std::string>{"192.0.2.1:9000"});
    auto pin = pubkey_hex(load_or_create_identity(g_tmpdir).pk);
    assert(client.sn_fingerprints == std::vector<std::string>{"192.0.2.1:9000=" + pin});
    bool refused = false;
    try {
        init_network("192.0.2.2", g_tmpdir, path);
    } catch (const std::runtime_error&) {
        refused = true;
    }
    assert(refused && run_args({"peervpn", "edge", "--config", path}).psk == server.psk);
    auto v6 = g_tmpdir + "/init-v6.conf";
    init_network("[2001:db8::1]:9090", g_tmpdir, v6);
    assert(run_args({"peervpn", "supernode", "--config", v6}).listen == "[::]:9090");
    assert(run_args({"peervpn", "edge", "--config", v6}).supernodes.front() == "[2001:db8::1]:9090");
}

int main() {
    char tmpl[] = "/tmp/pvpn-test-config-XXXXXX";
    const char* dir = mkdtemp(tmpl);
    assert(dir != nullptr);
    g_tmpdir = dir;

    auto file = write_conf("workers.conf", "[edge]\nsupernode = 127.0.0.1\nworkers = 3\n");
    assert(run_args({"peervpn", "edge", "--config", file}).workers == 3);
    assert(run_args({"peervpn", "edge", "--config", file, "--workers", "8"}).workers == 8);
    assert(run_args({"peervpn", "edge", "127.0.0.1"}).workers == 1);
    for (auto bad : {"0", "-2", "9", "1x", "1000000000000"}) {
        try {
            run_args({"peervpn", "edge", "127.0.0.1", "--workers", bad});
            assert(false);
        } catch (const std::invalid_argument&) {}
    }
    try {
        run_args({"peervpn", "supernode", "--workers", "2"});
        assert(false);
    } catch (const std::invalid_argument&) {}
    test_parser_basic();
    test_parser_v6_listen_scalar();
    test_parser_duplicate_key();
    test_parser_malformed();
    test_config_file_integration();
    test_config_bad_values();
    test_sn_fingerprint_args();
    test_acl_config();
    test_option_precedence();
    test_help_and_errors();
    test_quick_start();
    test_init_network();
    std::filesystem::remove_all(g_tmpdir);
    std::printf("test_config PASSED\n");
    return 0;
}
