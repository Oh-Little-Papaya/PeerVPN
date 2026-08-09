// 配置文件解析器 + --config 集成单元测试（改进 19，覆盖 src/configfile.cpp / src/config.cpp）
#include <cassert>
#include <cstdio>
#include <fstream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>
#include <unistd.h>

#include "../src/config.h"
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

// 配置文件里的非法值（坏布尔/坏 psk/标量写成数组）同样报错
static void test_config_bad_values() {
    bool threw = false;
    try {
        run_args({"peervpn", "edge", "--config",
                  write_conf("badbool.conf", "supernode = [\"1.1.1.1:9000\"]\nexit_node = yes\n")});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);

    threw = false;
    try {
        run_args({"peervpn", "edge", "--config",
                  write_conf("badpsk.conf", "supernode = [\"1.1.1.1:9000\"]\npsk = zz\n")});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);

    threw = false;
    try {
        run_args({"peervpn", "edge", "--config",
                  write_conf("badarr.conf", "supernode = \"1.1.1.1:9000\"\n")});  // 须为数组
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);

    // edge 缺 supernode（配置文件也没给）仍然报错
    threw = false;
    try {
        run_args({"peervpn", "edge", "--config", write_conf("nosn.conf", "name = x\n")});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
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
    // 非法值全部抛 invalid_argument
    bool threw = false;
    try {
        run_args({"peervpn", "edge", "--supernode", "1.2.3.4:9000", "--sn-fingerprint", fp128});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);  // 指纹非 64hex
    threw = false;
    try {
        run_args({"peervpn", "edge", "--supernode", "1.2.3.4:9000", "--sn-fingerprint",
                  "1.2.3.4:9000"});  // 缺 =指纹
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
    threw = false;
    try {
        run_args({"peervpn", "supernode", "--sn-fingerprint", "1.2.3.4:9000=" + fp64});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);  // --sn-fingerprint 是 edge 参数
    threw = false;
    try {
        run_args({"peervpn", "edge", "--supernode", "1.2.3.4:9000", "--show-fingerprint"});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);  // --show-fingerprint 是 supernode 参数
    threw = false;
    try {
        run_args({"peervpn", "edge", "--config",
                  write_conf("badfp.conf", "supernode = [\"1.2.3.4:9000\"]\n"
                                           "sn_fingerprint = [\"bad\"]\n")});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);  // 配置文件里的坏指纹同样报错
}

// 改进 24：[acl] 节集成——edge 生效（规则原文/默认策略进 Config，合法性加载时校验），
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
        assert(cfg.acl_configured);
        assert(cfg.acl_default == "accept");
        assert(cfg.acl_rules.size() == 3);
        assert(cfg.acl_rules[1] == "* -> 10.0.0.4:22");
    }
    // supernode 角色忽略 [acl]（中继不解密 DATA，无执行点）
    {
        Config cfg = run_args({"peervpn", "supernode", "--config", conf});
        assert(!cfg.acl_configured);
        assert(cfg.acl_rules.empty());
    }
    // 畸形规则 / 非法 default 加载即报错
    bool threw = false;
    try {
        run_args({"peervpn", "edge", "--config",
                  write_conf("badacl1.conf", "supernode = [\"1.1.1.1:9000\"]\n"
                                             "[acl]\nallow = [\"10.0.0.2\"]\n")});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
    threw = false;
    try {
        run_args({"peervpn", "edge", "--config",
                  write_conf("badacl2.conf", "supernode = [\"1.1.1.1:9000\"]\n"
                                             "[acl]\ndefault = \"drop\"\n")});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
    // allow 写成标量同样报错
    threw = false;
    try {
        run_args({"peervpn", "edge", "--config",
                  write_conf("badacl3.conf", "supernode = [\"1.1.1.1:9000\"]\n"
                                             "[acl]\nallow = \"* -> 10.0.0.4\"\n")});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw);
}

int main() {
    char tmpl[] = "/tmp/pvpn-test-config-XXXXXX";
    const char* dir = mkdtemp(tmpl);
    assert(dir != nullptr);
    g_tmpdir = dir;

    test_parser_basic();
    test_parser_v6_listen_scalar();
    test_parser_duplicate_key();
    test_parser_malformed();
    test_config_file_integration();
    test_config_bad_values();
    test_sn_fingerprint_args();
    test_acl_config();
    std::printf("test_config PASSED\n");
    return 0;
}
