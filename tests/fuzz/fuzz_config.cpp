// fuzz 目标：配置文件解析（configfile）——手写 TOML 子集解析器；
// 解析成功后模仿 config.cpp 的应用逻辑处理 [acl] 节（规则/默认策略校验）。
// 解析器只接受文件路径，每次迭代把输入写入临时文件（与崩溃文件同目录）。

#include "fuzz_common.h"

#include "acl.h"
#include "configfile.h"

using namespace pvpn;

static std::string g_tmp_path;  // 每进程一个临时文件

static void fn(const uint8_t* d, size_t n) {
    {
        FILE* f = std::fopen(g_tmp_path.c_str(), "wb");
        if (f == nullptr) return;
        if (n > 0) (void)std::fwrite(d, 1, n, f);
        std::fclose(f);
    }
    try {
        ConfFile cf = parse_config_file(g_tmp_path);
        cf.for_each([](const std::string& sec, const std::string& key, const ConfValue& v) {
            if (sec == "acl") {  // 与 config.cpp 的 [acl] 处理一致
                if (key == "allow" && v.is_array) {
                    for (const auto& r : v.arr) {
                        AclRule rule;
                        acl_parse_rule(r, rule);
                    }
                } else if (key == "default" && !v.is_array) {
                    bool accept = false;
                    acl_parse_default(v.str, accept);
                }
            }
        });
    } catch (const std::exception&) {
        // 畸形配置抛 invalid_argument 是正常拒绝路径，不是 bug
    }
}

static std::vector<std::vector<uint8_t>> make_seeds() {
    const char* texts[] = {
        // edge 全量配置（含 [acl] 节）
        "supernode = [\"1.2.3.4:9000\", \"[2001:db8::1]:9000\"]\n"
        "tun = \"pvpn0\"\n"
        "data_dir = \"/var/lib/peervpn\"\n"
        "use_exit = true\n"
        "route = [\"192.168.1.0/24\", \"fd00:50::/64\"]\n"
        "psk = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\n"
        "[acl]\n"
        "default = \"deny\"\n"
        "allow = [\"10.0.0.2 -> 10.0.0.3\", \"* -> 10.0.0.4:22\", \"* -> [fd00:10::4]:22\"]\n",
        // supernode 节 + 注释 + 覆盖
        "# comment\ntun = \"a\" # trailing\n[supernode]\nlisten = \"[::]:9000\"\n"
        "pool = \"10.0.0.0/24\"\npool_v6 = \"fd00:10::/64\"\npool = \"10.99.0.0/16\"\n",
        // 边界：空文件、只有注释、无引号标量、空数组、畸形行
        "",
        "# nothing here\n",
        "name = bare\nrelay_only = false\nsupernode = []\n",
        "key without value\n[unclosed\n= novalue\n\"quoted\" = \"x\"\n",
    };
    std::vector<std::vector<uint8_t>> seeds;
    for (const char* t : texts)
        seeds.emplace_back(t, t + std::strlen(t));
    return seeds;
}

int main(int argc, char** argv) {
    const char* dir = std::getenv("FUZZ_CRASH_DIR");
    g_tmp_path = std::string(dir != nullptr && *dir != '\0' ? dir : "fuzz-crashes") +
                 "/fuzz-config-input.toml";
    int rc = fuzz::run(argc, argv, "config", make_seeds(), fn);
    std::remove(g_tmp_path.c_str());
    return rc;
}
