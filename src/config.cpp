#include "config.h"

#include <cstring>
#include <stdexcept>
#include <string>

#include "acl.h"
#include "configfile.h"
#include "log.h"

namespace pvpn {

static const char* kUsage = R"(usage:
  peervpn supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 [--pool-v6 fd00:10::/64] [--data-dir /var/lib/peervpn] [--psk <hex64>]
  peervpn supernode --show-fingerprint [--data-dir /var/lib/peervpn]   打印 supernode 公钥指纹（64hex）后退出
  peervpn edge --supernode <ip>:9000 [--supernode [2001:db8::1]:9000 ...] --tun pvpn0 [--name edge1] [--data-dir /var/lib/peervpn] [--relay-only]
               [--sn-fingerprint <ip:port>=<hex64> ...] [--exit-node [--exit-probe <ip>]] [--use-exit | --exit-via <vip>]
               [--route <cidr> ... [--no-route-snat]] [--no-symmetric-spray] [--psk <hex64>]
  peervpn status [--socket <path>]   查询运行中节点的状态（默认 socket <data-dir>/peervpn.sock）

通用选项：--config <file>（配置文件，命令行同名项覆盖之；访问控制见配置文件 [acl] 节，README 有示例）、--status-socket <path>（"off" 关闭）
)";

// 64 个 hex 字符 -> 32B PSK
static bool parse_psk(const std::string& hex, std::array<uint8_t, 32>& out) {
    if (hex.size() != 64) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < out.size(); i++) {
        int hi = nib(hex[2 * i]), lo = nib(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

// 改进 21：--sn-fingerprint 的基础格式校验 "<addr>=<64hex>"（指纹部分复用 64hex 校验；
// addr 的合法性及其与 --supernode 的对应关系在 edge 启动时校验）
static bool parse_fingerprint_spec(const std::string& spec) {
    auto eq = spec.rfind('=');
    if (eq == std::string::npos || eq == 0) return false;
    std::array<uint8_t, 32> fp{};
    return parse_psk(spec.substr(eq + 1), fp);
}

// 改进 19：把配置文件条目应用到 Config（[edge]/[supernode] 节只对本角色生效，顶层为公共项；
// 未知 key 告警忽略，畸形内容在 parse_config_file 已抛错）
static void apply_config_file(Config& cfg, const std::string& path) {
    ConfFile cf = parse_config_file(path);
    const char* role_sec = cfg.role == Role::Edge ? "edge" : "supernode";
    cf.for_each([&](const std::string& sec, const std::string& key, const ConfValue& v) {
        // 改进 24：[acl] 节（仅 edge 生效；supernode 中继不解密 DATA，无执行点）。
        // 规则合法性在加载时即校验（启动期快速报错，与 psk 一致）
        if (sec == "acl") {
            if (cfg.role != Role::Edge) return;
            cfg.acl_configured = true;
            if (key == "allow") {
                if (!v.is_array)
                    throw std::invalid_argument("config key 'acl.allow' expects an array of strings");
                for (const auto& r : v.arr) {
                    AclRule rule;
                    if (!acl_parse_rule(r, rule))
                        throw std::invalid_argument("invalid acl allow rule: " + r);
                }
                cfg.acl_rules = v.arr;
            } else if (key == "default") {
                if (v.is_array)
                    throw std::invalid_argument("config key 'acl.default' expects a scalar value");
                bool accept = false;
                if (!acl_parse_default(v.str, accept))
                    throw std::invalid_argument("invalid acl default (expect accept/deny): " + v.str);
                cfg.acl_default = v.str;
            } else {
                log(LogLevel::Warn, "config: unknown key '%s' (section [acl]), ignored",
                    key.c_str());
            }
            return;
        }
        if (!sec.empty() && sec != role_sec) return;  // 其他角色的节不生效
        auto scalar = [&]() -> const std::string& {
            if (v.is_array)
                throw std::invalid_argument("config key '" + key + "' expects a scalar value");
            return v.str;
        };
        auto boolean = [&]() -> bool {
            const std::string& s = scalar();
            if (s == "true") return true;
            if (s == "false") return false;
            throw std::invalid_argument("config key '" + key + "' expects true/false");
        };
        if (key == "listen") {
            cfg.listen = scalar();
        } else if (key == "pool") {
            cfg.pool = scalar();
        } else if (key == "pool_v6") {
            cfg.pool_v6 = scalar();
        } else if (key == "supernode") {
            if (!v.is_array)
                throw std::invalid_argument("config key 'supernode' expects an array of strings");
            cfg.supernodes = v.arr;
        } else if (key == "sn_fingerprint") {
            if (!v.is_array)
                throw std::invalid_argument(
                    "config key 'sn_fingerprint' expects an array of strings");
            for (const auto& s : v.arr) {
                if (!parse_fingerprint_spec(s))
                    throw std::invalid_argument(
                        "invalid config sn_fingerprint (expect <addr>=<64hex>): " + s);
            }
            cfg.sn_fingerprints = v.arr;
        } else if (key == "show_fingerprint") {
            cfg.show_fingerprint = boolean();
        } else if (key == "tun") {
            cfg.tun_name = scalar();
        } else if (key == "name") {
            cfg.name = scalar();
        } else if (key == "data_dir") {
            cfg.data_dir = scalar();
        } else if (key == "relay_only") {
            cfg.relay_only = boolean();
        } else if (key == "exit_node") {
            cfg.exit_node = boolean();
        } else if (key == "use_exit") {
            cfg.use_exit = boolean();
        } else if (key == "exit_via") {
            cfg.exit_via = scalar();
            if (!cfg.exit_via.empty()) cfg.use_exit = true;  // 与 CLI 一致：手动指定隐含使用出口
        } else if (key == "exit_probe") {
            cfg.exit_probe = scalar();
        } else if (key == "route") {
            if (!v.is_array)
                throw std::invalid_argument("config key 'route' expects an array of strings");
            cfg.routes = v.arr;
        } else if (key == "route_snat") {
            cfg.route_snat = boolean();
        } else if (key == "symmetric_spray") {
            cfg.symmetric_spray = boolean();
        } else if (key == "psk") {
            std::array<uint8_t, 32> key_bin{};
            if (!parse_psk(scalar(), key_bin))
                throw std::invalid_argument("invalid config psk (expect 64 hex chars)");
            cfg.psk = key_bin;
        } else if (key == "status_socket") {
            cfg.status_socket = scalar();
        } else {
            log(LogLevel::Warn, "config: unknown key '%s' (section [%s]), ignored", key.c_str(),
                sec.c_str());
        }
    });
    log(LogLevel::Info, "config file loaded: %s", path.c_str());
}

Config parse_args(int argc, char** argv) {
    if (argc < 2) throw std::invalid_argument(kUsage);

    Config cfg;
    std::string role = argv[1];
    if (role == "supernode") {
        cfg.role = Role::Supernode;
    } else if (role == "edge") {
        cfg.role = Role::Edge;
    } else {
        throw std::invalid_argument(kUsage);
    }

    // 改进 19：第一遍找 --config 先应用配置文件（命令行参数随后覆盖同名项）。
    // --supernode / --sn-fingerprint / --route 是数组：CLI 指定过时整体替换配置文件里的列表
    std::string conf_path;
    bool cli_has_supernode = false;
    bool cli_has_sn_fingerprint = false;
    bool cli_has_route = false;
    for (int i = 2; i < argc; i++) {
        if (std::string(argv[i]) == "--config" && i + 1 < argc) conf_path = argv[i + 1];
        if (std::string(argv[i]) == "--supernode") cli_has_supernode = true;
        if (std::string(argv[i]) == "--sn-fingerprint") cli_has_sn_fingerprint = true;
        if (std::string(argv[i]) == "--route") cli_has_route = true;
    }
    if (!conf_path.empty()) {
        apply_config_file(cfg, conf_path);
        if (cli_has_supernode) cfg.supernodes.clear();
        if (cli_has_sn_fingerprint) cfg.sn_fingerprints.clear();
        if (cli_has_route) cfg.routes.clear();
    }

    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&](const char* opt) -> std::string {
            if (i + 1 >= argc)
                throw std::invalid_argument(std::string("missing value for ") + opt + "\n" + kUsage);
            return argv[++i];
        };
        if (a == "--config") {
            next("--config");  // 已在第一遍处理，这里消费掉值
        } else if (a == "--status-socket") {
            cfg.status_socket = next("--status-socket");
        } else if (a == "--listen") {
            cfg.listen = next("--listen");
        } else if (a == "--pool") {
            cfg.pool = next("--pool");
        } else if (a == "--pool-v6") {
            cfg.pool_v6 = next("--pool-v6");
        } else if (a == "--supernode") {
            cfg.supernodes.push_back(next("--supernode"));
        } else if (a == "--sn-fingerprint") {
            std::string v = next("--sn-fingerprint");
            if (!parse_fingerprint_spec(v))
                throw std::invalid_argument(
                    "invalid --sn-fingerprint (expect <addr>=<64hex>): " + v);
            cfg.sn_fingerprints.push_back(v);
        } else if (a == "--show-fingerprint") {
            cfg.show_fingerprint = true;
        } else if (a == "--tun") {
            cfg.tun_name = next("--tun");
        } else if (a == "--name") {
            cfg.name = next("--name");
        } else if (a == "--data-dir") {
            cfg.data_dir = next("--data-dir");
        } else if (a == "--relay-only") {
            cfg.relay_only = true;
        } else if (a == "--exit-node") {
            cfg.exit_node = true;
        } else if (a == "--exit-probe") {
            cfg.exit_probe = next("--exit-probe");
        } else if (a == "--use-exit") {
            cfg.use_exit = true;
        } else if (a == "--exit-via") {
            cfg.exit_via = next("--exit-via");
            cfg.use_exit = true;  // 手动指定隐含使用出口
        } else if (a == "--route") {
            cfg.routes.push_back(next("--route"));  // 改进 23：子网路由宣告（可重复）
        } else if (a == "--route-snat") {
            cfg.route_snat = true;
        } else if (a == "--no-route-snat") {
            cfg.route_snat = false;
        } else if (a == "--symmetric-spray") {
            cfg.symmetric_spray = true;  // 改进 25：多 socket 喷扫（默认开，显式覆盖配置文件）
        } else if (a == "--no-symmetric-spray") {
            cfg.symmetric_spray = false;
        } else if (a == "--psk") {
            std::array<uint8_t, 32> key{};
            std::string v = next("--psk");
            if (!parse_psk(v, key))
                throw std::invalid_argument("invalid --psk (expect 64 hex chars): " + v);
            cfg.psk = key;
        } else {
            throw std::invalid_argument("unknown argument: " + a + "\n" + kUsage);
        }
    }

    if (cfg.role == Role::Edge && cfg.supernodes.empty())
        throw std::invalid_argument(std::string("edge requires --supernode\n") + kUsage);
    // 改进 21：--show-fingerprint 只用于 supernode；--sn-fingerprint 只用于 edge
    if (cfg.role != Role::Supernode && cfg.show_fingerprint)
        throw std::invalid_argument(std::string("--show-fingerprint is a supernode option\n") + kUsage);
    if (cfg.role == Role::Supernode && !cfg.sn_fingerprints.empty())
        throw std::invalid_argument(std::string("--sn-fingerprint is an edge option\n") + kUsage);
    // 改进 23：--route 只用于 edge（cidr 合法性在 edge 启动时校验）
    if (cfg.role == Role::Supernode && !cfg.routes.empty())
        throw std::invalid_argument(std::string("--route is an edge option\n") + kUsage);
    return cfg;
}

} // namespace pvpn
