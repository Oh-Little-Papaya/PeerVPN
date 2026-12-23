#include "config.h"

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <sodium.h>
#include <unistd.h>
#include <stdexcept>
#include <variant>

#include "batch.h"
#include "configfile.h"
#include "crypto.h"
#include "log.h"
#include "transport.h"

namespace pvpn {
namespace {

using Strings = std::vector<std::string>;
using Psk = std::optional<std::array<uint8_t, 32>>;
using Field = std::variant<std::string Config::*, bool Config::*, unsigned Config::*, Strings Config::*, Psk Config::*>;

// 文件键、命令行参数和分角色帮助共用这张表。字段类型决定取值方式，
// 例如 supernode 在文件中支持单值或数组，在命令行中允许重复。
struct Option {
    const char* key;
    Field field;
    const char* help;
    std::optional<Role> role = {};
    bool negatable = false;

    std::string flag(bool negative = false) const {
        std::string name = key;
        std::replace(name.begin(), name.end(), '_', '-');
        return (negative ? "--no-" : "--") + name;
    }
};

constexpr Option options[] = {
    {"data_dir", &Config::data_dir, "<目录>  保存身份和状态，默认 /var/lib/peervpn"},
    {"psk", &Config::psk, "<64位十六进制>  两端使用相同的准入密钥"},
    {"status_socket", &Config::status_socket, "<路径|off>  默认 <data-dir>/peervpn.sock"},
    {"listen", &Config::listen, "<地址:端口>  默认 0.0.0.0:9000", Role::Supernode},
    {"pool", &Config::pool, "<网段>  默认 10.0.0.0/24", Role::Supernode},
    {"pool_v6", &Config::pool_v6, "<IPv6 网段>  启用 IPv6 虚拟地址", Role::Supernode},
    {"show_fingerprint", &Config::show_fingerprint, " 打印公钥指纹后退出", Role::Supernode},
    {"supernode", &Config::supernodes, "<地址>  可重复，默认端口 9000", Role::Edge},
    {"sn_fingerprint", &Config::sn_fingerprints, "<地址=指纹>  可重复", Role::Edge},
    {"workers", &Config::workers, "<1-8>  数据处理线程及 TUN 队列数，默认 1", Role::Edge},
    {"tun", &Config::tun_name, "<网卡名>  默认 pvpn0", Role::Edge},
    {"name", &Config::name, "<名称>  日志中的节点名", Role::Edge},
    {"relay_only", &Config::relay_only, " 强制中继", Role::Edge},
    {"symmetric_spray", &Config::symmetric_spray, " 对称 NAT 多套接字打洞，默认开启", Role::Edge, true},
    {"exit_node", &Config::exit_node, " 将本机作为出口", Role::Edge},
    {"exit_probe", &Config::exit_probe, "<IP>  出口自测，默认 114.114.114.114", Role::Edge},
    {"use_exit", &Config::use_exit, " 自动选择出口", Role::Edge},
    {"exit_via", &Config::exit_via, "<虚拟 IP>  指定出口", Role::Edge},
    {"route", &Config::routes, "<网段>  宣告本地子网，可重复", Role::Edge},
    {"route_snat", &Config::route_snat, " 子网转发地址转换，默认开启", Role::Edge, true},
};

bool parse_hex(std::string_view hex, std::array<uint8_t, 32>& out) {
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

// IPv6 不带方括号时整个字面量是地址。显式端口使用 [IPv6]:port 消歧。
std::string supernode_addr(std::string address, const std::string& label) {
    if (address.find(':') == address.npos || address.ends_with(']')) {
        address += ":9000";
    } else if (address.front() != '[' && address.find(':') != address.rfind(':')) {
        address = "[" + address + "]:9000";
    }
    sockaddr_storage parsed{};
    if (!parse_addr(address, parsed) || addr_port(parsed) == 0)
        throw std::invalid_argument(label + " expects IP, IPv4:port or [IPv6]:port");
    return address;
}

// 只校验最终选中的地址。文件中的地址列表可被角色节或命令行整体覆盖。
void normalize_edge_addresses(Config& cfg) {
    if (cfg.supernodes.empty())
        throw std::invalid_argument("edge 缺少服务器 IP。示例  peervpn edge 192.0.2.1");
    for (auto& addr : cfg.supernodes) addr = supernode_addr(addr, "--supernode");
    for (auto& spec : cfg.sn_fingerprints) {
        auto eq = spec.rfind('=');
        std::array<uint8_t, 32> fp{};
        if (eq == 0 || eq == spec.npos || !parse_hex(spec.substr(eq + 1), fp))
            throw std::invalid_argument("invalid sn_fingerprint: --sn-fingerprint <addr>=<64hex>");
        spec = supernode_addr(spec.substr(0, eq), "--sn-fingerprint") + spec.substr(eq);
    }
}

void apply_option(Config& cfg, const Option& opt, const ConfValue& v, const std::string& label) {
    if (auto list = std::get_if<Strings Config::*>(&opt.field)) {
        if (!v.is_array && *list != &Config::supernodes)
            throw std::invalid_argument(label + " expects an array of strings");
        cfg.*(*list) = v.is_array ? v.arr : Strings{v.str};
        return;
    }
    if (v.is_array) throw std::invalid_argument(label + " expects a scalar value");
    if (auto str = std::get_if<std::string Config::*>(&opt.field)) {
        cfg.*(*str) = v.str;
    } else if (auto field = std::get_if<unsigned Config::*>(&opt.field)) {
        unsigned n;
        auto end = v.str.data() + v.str.size();
        auto [ptr, ec] = std::from_chars(v.str.data(), end, n);
        if (ec != std::errc{} || ptr != end || n < 1 || n > CryptoBatch::kMaxWorkers)
            throw std::invalid_argument(label + " expects 1..8");
        cfg.*(*field) = n;
    } else if (auto flag = std::get_if<bool Config::*>(&opt.field)) {
        if (v.str != "true" && v.str != "false")
            throw std::invalid_argument(label + " expects true/false");
        cfg.*(*flag) = v.str == "true";
    } else {
        std::array<uint8_t, 32> key{};
        if (!parse_hex(v.str, key))  // 不在错误信息中回显密钥
            throw std::invalid_argument(label + " expects 64 hex chars");
        cfg.*std::get<Psk Config::*>(opt.field) = key;
    }
}

void apply_acl(Acl& acl, const std::string& key, const ConfValue& v, const std::string& label) {
    if (key == "default") {
        if (v.is_array || !acl_parse_default(v.str, acl.default_accept))
            throw std::invalid_argument(label + " expects accept/deny");
    } else if (key == "allow") {
        if (!v.is_array) throw std::invalid_argument(label + " expects an array of strings");
        for (const auto& r : v.arr) {
            AclRule rule;
            if (!acl_parse_rule(r, rule))
                throw std::invalid_argument(label + " invalid acl allow rule: " + r);
            acl.rules.push_back(rule);
        }
    } else {
        log(LogLevel::Warn, "%s: unknown key, ignored", label.c_str());
    }
}

void apply_config_file(Config& cfg, const std::string& path) {
    auto cf = parse_config_file(path);
    if (cfg.role == Role::Edge && cf.has_section("acl")) {
        cfg.acl.configured = true;
        cfg.acl.default_accept = false;
    }
    const char* role = cfg.role == Role::Edge ? "edge" : "supernode";
    cf.for_each([&](const std::string& sec, const std::string& key, const ConfValue& v) {
        auto label = path + ":" + std::to_string(v.line) + ": " +
                     (sec.empty() ? "" : sec + ".") + key;
        if (sec == "acl") {
            if (cfg.role == Role::Edge) apply_acl(cfg.acl, key, v, label);
            return;
        }
        if (!sec.empty() && sec != role) {
            if (sec != "edge" && sec != "supernode")
                log(LogLevel::Warn, "%s: unknown section, ignored", label.c_str());
            return;
        }
        for (const auto& opt : options)
            if (key == opt.key) return apply_option(cfg, opt, v, label);
        log(LogLevel::Warn, "%s: unknown key, ignored", label.c_str());
    });
    log(LogLevel::Info, "config file loaded: %s", path.c_str());
}

} // namespace

// init 仅生成普通配置。两种角色均复用 --config，不引入特殊的运行模式。
void init_network(const std::string& address, const std::string& data_dir,
                  const std::string& path) {
    const auto server = supernode_addr(address, "init");
    sockaddr_storage addr{};
    parse_addr(server, addr);  // supernode_addr 已校验地址和端口
    const auto listen = std::string(addr_is_v6(addr) ? "[::]:" : "0.0.0.0:") +
                        std::to_string(addr_port(addr));
    // 先在同目录以 0600 完整写入，再原子发布。中断时不会留下允许开放注册的空配置。
    auto tmp = path + ".XXXXXX";
    int fd = mkstemp(tmp.data());
    if (fd < 0) throw std::runtime_error("无法在当前目录创建配置文件");
    try {
        auto identity = load_or_create_identity(data_dir);
        secure_zero(identity.sk.data(), identity.sk.size());
        std::array<uint8_t, 32> key{};
        char hex[65];
        randombytes_buf(key.data(), key.size());
        sodium_bin2hex(hex, sizeof(hex), key.data(), key.size());
        secure_zero(key.data(), key.size());
        const auto pin = pubkey_hex(identity.pk);
        int n = dprintf(fd, "psk = \"%s\"\n\n[supernode]\nlisten = \"%s\"\n\n[edge]\n"
                        "supernode = [\"%s\"]\nsn_fingerprint = [\"%s=%s\"]\n",
                        hex, listen.c_str(), server.c_str(), server.c_str(), pin.c_str());
        secure_zero(hex, sizeof(hex));
        if (n < 0 || fsync(fd) != 0)
            throw std::runtime_error("写入配置失败 " + path);
    } catch (...) {
        close(fd);
        unlink(tmp.c_str());
        throw;
    }
    bool saved = close(fd) == 0 && link(tmp.c_str(), path.c_str()) == 0;
    unlink(tmp.c_str());
    if (!saved) throw std::runtime_error("无法新建 " + path + "，请检查权限或已有文件");
}

std::string usage(std::string_view command) {
    if (command == "init")
        return "用法  peervpn init <服务器 IP>\n在服务器生成 peervpn.conf，默认 UDP 9000。已有文件不会覆盖。\n";
    if (command == "status") return "用法  peervpn status [--socket <路径>]\n";
    if (command != "supernode" && command != "edge") {
        return "用法  peervpn <命令> [选项]\n\n"
               "  peervpn init 192.0.2.1  在服务器生成共享配置，换成实际 IP\n"
               "  peervpn supernode       在服务器启动，默认 UDP 9000\n"
               "  peervpn edge 192.0.2.1  在每台设备加入网络，换成服务器 IP\n"
               "  peervpn status          查看本机虚拟 IP 和连接状态\n\n"
               "公网部署请在两端加 --config peervpn.conf，设备端可省略 IP。用 peervpn <命令> --help 查看选项。\n";
    }
    Role role = command == "edge" ? Role::Edge : Role::Supernode;
    std::string out = role == Role::Edge
        ? "用法  peervpn edge <服务器 IP> [选项]\n"
          "      peervpn edge --config <文件>\n"
          "端口默认 9000。指定端口用 192.0.2.1:9001 或 [2001:db8::1]:9001。\n\n"
        : "用法  peervpn supernode [选项]\n\n";
    auto print_options = [&](std::optional<Role> group) {
        for (const auto& opt : options) {
            if (opt.role != group) continue;
            out += "  " + opt.flag();
            if (opt.negatable) out += " / " + opt.flag(true);
            out += " " + std::string(opt.help) + "\n";
        }
    };
    print_options(role);
    out += "\n  --config <文件>  命令行覆盖文件中的同名项，列表整体替换\n";
    print_options({});
    return out;
}

Config parse_args(int argc, char** argv) {
    if (argc < 2) throw std::invalid_argument(usage());
    Config cfg;
    std::string command = argv[1];
    if (command == "supernode") cfg.role = Role::Supernode;
    else if (command == "edge") cfg.role = Role::Edge;
    else throw std::invalid_argument("unknown command: " + command.substr(0, command.find('=')) + "\n" + usage());

    // 只扫描一次 argv。CLI 列表仅累积本次提供的值，稍后整体覆盖配置文件。
    std::string path;
    std::map<const Option*, ConfValue> overrides;
    for (int i = 2; i < argc; i++) {
        std::string_view arg = argv[i];
        auto next = [&]() -> std::string {
            if (i + 1 == argc || std::string_view(argv[i + 1]).starts_with("--"))
                throw std::invalid_argument("missing value for " + std::string(arg));
            return argv[++i];
        };
        if (arg == "--config") {
            path = next();
            if (path.empty()) throw std::invalid_argument("empty path for --config");
            continue;
        }
        bool positional = cfg.role == Role::Edge && !arg.starts_with('-');
        bool negative = arg.starts_with("--no-");
        auto name = positional ? "--supernode" : arg;
        const Option* match = nullptr;
        for (const auto& opt : options) {
            if ((!negative || opt.negatable) && opt.flag(negative) == name) {
                match = &opt;
                break;
            }
        }
        if (cfg.role == Role::Supernode && arg == "--workers")
            throw std::invalid_argument("--workers is an edge option");
        if (!match)
            throw std::invalid_argument("unknown argument: " + std::string(arg.substr(0, arg.find('='))) +
                                        "\nSee peervpn " + command + " --help");
        auto& v = overrides[match];
        if (std::holds_alternative<bool Config::*>(match->field)) {
            v.str = negative ? "false" : "true";
        } else if (std::holds_alternative<Strings Config::*>(match->field)) {
            v.is_array = true;
            v.arr.push_back(positional ? std::string(arg) : next());
        } else {
            v.str = next();
        }
    }
    if (!path.empty()) apply_config_file(cfg, path);
    for (const auto& [opt, v] : overrides) apply_option(cfg, *opt, v, opt->flag());
    if (!cfg.exit_via.empty()) cfg.use_exit = true;

    if (cfg.role == Role::Edge) normalize_edge_addresses(cfg);
    if (cfg.role != Role::Supernode && cfg.show_fingerprint)
        throw std::invalid_argument("--show-fingerprint is a supernode option");
    if (cfg.role == Role::Supernode && !cfg.sn_fingerprints.empty())
        throw std::invalid_argument("--sn-fingerprint is an edge option");
    if (cfg.role == Role::Supernode && !cfg.routes.empty())
        throw std::invalid_argument("--route is an edge option");
    return cfg;
}

} // namespace pvpn
