#include "config.h"

#include <cstring>
#include <stdexcept>
#include <string>

namespace pvpn {

static const char* kUsage = R"(usage:
  peervpn supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 [--pool-v6 fd00:10::/64] [--data-dir /var/lib/peervpn] [--psk <hex64>]
  peervpn edge --supernode <ip>:9000 [--supernode [2001:db8::1]:9000 ...] --tun pvpn0 [--name edge1] [--data-dir /var/lib/peervpn] [--relay-only]
               [--exit-node [--exit-probe <ip>]] [--use-exit | --exit-via <vip>] [--psk <hex64>]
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

    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        auto next = [&](const char* opt) -> std::string {
            if (i + 1 >= argc)
                throw std::invalid_argument(std::string("missing value for ") + opt + "\n" + kUsage);
            return argv[++i];
        };
        if (a == "--listen") {
            cfg.listen = next("--listen");
        } else if (a == "--pool") {
            cfg.pool = next("--pool");
        } else if (a == "--pool-v6") {
            cfg.pool_v6 = next("--pool-v6");
        } else if (a == "--supernode") {
            cfg.supernodes.push_back(next("--supernode"));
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
    return cfg;
}

} // namespace pvpn
