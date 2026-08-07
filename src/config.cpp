#include "config.h"

#include <cstring>
#include <stdexcept>
#include <string>

namespace pvpn {

static const char* kUsage = R"(usage:
  peervpn supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 [--data-dir /var/lib/peervpn]
  peervpn edge --supernode <ip>:9000 [--supernode <ip>:9000 ...] --tun pvpn0 [--name edge1] [--data-dir /var/lib/peervpn] [--relay-only]
               [--exit-node] [--use-exit | --exit-via <vip>]
)";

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
        } else if (a == "--use-exit") {
            cfg.use_exit = true;
        } else if (a == "--exit-via") {
            cfg.exit_via = next("--exit-via");
            cfg.use_exit = true;  // 手动指定隐含使用出口
        } else {
            throw std::invalid_argument("unknown argument: " + a + "\n" + kUsage);
        }
    }

    if (cfg.role == Role::Edge && cfg.supernodes.empty())
        throw std::invalid_argument(std::string("edge requires --supernode\n") + kUsage);
    return cfg;
}

} // namespace pvpn
