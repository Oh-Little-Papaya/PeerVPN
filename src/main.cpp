#include <cstdio>
#include <exception>
#include <string>

#include "config.h"
#include "crypto.h"
#include "edge.h"
#include "status.h"
#include "supernode.h"
#include "transport.h"

namespace {

// 改进 17：peervpn status [--socket <path>]——连接运行中节点的状态 socket 并打印快照。
// 默认路径与 Config 的默认 data-dir 对应（<data-dir>/peervpn.sock）
int run_status(int argc, char** argv) {
    std::string path = "/var/lib/peervpn/peervpn.sock";
    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--socket" && i + 1 < argc) {
            path = argv[++i];
        } else {
            std::fprintf(stderr, "usage: peervpn status [--socket <path>]\n");
            return 2;
        }
    }
    try {
        std::string out = pvpn::status_query(path);
        std::fputs(out.c_str(), stdout);
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
}

} // namespace

int main(int argc, char** argv) {
    if (argc >= 2 && std::string(argv[1]) == "status") return run_status(argc, argv);
    try {
        pvpn::Config cfg = pvpn::parse_args(argc, argv);
        // 改进 21：打印 supernode 长期公钥指纹（64hex）后退出，供 edge --sn-fingerprint 预置
        if (cfg.role == pvpn::Role::Supernode && cfg.show_fingerprint) {
            pvpn::Identity id = pvpn::load_or_create_identity(cfg.data_dir);
            std::printf("%s\n", pvpn::pubkey_hex(id.pk).c_str());
            return 0;
        }
        pvpn::install_signal_handlers();
        if (cfg.role == pvpn::Role::Supernode)
            return pvpn::Supernode(cfg).run();
        return pvpn::Edge(cfg).run();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
}
