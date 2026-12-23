#include <cstdio>
#include <exception>
#include <string>
#include <string_view>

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
    std::string path = pvpn::Config{}.data_dir + "/peervpn.sock";
    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--socket" && i + 1 < argc) {
            path = argv[++i];
        } else {
            std::fputs(pvpn::usage("status").c_str(), stderr);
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
    auto help = [](std::string_view arg) { return arg == "-h" || arg == "--help"; };
    std::string_view command = argc >= 2 ? argv[1] : "";
    if (argc == 2 && help(command)) {
        std::fputs(pvpn::usage().c_str(), stdout);
        return 0;
    }
    if (argc == 3 && help(argv[2]) &&
        (command == "init" || command == "supernode" || command == "edge" || command == "status")) {
        std::fputs(pvpn::usage(command).c_str(), stdout);
        return 0;
    }
    if (command == "status") return run_status(argc, argv);
    try {
        if (command == "init") {
            if (argc != 3) {
                std::fputs(pvpn::usage("init").c_str(), stderr);
                return 2;
            }
            pvpn::init_network(argv[2], pvpn::Config{}.data_dir, "peervpn.conf");
            std::puts("已生成 peervpn.conf，含共享密钥。仅将此文件安全复制到受信设备。\n"
                      "服务器  sudo peervpn supernode --config peervpn.conf\n"
                      "设备端  sudo peervpn edge --config peervpn.conf");
            return 0;
        }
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
