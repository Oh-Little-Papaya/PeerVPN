#include <cstdio>
#include <exception>

#include "config.h"
#include "edge.h"
#include "supernode.h"
#include "transport.h"

int main(int argc, char** argv) {
    try {
        pvpn::Config cfg = pvpn::parse_args(argc, argv);
        pvpn::install_signal_handlers();
        if (cfg.role == pvpn::Role::Supernode)
            return pvpn::Supernode(cfg).run();
        return pvpn::Edge(cfg).run();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
}
