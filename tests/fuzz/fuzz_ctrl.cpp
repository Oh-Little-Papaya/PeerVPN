// fuzz 目标：控制消息解析（crypto::control_verify）——TIMESTAMP/SIGNATURE/AUTH_MAC
// 拆分、时间戳窗口、PSK HMAC、签名查重缓存；四种控制消息类型全喂。

#include "fuzz_common.h"

#include "crypto.h"

using namespace pvpn;

struct Ctx {
    Identity sn, edge;
    uint32_t now = 1700000000;
    std::array<uint8_t, 32> psk{};
    NodeId zero{};  // 控制消息发往 supernode 时 dst 全零
    Ctx() {
        sn = generate_identity();
        edge = generate_identity();
        psk.fill(0x5a);
    }
};

static Ctx& ctx() {
    static Ctx c;
    return c;
}

static void fn(const uint8_t* d, size_t n) {
    Ctx& c = ctx();
    // edge -> supernode（edge 签名）与 supernode -> edge（sn 签名）两个方向、
    // 无 PSK / 有 PSK 两种门禁都过一遍；每次用全新查重缓存（无状态解析）
    const struct {
        const char* domain;
        uint8_t type;
        const Ed25519Pk* signer;
    } cases[] = {
        {"PVPN-REG", kMsgRegister, &c.edge.pk},
        {"PVPN-PQUERY", kMsgPeerQuery, &c.edge.pk},
        {"PVPN-REGACK", kMsgRegisterAck, &c.sn.pk},
        {"PVPN-PINFO", kMsgPeerInfo, &c.sn.pk},
    };
    for (const auto& k : cases) {
        for (int with_psk = 0; with_psk < 2; with_psk++) {
            SeenSigCache seen(1);  // 每个实例只验证一条消息，无需分配生产环境的整个池
            uint32_t ts_out = 0;
            control_verify(k.domain, k.type, c.zero, c.edge.id, *k.signer,
                           with_psk ? c.psk.data() : nullptr, d, n, c.now, ts_out, &seen);
        }
    }
}

static std::vector<std::vector<uint8_t>> make_seeds() {
    Ctx& c = ctx();
    std::vector<std::vector<uint8_t>> seeds;

    NodeId self{};
    self = c.edge.id;
    auto reg = build_register(c.edge.id, c.edge.pk, 0x0a000002, {});
    control_sign(c.edge, "PVPN-REG", kMsgRegister, c.zero, c.now, nullptr, reg);
    seeds.push_back(reg);

    auto reg_psk = build_register(c.edge.id, c.edge.pk, std::nullopt, {});
    control_sign(c.edge, "PVPN-REG", kMsgRegister, c.zero, c.now, c.psk.data(), reg_psk);
    seeds.push_back(reg_psk);

    auto query = build_peer_query(c.sn.id);
    control_sign(c.edge, "PVPN-PQUERY", kMsgPeerQuery, c.zero, c.now, nullptr, query);
    seeds.push_back(query);

    auto ack = build_register_ack(0x0a000002, c.sn.pk, 0x0a000000, 24, std::nullopt, {});
    control_sign(c.sn, "PVPN-REGACK", kMsgRegisterAck, c.edge.id, c.now, nullptr, ack);
    seeds.push_back(ack);

    auto pinfo = build_peer_info(c.sn.pk, {});
    control_sign(c.sn, "PVPN-PINFO", kMsgPeerInfo, c.edge.id, c.now, c.psk.data(), pinfo);
    seeds.push_back(pinfo);
    return seeds;
}

int main(int argc, char** argv) {
    return fuzz::run(argc, argv, "ctrl", make_seeds(), fn);
}
