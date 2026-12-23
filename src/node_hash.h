#pragma once

#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "proto.h"

namespace pvpn {

// 仅用于内存中的散列表。按完整 16 字节比较键，散列冲突不影响身份匹配。
struct NodeHash {
    size_t operator()(const NodeId& id) const noexcept {
        uint64_t lo, hi;
        std::memcpy(&lo, id.data(), sizeof(lo));
        std::memcpy(&hi, id.data() + sizeof(lo), sizeof(hi));
        uint64_t mixed = (lo ^ std::rotl(hi, 29)) * 0x9e3779b97f4a7c15ULL;
        return static_cast<size_t>(mixed ^ (mixed >> 32));
    }
};

} // namespace pvpn
