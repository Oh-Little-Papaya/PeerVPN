#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>

#include "proto.h"

namespace pvpn {

// 每个 supernode 管理自己的地址池。内存索引只记录已用地址，不按整个网段预分配。
class BindingTable {
public:
    // 主机字节序，可分配范围为 (base, last]，其中 self 留给 supernode。
    BindingTable(uint32_t base, uint32_t last, uint32_t self)
        : base_(base), last_(last), self_(self), next_(uint64_t{base} + 1) {}

    // 首次启动没有文件返回 false。重复加载保留已有绑定，畸形行跳过并告警。
    bool load(const std::string& path);
    // 按 NodeId 顺序原子重写 <data-dir>/bindings，每行 "<node_id_hex> <vip>"。
    void save(const std::string& path) const;
    size_t size() const { return rows_.size(); }

    // 已有绑定优先。池外请求来自其他 supernode，可替换旧绑定。
    // 新节点优先续用空闲的 want，否则取最小空闲地址。池满抛 std::runtime_error。
    uint32_t allocate(const NodeId& id, std::optional<uint32_t> want, bool& changed);

private:
    bool in_pool(uint32_t ip) const { return ip > base_ && ip <= last_; }
    bool available(uint32_t ip) const { return ip != self_ && !refs_.contains(ip); }
    bool insert(const NodeId& id, uint32_t ip);
    void release(uint32_t ip);

    uint32_t base_, last_, self_;
    uint64_t next_;  // 更小的地址都不可用。64 位可表示 UINT32_MAX 的下一位。
    std::map<NodeId, uint32_t> rows_;
    std::unordered_map<uint32_t, size_t> refs_;  // 旧文件可能有多个节点绑定同一地址
};

} // namespace pvpn
