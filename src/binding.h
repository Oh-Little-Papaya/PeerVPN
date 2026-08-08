#pragma once

// supernode 地址绑定（node_id -> 虚拟 IP）持久化与分配策略（改进 13）。
// 绑定表持久化在 <data-dir>/bindings，简单文本格式，每行一条：
//   <node_id_hex> <vip 点分十进制>
// 每次新分配后原子重写（写临时文件再 rename），supernode 重启后绑定不丢；
// 多 supernode 场景各 SN 只持久化自己的绑定表（各自 data-dir），语义互不干扰。

#include <cstdint>
#include <map>
#include <optional>
#include <string>

#include "proto.h"

namespace pvpn {

// 从 path 加载绑定表追加进 out（已存在的键不覆盖）。文件不存在返回 false（非错误）；
// 单行畸形跳过并告警。打开/读取失败抛 std::runtime_error。
bool bindings_load(const std::string& path, std::map<NodeId, uint32_t>& out);

// 原子重写绑定表（写 path.tmp 再 rename 到 path）；失败抛 std::runtime_error
void bindings_save(const std::string& path, const std::map<NodeId, uint32_t>& bindings);

// 地址分配策略（多 SN 语义见 design §4.1）：
// - 已有绑定一律优先（持久化绑定是权威，WANT_IP 冲突时以绑定为准）；
// - want 不在本池 => 经其他 SN 分配的权威地址，只记录不分配；
// - want 在池内且空闲 => 满足（edge 重启续用旧 IP）；
// - 否则顺序扫描第一个空闲地址（跳过 self_vip 与全部已绑定地址）。
// 池满抛 std::runtime_error。changed 输出绑定表是否被修改（调用方据此决定持久化）。
uint32_t allocate_vip(std::map<NodeId, uint32_t>& bindings, uint32_t pool_base,
                      uint32_t pool_last, uint32_t self_vip, const NodeId& id,
                      std::optional<uint32_t> want, bool& changed);

} // namespace pvpn
