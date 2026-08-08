#include "binding.h"

#include <cstdio>
#include <fstream>
#include <stdexcept>

#include "log.h"

namespace pvpn {

bool bindings_load(const std::string& path, std::map<NodeId, uint32_t>& out) {
    std::ifstream in(path);
    if (!in.is_open()) return false;  // 首次启动没有绑定文件，正常
    std::string line;
    size_t lineno = 0;
    size_t loaded = 0;
    while (std::getline(in, line)) {
        lineno++;
        if (line.empty()) continue;
        auto sp = line.find(' ');
        if (sp == std::string::npos) {
            log(LogLevel::Warn, "bindings %s:%zu: malformed line, skipped", path.c_str(), lineno);
            continue;
        }
        NodeId id{};
        uint32_t vip = 0;
        if (!node_id_from_hex(line.substr(0, sp), id) ||
            !ip_from_string(line.substr(sp + 1), vip)) {
            log(LogLevel::Warn, "bindings %s:%zu: malformed line, skipped", path.c_str(), lineno);
            continue;
        }
        if (out.emplace(id, vip).second) loaded++;
    }
    if (in.bad())
        throw std::runtime_error("read bindings failed: " + path);
    if (loaded > 0)
        log(LogLevel::Info, "loaded %zu binding(s) from %s", loaded, path.c_str());
    return true;
}

void bindings_save(const std::string& path, const std::map<NodeId, uint32_t>& bindings) {
    std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out.is_open())
            throw std::runtime_error("write bindings failed: " + tmp);
        for (const auto& [id, vip] : bindings)
            out << node_id_hex(id) << ' ' << ip_to_string(vip) << '\n';
        out.flush();
        if (!out)
            throw std::runtime_error("write bindings failed: " + tmp);
    }
    if (std::rename(tmp.c_str(), path.c_str()) != 0)
        throw std::runtime_error("rename bindings failed: " + path);
}

uint32_t allocate_vip(std::map<NodeId, uint32_t>& bindings, uint32_t pool_base,
                      uint32_t pool_last, uint32_t self_vip, const NodeId& id,
                      std::optional<uint32_t> want, bool& changed) {
    changed = false;
    auto in_pool = [&](uint32_t ip) { return ip >= pool_base + 1 && ip <= pool_last; };
    auto it = bindings.find(id);
    if (it != bindings.end()) {
        // 多 SN（M7）：edge 带来的 IP 不在本池 => 是经其他 SN 分配的权威地址，更新记录
        if (want.has_value() && !in_pool(*want) && it->second != *want) {
            log(LogLevel::Info, "record binding update: node=%s vip %s -> %s (allocated elsewhere)",
                node_id_hex(id).c_str(), ip_to_string(it->second).c_str(),
                ip_to_string(*want).c_str());
            it->second = *want;
            changed = true;
        }
        // 已有绑定是权威：WANT_IP 与绑定冲突时以绑定为准
        return it->second;
    }

    auto used = [&](uint32_t ip) {
        if (ip == self_vip) return true;
        for (const auto& [nid, vip] : bindings) {
            (void)nid;
            if (vip == ip) return true;
        }
        return false;
    };

    // 多 supernode（M7，design §4.1）：want_ip 不在本池说明本节点不是分配 SN，
    // 只记录绑定、不分配（地址段预划分不重叠，记录哪台 SN 的段都行）
    if (want.has_value() && !in_pool(*want)) {
        bindings[id] = *want;
        changed = true;
        log(LogLevel::Info, "record binding: node=%s vip=%s (allocated elsewhere)",
            node_id_hex(id).c_str(), ip_to_string(*want).c_str());
        return *want;
    }
    // edge 想续用旧 IP：在池内且空闲则满足
    if (want.has_value() && in_pool(*want) && !used(*want)) {
        bindings[id] = *want;
        changed = true;
        return *want;
    }
    // 顺序扫描找第一个空闲地址
    for (uint32_t ip = pool_base + 1; ip <= pool_last; ip++) {
        if (!used(ip)) {
            bindings[id] = ip;
            changed = true;
            return ip;
        }
    }
    throw std::runtime_error("address pool exhausted");
}

} // namespace pvpn
