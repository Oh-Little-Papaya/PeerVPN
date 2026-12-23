#include "binding.h"

#include <cstdio>
#include <fstream>
#include <stdexcept>

#include "log.h"

namespace pvpn {

bool BindingTable::load(const std::string& path) {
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
        if (insert(id, vip)) loaded++;
    }
    if (in.bad())
        throw std::runtime_error("read bindings failed: " + path);
    if (loaded > 0)
        log(LogLevel::Info, "loaded %zu binding(s) from %s", loaded, path.c_str());
    return true;
}

void BindingTable::save(const std::string& path) const {
    std::string tmp = path + ".tmp";
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out.is_open())
            throw std::runtime_error("write bindings failed: " + tmp);
        for (const auto& [id, vip] : rows_)
            out << node_id_hex(id) << ' ' << ip_to_string(vip) << '\n';
        out.flush();
        if (!out)
            throw std::runtime_error("write bindings failed: " + tmp);
    }
    if (std::rename(tmp.c_str(), path.c_str()) != 0)
        throw std::runtime_error("rename bindings failed: " + path);
}

bool BindingTable::insert(const NodeId& id, uint32_t ip) {
    auto [row, added] = rows_.try_emplace(id, ip);
    if (!added) return false;
    if (in_pool(ip)) {
        try {
            ++refs_[ip];
        } catch (...) {
            rows_.erase(row);
            throw;
        }
        if (ip == next_) ++next_;
    }
    return true;
}

void BindingTable::release(uint32_t ip) {
    auto it = refs_.find(ip);
    if (it == refs_.end() || --it->second != 0) return;
    refs_.erase(it);
    if (ip < next_) next_ = ip;
}

uint32_t BindingTable::allocate(const NodeId& id, std::optional<uint32_t> want, bool& changed) {
    changed = false;
    const bool foreign = want && !in_pool(*want);
    auto it = rows_.find(id);
    if (it != rows_.end()) {
        if (foreign && it->second != *want) {
            log(LogLevel::Info, "record binding update: node=%s vip %s -> %s (allocated elsewhere)",
                node_id_hex(id).c_str(), ip_to_string(it->second).c_str(),
                ip_to_string(*want).c_str());
            release(it->second);
            it->second = *want;
            changed = true;
        }
        return it->second;
    }

    uint32_t ip;
    if (want && (foreign || available(*want))) {
        ip = *want;
    } else {
        // 跳过已预订或从文件恢复的地址。仅在旧绑定移出本池时回退游标。
        while (next_ <= last_ && !available(static_cast<uint32_t>(next_))) ++next_;
        if (next_ > last_) throw std::runtime_error("address pool exhausted");
        ip = static_cast<uint32_t>(next_);
    }
    insert(id, ip);
    changed = true;
    if (foreign)
        log(LogLevel::Info, "record binding: node=%s vip=%s (allocated elsewhere)",
            node_id_hex(id).c_str(), ip_to_string(ip).c_str());
    return ip;
}

} // namespace pvpn
