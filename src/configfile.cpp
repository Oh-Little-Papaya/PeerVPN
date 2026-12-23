#include "configfile.h"

#include <cctype>
#include <fstream>
#include <stdexcept>
#include <utility>

namespace pvpn {

void ConfFile::set(std::string section, std::string key, ConfValue v) {
    for (auto& e : entries_) {
        if (e.section == section && e.key == key) {
            e.v = std::move(v);
            return;
        }
    }
    entries_.push_back({std::move(section), std::move(key), std::move(v)});
}

namespace {

std::string trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t\r");
    if (b == std::string::npos) return "";
    size_t e = s.find_last_not_of(" \t\r");
    return s.substr(b, e - b + 1);
}

bool valid_name(const std::string& s) {  // key/section 名字符集
    if (s.empty()) return false;
    for (char c : s) {
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_' && c != '-') return false;
    }
    return true;
}

// 去掉行内注释：引号外的 # 起为注释
std::string strip_comment(const std::string& s) {
    bool inq = false;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '"')
            inq = !inq;
        else if (s[i] == '#' && !inq)
            return s.substr(0, i);
    }
    return s;
}

} // namespace

ConfFile parse_config_file(const std::string& path) {
    std::ifstream in(path);
    if (!in) throw std::invalid_argument("cannot open config file: " + path);
    ConfFile cf;
    std::string section;
    std::string line;
    int lineno = 0;
    auto fail = [&](const std::string& msg) {
        return std::invalid_argument(path + ":" + std::to_string(lineno) + ": " + msg);
    };
    while (std::getline(in, line)) {
        lineno++;
        std::string s = trim(strip_comment(line));
        if (s.empty()) continue;
        if (s.front() == '[' && s.find('=') == std::string::npos) {
            // [section]（含 = 的行按 key=value 处理，key 字符集校验会拒绝带 [ 的 key）
            if (s.back() != ']' || s.size() < 3) throw fail("malformed section header");
            section = trim(s.substr(1, s.size() - 2));
            if (!valid_name(section)) throw fail("invalid section name: " + section);
            cf.add_section(section);
            continue;
        }
        auto eq = s.find('=');
        if (eq == std::string::npos) throw fail("expected key = value");
        std::string key = trim(s.substr(0, eq));
        if (!valid_name(key)) throw fail("invalid key: " + key);
        std::string val = trim(s.substr(eq + 1));
        if (val.empty()) throw fail("missing value for key: " + key);
        ConfValue v;
        v.line = lineno;
        if (val.size() >= 2 && val.front() == '[' && val.back() == ']') {
            // 字符串数组：元素必须带双引号，逗号分隔（[] 为空数组）
            v.is_array = true;
            std::string inner = trim(val.substr(1, val.size() - 2));
            size_t pos = 0;
            while (!inner.empty()) {
                pos = inner.find_first_not_of(" \t", pos);
                if (pos == std::string::npos) break;
                if (inner[pos] != '"') throw fail("array elements must be quoted strings");
                auto close = inner.find('"', pos + 1);
                if (close == std::string::npos) throw fail("unterminated string in array");
                v.arr.push_back(inner.substr(pos + 1, close - pos - 1));
                pos = inner.find_first_not_of(" \t", close + 1);
                if (pos == std::string::npos) break;
                if (inner[pos] != ',') throw fail("expected ',' between array elements");
                pos++;
            }
        } else if (val.front() == '"') {
            if (val.size() < 2 || val.back() != '"') throw fail("unterminated string");
            v.str = val.substr(1, val.size() - 2);
        } else {
            // 裸值：不允许空白（防手滑漏引号被静默截断）
            if (val.find_first_of(" \t") != std::string::npos)
                throw fail("unquoted value must not contain spaces (use quotes)");
            v.str = val;
        }
        cf.set(section, key, std::move(v));
    }
    if (in.bad()) throw fail("cannot read config file");
    return cf;
}

} // namespace pvpn
