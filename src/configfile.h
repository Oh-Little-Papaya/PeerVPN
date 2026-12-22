#pragma once

// 配置文件解析（改进 19）：手写 TOML 子集，不引第三方库。
// 语法：
//   # 行内/整行注释（引号内的 # 不算）
//   [section]            # 可选；本项目用 [edge] / [supernode] 写角色专属项，顶层为公共项
//   key = value          # value：字符串（双引号可选）、布尔 true/false、字符串数组 ["a", "b"]
// 数组元素必须带双引号；标量以 [ 开头且以 ] 结尾才视为数组（v6 监听地址 [::]:9000 这类
// 标量不受影响）。key/section 名只允许 [A-Za-z0-9_-]。同 section+key 重复出现后者覆盖前者。
// 畸形输入抛 std::invalid_argument（消息带 文件:行号）。

#include <set>
#include <string>
#include <vector>

namespace pvpn {

struct ConfValue {
    std::string str;               // 标量值（布尔为原文 "true"/"false"，解释交给使用方）
    std::vector<std::string> arr;  // 数组值（is_array 时有效）
    bool is_array = false;
    int line = 0;  // 用于配置项的类型和取值诊断
};

class ConfFile {
public:
    // 即使节下没有键，也保留显式声明（例如空的 [acl]）。
    void add_section(const std::string& name) { sections_.insert(name); }
    bool has_section(const std::string& name) const { return sections_.count(name) != 0; }

    // 追加/覆盖条目（解析器与测试用）
    void set(std::string section, std::string key, ConfValue v);

    // 遍历全部条目（应用方按 section/key 取用并校验未知项）
    template <typename F>
    void for_each(F&& f) const {
        for (const auto& e : entries_) f(e.section, e.key, e.v);
    }

private:
    struct Entry {
        std::string section;  // 空 = 顶层
        std::string key;
        ConfValue v;
    };
    std::set<std::string> sections_;
    std::vector<Entry> entries_;
};

// 解析配置文件；文件打不开或内容畸形抛 std::invalid_argument
ConfFile parse_config_file(const std::string& path);

} // namespace pvpn
