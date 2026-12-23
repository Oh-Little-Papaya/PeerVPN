#include "network_rules.h"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#include "log.h"

namespace pvpn {

bool run_network_command(const NetworkCommand& args) {
    if (args.empty()) return false;
    std::vector<char*> argv;
    for (const auto& arg : args) argv.push_back(const_cast<char*>(arg.c_str()));
    argv.push_back(nullptr);

    // iptables -C 检查规则是否已存在，正常的未命中无需打印错误。
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) return false;
    if (args.size() > 3 && args[3] == "-C")
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    pid_t child;
    int rc = posix_spawnp(&child, argv[0], &actions, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&actions);
    if (rc != 0) return false;
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) return false;
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

bool NetworkRules::install(NetworkCommand add) {
    // ip -4/-6 route/rule add 与 ip[6]tables -t nat -A 的动作都在第 4 个参数。
    auto del = add;
    del[3] = add[3] == "add" ? "del" : "-D";
    if (std::find(undo_.begin(), undo_.end(), del) != undo_.end()) return true;
    undo_.push_back(std::move(del));
    if (run_(add)) return true;
    undo_.pop_back();
    return false;
}

bool NetworkRules::undo(const NetworkCommand& command) noexcept {
    std::string text;
    for (const auto& arg : command) text += (text.empty() ? "" : " ") + arg;
    bool ok = run_(command);
    log(ok ? LogLevel::Info : LogLevel::Warn, ok ? "cleanup: %s" : "cleanup failed: %s",
        text.c_str());
    return ok;
}

void NetworkRules::rollback(size_t start) noexcept {
    while (undo_.size() > start) {
        undo(undo_.back());
        undo_.pop_back();
    }
}

bool NetworkRules::masquerade(bool v6, const std::string& src, const std::string& dst) {
    NetworkCommand cmd{v6 ? "ip6tables" : "iptables", "-t", "nat", "-C", "POSTROUTING", "-s", src};
    if (!dst.empty()) cmd.insert(cmd.end(), {"-d", dst});
    cmd.insert(cmd.end(), {"-j", "MASQUERADE"});
    if (run_(cmd)) return true;  // 已有的规则由原创建方管理
    cmd[3] = "-A";
    return install(std::move(cmd));
}

bool NetworkRules::use_exit(bool v6, const std::string& pool, const std::string& tun) {
    const char* family = v6 ? "-6" : "-4";
    size_t start = undo_.size();
    // 先准备路由，最后启用策略。若表 100 已有冲突的默认路由，拒绝覆盖。
    if (install({"ip", family, "route", "add", "default", "dev", tun, "table", "100"}) &&
        install({"ip", family, "rule", "add", "fwmark", "0x70", "lookup", "main", "priority", "100"}) &&
        install({"ip", family, "rule", "add", "not", "to", pool, "lookup", "100", "priority", "200"}))
        return true;
    rollback(start);
    return false;
}

bool NetworkRules::add_vpn_route(const std::string& cidr, const std::string& tun) {
    return install({"ip", "-4", "route", "add", cidr, "dev", tun});
}

bool NetworkRules::add_subnet(bool v6, const std::string& cidr, const std::string& tun) {
    const char* family = v6 ? "-6" : "-4";
    size_t start = undo_.size();
    // 多个网段共享本地址族的两条策略规则。新增网段失败不影响已有网段。
    if (install({"ip", family, "route", "add", cidr, "dev", tun, "table", "101"}) &&
        install({"ip", family, "rule", "add", "fwmark", "0x70", "lookup", "main", "priority", "150"}) &&
        install({"ip", family, "rule", "add", "lookup", "101", "priority", "250"}))
        return true;
    rollback(start);
    return false;
}

void NetworkRules::remove_subnet(bool v6, const std::string& cidr, const std::string& tun) {
    NetworkCommand del{"ip", v6 ? "-6" : "-4", "route", "del", cidr, "dev", tun, "table", "101"};
    auto it = std::find(undo_.begin(), undo_.end(), del);
    if (it != undo_.end() && undo(*it)) undo_.erase(it);
}

} // namespace pvpn
