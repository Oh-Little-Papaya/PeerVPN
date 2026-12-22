#pragma once

#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace pvpn {

using NetworkCommand = std::vector<std::string>;
bool run_network_command(const NetworkCommand& args);

// 每个实例只记录自己成功添加的规则。所有命令都传独立参数，不经过 shell。
class NetworkRules {
public:
    using Runner = std::function<bool(const NetworkCommand&)>;
    explicit NetworkRules(Runner run = run_network_command) : run_(std::move(run)) {}
    NetworkRules(const NetworkRules&) = delete;
    NetworkRules& operator=(const NetworkRules&) = delete;

    bool masquerade(bool v6, const std::string& src, const std::string& dst = {});
    bool use_exit(bool v6, const std::string& pool, const std::string& tun);
    bool add_vpn_route(const std::string& cidr, const std::string& tun);
    bool add_subnet(bool v6, const std::string& cidr, const std::string& tun);
    void remove_subnet(bool v6, const std::string& cidr, const std::string& tun);
    void clear() noexcept { rollback(0); }

private:
    bool install(NetworkCommand add);
    bool undo(const NetworkCommand& command) noexcept;
    void rollback(size_t start) noexcept;

    Runner run_;
    std::vector<NetworkCommand> undo_;
};

} // namespace pvpn
