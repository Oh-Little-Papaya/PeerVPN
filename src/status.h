#pragma once

// 状态查询 IPC（改进 17）：运行中的节点在 unix domain socket 上提供只读状态快照，
// `peervpn status [--socket <path>]` 连接取回打印。协议极简：客户端一连接，服务端
// 即写出全部状态行（key=value 文本，一行一项；列表项每行一个、行内空格分隔 kv）后
// 关闭连接。纯文本不引 JSON 库，grep/awk 直接可用。

#include <functional>
#include <string>

#include "transport.h"

namespace pvpn {

class StatusServer {
public:
    ~StatusServer() { stop(); }

    // 开始监听。socket 文件已存在先 unlink（上次异常退出的残留；正常退出由 stop 删）。
    // provider 在每次客户端连接时调用取最新快照。失败抛 std::runtime_error。
    void start(const std::string& path, std::function<std::string()> provider,
               EventLoop& loop);

    // 关闭监听并从文件系统删除 socket 文件（优雅停机，幂等）
    void stop();

private:
    void on_readable();  // accept 排队连接并逐个响应（快照小，写一次即关闭）

    int fd_ = -1;
    std::string path_;
    std::function<std::string()> provider_;
};

// 客户端：连接 unix socket 读到 EOF，返回全部文本；失败抛 std::runtime_error
std::string status_query(const std::string& path);

} // namespace pvpn
