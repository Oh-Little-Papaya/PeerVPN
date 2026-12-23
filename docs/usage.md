# PeerVPN 使用指南

[返回快速开始](../README.md) · `peervpn edge --help` · `peervpn supernode --help`

## 无配置试用

仅在可信测试网内使用。服务器运行 `sudo peervpn supernode`，设备运行 `sudo peervpn edge 192.0.2.1`。把 IP 换成服务器实际地址。此模式默认允许注册，首次连接会记住服务器公钥。

## 公网接入

按[首页](../README.md)用 `peervpn init` 生成一次共享配置。它包含准入密钥和服务器公钥指纹，服务器与设备读取同一份文件。重启时直接指定原文件即可。升级时可先更新服务器，旧版设备也能用这份配置接入。

- 默认端口是 UDP 9000。自定义端口时用 `sudo peervpn init 192.0.2.1:9100`，同步放行 UDP 9100。
- 每台机器保留独立的 `/var/lib/peervpn/identity.key`。只分发 `peervpn.conf`，复制后权限设为 `600`。
- 更换服务器身份后，用 `sudo peervpn supernode --show-fingerprint` 核对新指纹，更新设备配置中的 `sn_fingerprint`。

## 常用选项

以下命令展示参数写法。使用共享配置时，可把 `edge 192.0.2.1` 换成 `edge --config peervpn.conf`。

| 目的 | 命令 |
| --- | --- |
| 自定义地址池 | `peervpn supernode --pool 10.99.0.0/16` |
| 双栈监听和 IPv6 虚拟地址 | `peervpn supernode --listen '[::]:9000' --pool-v6 fd00:10::/64` |
| 非默认端口 | `peervpn edge 192.0.2.1:9100` |
| IPv6 接入 | `peervpn edge 2001:db8::1` 或 `peervpn edge '[2001:db8::1]:9100'` |
| 多台服务器 | `peervpn edge 192.0.2.1 192.0.2.2` |
| 多核设备试用双队列 | `peervpn edge 192.0.2.1 --workers 2` |
| 只用中继 | `peervpn edge 192.0.2.1 --relay-only` |
| 共享本机局域网 | `peervpn edge 192.0.2.1 --route 192.168.50.0/24` |
| 共享本机的上网出口 | `peervpn edge 192.0.2.1 --exit-node` |
| 自动选择出口 | `peervpn edge 192.0.2.1 --use-exit` |
| 指定出口 | `peervpn edge 192.0.2.1 --exit-via 10.0.0.4` |

默认使用一个线程，自动尝试 UDP GSO/GRO。多流大包可试 `--workers 2`，或在 `[edge]` 写 `workers = 2`（范围 1–8）。内核不支持多队列时回退到单队列。`peervpn status` 显示实际队列数 `tun_queues`、并行批次 `parallel_batches` 和收发卸载包数 `gro_packets`、`gso_packets`。线程数越多，调度开销也越大，建议按实测选择。

TUN 的默认 MTU 从 1500 调整为 1390，给外层 IPv6、UDP 和隧道预留 110 字节。已有的非默认 MTU 保持不变。如果底层链路小于 1500，请按实际路径 MTU 调小 TUN。

服务器地址使用 IP 字面量。原有 `--supernode IP:端口` 写法继续可用。多台服务器使用互不重叠的地址池，分别配置指纹。

子网和出口节点需要内核转发以及 `iptables`，IPv6 转换还需要 `ip6tables`。子网默认启用 SNAT，已有回程路由时可用 `--no-route-snat`。使用出口会改变外网流量路径，请留意远程管理连接。

## 配置文件

命令行覆盖同名配置。列表整体替换。每个数组写在一行，命令行中的连字符在文件里改为下划线。

```toml
[edge]
supernode = ["192.0.2.1", "192.0.2.2"]
name = "laptop"
tun = "pvpn0"
```

下面的规则只允许 `10.0.0.2` 连接本机的 SSH 端口。将它加到接收方的配置末尾，重启生效。

```toml
[acl]
default = "deny"
allow = ["10.0.0.2 -> 10.0.0.3:22"]
```

未配置 `[acl]` 时默认放行。**即使只有空的 `[acl]` 节也默认拒绝**，升级前检查旧配置。源地址按认证对端的虚拟 IP 匹配。端口规则仅匹配能读到端口的 TCP 和 UDP 包。

## 排查连接问题

| 现象 | 先检查 |
| --- | --- |
| 没有虚拟 IP | 服务端 UDP 端口、两端 PSK、指纹和系统时间 |
| 打不开 TUN | Linux 的 `/dev/net/tun` 和 `CAP_NET_ADMIN` 权限 |
| 能注册，无法互通 | 确认对端的 `vip`，检查地址池与本地网段冲突、ACL 和防火墙 |
| 直连不稳定 | 看 `status` 的 `path` 和 `session`，用 `--relay-only` 测试中继 |
| 找不到状态文件 | 数据目录自定义时用 `peervpn status --socket /实际目录/peervpn.sock` |
