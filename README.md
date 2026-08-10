# PeerVPN

一个 P2P VPN（L3，基于 TUN），参考 n2n / Tailscale 架构。
C++20 实现，单线程 epoll 事件循环，唯一外部依赖 libsodium。

## 功能特性

- **虚拟 IP 统一分配**：supernode 持有地址池（`--pool`，VPN 网段唯一事实来源，随 REGISTER_ACK 下发，edge 据此配 TUN 前缀/策略路由/MASQUERADE），edge 注册时分配；**node ID → IP 绑定持久化在 `<data-dir>/bindings`**（每次分配原子重写，supernode 重启不丢，新节点拿不到已绑定的 IP）。
- **节点身份**：每个节点一对长期 Ed25519 密钥（持久化在 data-dir），节点 ID = SHA-256(公钥) 前 16 字节；supernode 校验公钥哈希防冒名注册。
- **端到端加密**：X25519 临时密钥握手 + Ed25519 签名双向认证，HKDF 导出双向会话密钥；DATA 用 ChaCha20-Poly1305 AEAD 加密，外层头部作为 AAD，滑动窗口防重放；定期 rekey（120s，平滑切换：旧接收密钥保留 15s 宽限期解密在途包；INIT 带签名时间戳，旧 INIT 重放不会重置会话）。中间节点（relay / 多跳转发者）看不到明文。
- **NAT 打洞**：PUNCH 同时打洞，supernode 协助（查询时向目标推送地址）；**多候选地址并行打洞**（edge 注册上报局域网地址，supernode 下发每节点最多 8 个候选，同网段直接局域网直连）；**端口预测喷扫**（打洞期间固定源端口，向对端观察端口 ±32 窗口 + 伪随机端口段限量喷扫，缓解端口被改判的受限/顺序分配型 NAT）；**真·对称 NAT 多 socket 生日悖论喷扫**（普通打洞 5s 未通自动升级：开 128 个临时 UDP socket 同时打洞，与对端喷扫包形成 N×M 生日碰撞，单窗口命中率约 92%，命中 socket 保留为该 peer 专用通道；10s 窗口未命中关闭回退中继，`--no-symmetric-spray` 可关闭升级）；打洞失败自动回退 supernode 中继，打通自动切回直连。
- **节点漫游快速收敛**：edge 每 5s 枚举本机接口地址，发现变化立即重注册并对所有 Direct peer 主动 PUNCH 重建映射；收到已知 peer 新地址的合法包立即更新锁定地址；supernode 在节点注册地址变化时主动把新地址推送给其余 peer。漫游后秒级恢复，不再依赖 45s 心跳超时。
- **多跳路由**：签名距离矢量路由交换（ROUTE_UPDATE，毫秒级时间戳防重放 + **毒化逆转**（下一跳为接收方的路由以跳数=16 回告）+ **失效立即触发不可达通告**），用户态 overlay 转发，A→B→C 多跳互通。选路优先级：Direct 直连 > 多跳路由 > supernode 中继。**路由平面只用 Direct 链路**（批次 9：ROUTE_UPDATE 只发 Direct peer、只 Direct 算一跳可达——幻影路径构造性消除，且避免 Relayed 对互通报文把距离矢量连成环；Relayed 目的回退中继覆盖）。故障检测靠直连心跳（批次 9 起 5s keepalive / 15s 超时，原 15s/45s），检测到后触发更新传播为秒级——s7 三跳链杀中间节点受控对比（同拓扑仅切换新旧二进制）：路由收敛 45s→13~14s。链路状态重写的评估论证见 docs/design.md §3.1 末尾。
- **出口节点（exit node）**：节点可宣告为出口（带**连通性自测**：周期 TCP 探测 `--exit-probe` 目标，连续失败自动撤回宣告、恢复自动重新宣告）；其他节点自动选择出口（跳数优先——多路径通告按出口节点分别记录取最优，同跳数比 RTT，失联自动切换）把外网流量经 overlay 发给它出访；支持多跳出口（A→B→C→外网）。
- **子网路由（subnet router）**：节点用 `--route <cidr>`（可重复，v4/v6）把自己所在的内网网段宣告进 overlay（ROUTE_UPDATE 签名传播，复用距离矢量机制），其他节点零配置即可经它访问该网段主机——学到网段路由的节点自动把网段导入 TUN（独立路由表 101 + fwmark 规则防止 peervpn 自身流量回环）；宣告节点开 ip_forward 转发进内网，`--route-snat`（默认开）对转发流量做 MASQUERADE 免配内网回程路由。支持多跳（A→B→R→内网）；多节点宣告同一网段时跳数最小者生效并告警冲突；origin 存活用 ECHO 探测判死，死后网段路由秒级撤销。默认宣告即全员可用，可用 ACL（下条）限制谁能访问。
- **ACL 访问控制**：配置文件 `[acl]` 节配置入向白名单（仅 edge 生效）：`allow = ["<源> -> <目的>[:端口]", ...]`（源/目的为虚拟 IP、网段或 `*`，v6 带端口用 `[addr]:port` 写法），`default = "accept"/"deny"`（配了 `[acl]` 缺省即 deny，不配 `[acl]` 全放行保持原行为）。执行点在 DATA 解密之后——源身份是 AEAD 认证过的节点及其绑定虚拟 IP（内层 IP 源地址可伪造，不参与判定）；端口只匹配 TCP/UDP，其他协议按 IP 层匹配；规则按配置顺序首个命中即放行。一个执行点同时覆盖"谁能访问我本机"与"谁能经我访问我宣告的网段/出口"（出口/子网路由节点用它限制使用方）。ACL 在启动时加载，改动需重启节点。
- **多 supernode 容灾**：预划分不重叠地址段，edge 向全部 supernode 注册；任一 supernode 挂掉不影响已有连接，发现由其余 supernode 兜底。
- **IPv6 underlay**：节点间 UDP 通道支持 IPv6——双栈 socket（`IPV6_V6ONLY=0`）同端口收发 v4/v6；supernode `--listen '[::]:9000'`，edge `--supernode '[2001:db8::1]:9000'`（v6 字面量必须带方括号）；候选地址 TLV 支持 v6（ADDR6/PEER_ENTRY6/PEER_ADDRS6），打洞/中继/漫游在 v6 下自然工作（v6 无 NAT，不做端口喷扫）。内部 v4 地址一律保持 AF_INET 表示（v4-mapped 只在 socket 收发边界转换），v4 行为零变化。
- **IPv6 overlay（可选）**：supernode `--pool-v6 fd00:10::/64` 配置 v6 虚拟网段（不配则纯 v4 行为不变）。v6 虚拟地址 = 池前缀 | v4 虚拟 IP 低 32 位（确定性派生，复用 v4 绑定，无额外分配状态），随 REGISTER_ACK（POOL_CIDR6 TLV）下发；TUN 用 `ip -6 addr add` 配置（v6 配置失败只告警退化为纯 v4）。数据面按 v6 目的地址低 32 位反查 peer；exit node 支持 v6 出访（ip6tables NAT66 + v6 策略路由，best effort）。
- **控制面保护**：REGISTER/PEER_QUERY 由 edge 签名、REGISTER_ACK/PEER_INFO 由 supernode 签名（时间戳防重放 + **签名查重缓存**——窗口内逐字节相同的重放直接拒，缓存 600s 覆盖 ±300s 时间戳窗口，容量上限 + FIFO 淘汰）；supernode 公钥 TOFU 持久化防中间人，**可预置指纹消除首信窗口**（edge `--sn-fingerprint <addr>=<64hex>`，supernode `--show-fingerprint` 打印指纹）；可选 `--psk` 预共享密钥准入；supernode 中继转发前校验源端（src 已注册且注册地址 == 包来源地址），防伪造头部注入垃圾流量。
- **出口探测认证**：出口 RTT 探测 ECHO/ECHO_REPLY 用探测方与出口节点间的 E2E 会话密钥做 HMAC-SHA256 认证（覆盖 cookie + 双方 node_id，与传输路径无关，可经多跳/中继转发）；无会话的候选先握手再探测（本轮跳数兜底），伪造/篡改的 REPLY 直接丢弃，不再能操纵出口选择。
- **批量收发与构建优化**：UDP 收包用 `recvmmsg`、发送攒批用 `sendmmsg`（一个处理周期内的发送入队，周期末一次刷出），收发两侧系统调用降为 1/64（批次 8 起批量上限 64）；TUN 读保持非阻塞 read 循环榨干；默认编译带 `-O2`（数据面热点在本仓库代码，-O0 会放大用户态逐包开销近 2 倍）。loopback 基准（200k 包 × 1200B）：收发 syscall 大幅摊薄；端到端 overlay 基准（docker/bench_e2e.sh，1200B ICMP 往返）：16 并发流容量约 44~47k pps、单流 RTT 约 18µs。批次 8 定量评估过 io_uring/多线程收发：饱和负载下进程 CPU 约 2/3 在内核态协议栈（用户态无法削减），两者预期收益分别 <10% 与 <30%，相对复杂度和风险不划算，维持单线程 epoll 架构（论证数据见 docs/design.md §10 M20）。
- **状态查询 IPC**：运行中的节点监听 unix socket（默认 `<data-dir>/peervpn.sock`，`--status-socket` 可改），`peervpn status [--socket <path>]` 输出纯文本 kv 快照——角色/node_id/虚拟 IP/supernode 连接状态/peer 列表（路径状态、会话年龄、出口 RTT）/当前出口/收发计数；supernode 侧为注册表、候选地址数与中继/注册计数。
- **优雅停机**：SIGINT/SIGTERM 退出前逐项撤销本进程添加的系统配置——use-exit 的 `ip rule`（fwmark 0x70 / not to <网段>）与路由表 100、exit node 的 iptables/ip6tables MASQUERADE（v4+v6 策略路由同理），并删除 status socket 文件；规则在添加成功时登记删除命令，退出时逆序执行，不留残留。
- **配置文件**：`--config <file>` 支持 TOML 子集（手写解析不引库）：`#` 注释、可选 `[edge]`/`[supernode]` 节（角色专属项，顶层为公共项）、`key = value`（字符串/布尔/字符串数组）。所有命令行参数都有同名配置项（`supernode = ["ip:9000", ...]` 数组对应可重复的 `--supernode`）；命令行同名项覆盖配置文件（CLI 出现 `--supernode` 时整体替换数组）。

## 构建

依赖：CMake ≥ 3.16、g++（C++20）、libsodium 运行库（`libsodium23`）。

```bash
# 若系统没有 libsodium 开发头文件（/usr/include/sodium.h），先拉取（免 root）：
bash third_party/fetch_libsodium.sh

cmake -B build && cmake --build build
ctest --test-dir build   # 单元测试（协议 / 加密 / 路由 / 打洞状态机与出口选择 / 绑定 / 配置文件，共 9 项）
./build/bench_mmsg       # 批量收发（recvmmsg/sendmmsg）vs 逐包收发的 loopback 吞吐基准
./build/bench_data       # 数据面逐包开销拆解（raw AEAD 上限 / 发送路径 / 解密路径 / 分配开销）
bash docker/bench_e2e.sh # 端到端 overlay 吞吐基准（docker，1 SN + 2 edge 直连 ping flood）
```

## 快速上手

```bash
# 1. supernode（公网机器）：监听 9000，地址池 10.0.0.0/24（整个 VPN 网段以它为准，可换成
#    其他私网段如 10.99.0.0/16；绑定持久化在 <data-dir>/bindings，重启不丢）
peervpn supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /var/lib/peervpn
#   IPv6 监听（双栈，v4/v6 同端口）：--listen '[::]:9000'
#   可选 v6 虚拟网段（ULA，前缀需 <= /96）：--pool-v6 fd00:10::/64

# 2. 普通节点（可配多个 supernode 容灾；supernode 地址支持 v6，需带方括号）
peervpn edge --supernode 1.2.3.4:9000 --tun pvpn0 --data-dir /var/lib/peervpn
peervpn edge --supernode '[2001:db8::1]:9000' --tun pvpn0 --data-dir /var/lib/peervpn

# 3. 出口节点（需要能通外网 + 系统有 iptables；容器内需 --sysctl net.ipv4.ip_forward=1）
peervpn edge --supernode 1.2.3.4:9000 --exit-node
#   --exit-probe 8.8.8.8  连通性自测目标（默认 114.114.114.114，TCP 探测 53 端口；
#                         连续 2 次失败自动撤回出口宣告，恢复后重新宣告）

# 4. 使用出口的节点（自动选择最优出口，或手动指定）
peervpn edge --supernode 1.2.3.4:9000 --use-exit
peervpn edge --supernode 1.2.3.4:9000 --exit-via 10.0.0.4   # 手动覆盖

# 5. 子网路由（subnet router）：把本机所在内网网段宣告进 overlay，其他节点经本机访问它
#    （容器内需 --sysctl net.ipv4.ip_forward=1；--route 可重复，支持 v6 网段）
peervpn edge --supernode 1.2.3.4:9000 --route 192.168.1.0/24
#   --no-route-snat  关闭默认的 MASQUERADE（此时内网主机需自行配置回 VPN 网段的回程路由）
#   使用侧零配置：学到网段路由后自动把网段导入 TUN（独立路由表 101），优雅停机自动清理

# 其他常用开关
#   --relay-only   强制所有流量经 supernode 中继（打洞失败的兜底/调试用）
#   --no-symmetric-spray  关闭对称 NAT 多 socket 喷扫自动升级（默认开：普通打洞 5s 未通
#                         后开 128 个临时 socket 生日悖论喷扫 10s，未命中回退中继）
#   --name edge1   节点名（仅日志）
#   --psk <hex64>  预共享密钥准入（supernode 与 edge 双向配置一致才准入；不配则开放注册）
#   --config <file>      配置文件（TOML 子集，见下）；命令行同名项覆盖配置文件
#   --status-socket <p>  状态查询 unix socket 路径（默认 <data-dir>/peervpn.sock，"off" 关闭）

# 预置 supernode 公钥指纹（消除 TOFU 首信窗口；可重复，addr 与 --supernode 一一对应）
peervpn supernode --data-dir /var/lib/peervpn --show-fingerprint   # 在 SN 上打印指纹（64hex）
peervpn edge --supernode 1.2.3.4:9000 --sn-fingerprint 1.2.3.4:9000=<64hex> --data-dir /var/lib/peervpn
#   配了指纹的 SN 公钥不匹配即拒绝信任并告警；未配的 SN 保持 TOFU

# 运行中查询节点状态（纯文本 kv 输出，脚本可直接 grep）
peervpn status --socket /var/lib/peervpn/peervpn.sock
```

配置文件示例（`--config /etc/peervpn.conf`，全部命令行参数都有同名配置项）：

```toml
# 顶层为公共项；[edge] / [supernode] 节只对本角色生效
supernode = ["1.2.3.4:9000", "[2001:db8::1]:9000"]   # 数组，对应可重复的 --supernode
tun = "pvpn0"
data_dir = "/var/lib/peervpn"
name = "edge1"
# relay_only = false
# use_exit = true
# exit_via = "10.0.0.4"
# exit_probe = "114.114.114.114"
# route = ["192.168.1.0/24", "fd00:50::/64"]   # 数组，对应可重复的 --route（子网路由宣告）
# route_snat = false                           # 关闭子网路由默认的 MASQUERADE
# symmetric_spray = false                      # 关闭对称 NAT 多 socket 喷扫自动升级
# psk = "<hex64>"
# sn_fingerprint = ["1.2.3.4:9000=<64hex>"]   # 数组，对应可重复的 --sn-fingerprint
# status_socket = "/run/peervpn.sock"

# [acl]   # 访问控制（仅 edge 生效；不配此节 = 全放行；配了缺省 default deny）
# default = "deny"          # 无规则命中时的策略："accept" / "deny"
# allow = [                 # 白名单："源 -> 目的[:端口]"，网段/单 IP/* 通配，按顺序首个命中放行
#   "10.0.0.2 -> 10.0.0.3",         # 只允许 10.0.0.2 访问 10.0.0.3
#   "10.0.0.0/24 -> 192.168.50.0/24",  # VPN 全网段可经本机访问宣告的内网网段
#   "* -> 10.0.0.4:22",             # 任何人可访问 10.0.0.4 的 SSH（端口只匹配 TCP/UDP）
#   "* -> [fd00:10::4]:22",         # v6 目的带端口用方括号写法
# ]

[supernode]
# listen = "0.0.0.0:9000"
# pool = "10.0.0.0/24"
# pool_v6 = "fd00:10::/64"
```

优雅停机：SIGINT/SIGTERM（如 `docker stop`、systemd 默认）即触发清理——use-exit 的
`ip rule`/路由表 100、exit node 的 MASQUERADE（含 v6 NAT66/策略路由）逐条撤销，
status socket 文件删除，日志可见 `cleanup:` 逐条记录；退出后 `ip rule` /
`iptables -t nat -S` 无残留。

完整参数见 `peervpn`（无参数运行输出 usage）。

## 测试

统一入口：`docker/run_tests.sh`（需 docker；默认先干净重建再跑全部）。

CI：`.github/workflows/ci.yml`（push/PR 到 master 触发）——job 1 干净构建 + ctest + fuzz
冒烟；job 2 docker 场景全量。注意 job 2 整个 `run_tests.sh` 在 `debian:bookworm` 容器内
执行（挂 docker.sock 操控宿主机 daemon 建兄弟容器）：runner（ubuntu-latest）的 glibc 比
测试镜像（bookworm-slim）新，而每个场景脚本都会跑 `prepare_rootfs.sh` 从"宿主"收集
ping/ip/iptables——"跳过 glibc 核心库"的策略只在收集方 glibc ≤ 镜像 glibc 时成立，
在 bookworm 容器内收集才能保证工具与 peervpn 二进制和测试镜像 glibc 一致。

```bash
docker/run_tests.sh                 # 全流程：干净构建 -> ctest -> 22 个 docker 场景
docker/run_tests.sh --fast          # 跳过干净重建，用现有 build/
docker/run_tests.sh m5 m6           # 只跑指定场景
docker/run_tests.sh --only m4,m5    # 同上（逗号分隔）
docker/run_tests.sh unit            # 只跑构建 + ctest 单元测试
docker/run_tests.sh --list          # 列出所有测试名
```

每个测试输出 PASS/FAIL 和耗时，结束打印汇总表，exit code 反映整体成败；
各场景完整日志在 `build/test-logs/<名字>.log`。示例输出：

```
----- [unit] running -----
[unit] PASS (35s)
...
==================== 汇总 ====================
测试           结果   耗时
unit           PASS   35s
m1             PASS   41s
...
总计: 23  通过: 23  失败: 0
ALL TESTS PASSED
```

场景脚本也可单独运行（`bash docker/test_m4.sh` 等），覆盖内容：

| 场景 | 覆盖内容 |
|---|---|
| `unit` | ctest：协议编解码与 TLV 畸形输入鲁棒性 / 加密握手与 AEAD / 防重放窗口边界 / 路由表 / 控制面签名与 PSK / 签名查重缓存与 supernode 指纹预置 / ECHO 探测认证 / 候选地址与喷扫端口生成 / 注册过期与 PEER_QUERY 查找与中继认证边界 / 绑定持久化与地址分配 / 打洞 tick 状态机与出口选择 / 配置文件解析器（含畸形输入）与 --config 集成 / ACL 规则解析与匹配 |
| `m1` | 最小骨架：注册/分配/TUN 直连 ping；**edge 重启后 vip 不变**（身份持久化 + WANT_IP）；**同网段直连走局域网候选地址**（日志断言） |
| `m2` | E2E 加密握手 + AEAD；直连场景零中继断言 |
| `m3` | 双网络隔离拓扑，supernode 中继转发 |
| `m4` | NAT 打洞（full-cone 模拟打通 + 严格防火墙回退中继 + **解除阻断后自动切回直连**） |
| `m5` | A→B→C 多跳路由转发；**杀 B 后 A/C 路由快速清除**（毒化逆转 + 触发更新，远小于 60s 过期） |
| `m6` | 多跳出口：A 经 B 到 C 出访"外网"（TEST-NET-3） |
| `m7_multisn` | 双 supernode 容灾：不重叠地址段、杀 SN 不影响已有连接 |
| `m7_failover` | 出口故障快速切换（ECHO 探测判死，<30s 切换恢复） |
| `m8` | 端口预测喷扫打洞：确定性端口改判 NAT（观察端口 +30）下普通打洞必失败，喷扫命中改判端口打通并锁定直连 |
| `m9` | 节点漫游快速收敛：edge 容器换 IP（network disconnect/connect）后 <15s 恢复 ping（漫游检测日志 + SN 地址推送 + 对端地址切换断言） |
| `m10` | 出口连通性自测：断开 exit 的"外网"后探测失败、主动撤回宣告（A 侧出口消失、ping 失败）；恢复后重新宣告、A 重新选中 |
| `m11` | VPN 网段可配置（改进 12）：`--pool 10.99.0.0/16` 下断言 TUN 前缀、ip rule、MASQUERADE 均为下发网段，直连 ping + 出口出访跑通 |
| `m12` | supernode 绑定持久化（改进 13）：重启 SN 容器后绑定保留（新 edge 拿不到已绑定 IP），edge 重启拿回同一 vip |
| `m13` | IPv6 underlay（改进 16）：SN 监听 `[::]`，edge 用 v6 地址注册；注册来源/直连锁定均为 v6 地址（日志断言），ping 通 v4 虚拟 IP 证明 v6 传输通道端到端工作，SN 0 DATA 中继 |
| `m14` | IPv6 overlay（改进 16）：`--pool-v6 fd00:14::/64`，TUN 派生 v6 虚拟地址（前缀 \| v4 vip 低 32 位，断言派生结果）；edge 间 ping6 虚拟 v6 地址（underlay 故意走 v4）；v6 出访经出口节点（ping6 出口节点 eth0 v6 地址 + NAT66 转发日志断言） |
| `s1` | 运维三件套（改进 17/18/19）：`peervpn status` 断言 SN/edge 快照关键字段（注册表/路径/会话/计数）；edge 用 `--config` 配置文件启动 + CLI 覆盖断言；SIGTERM 优雅停机后断言 `ip rule`/表 100/MASQUERADE/status socket 无残留 |
| `s2` | 子网路由（改进 23）：R 配 `--route 192.168.50.0/24` 宣告内网，A 经 B **多跳** ping 通只在内网的主机 H（零配置学到路由 + 表 101 断言 + R 的 SNAT/转发日志 + B 转发 + SN 零中继）；ping 网段内不存在的主机失败（负面对照）；**杀 R 后 A 撤销网段路由**（ECHO 判死 + 毒化传播，实测 19s） |
| `s3` | ACL 访问控制（改进 24）：A 配 `[acl]` 白名单只允许 B 的虚拟 IP（缺省 default deny）——B→A、A→B、B↔C ping 通，C→A ping 不通且 A 有 `acl: deny <C vip> -> <A vip>` 日志（证明是 ACL 拦截而非连通性问题） |
| `s4` | 真·对称 NAT 多 socket 生日悖论喷扫（改进 25）：双网关确定性构造对称 NAT 行为（观察端口入向 DROP = 端点相关过滤，普通打洞/单 socket 喷扫确定性失败；其余端口静态 DNAT = 端点无关过滤，生日碰撞点）——5s 未通自动升级 128 临时 socket 喷扫，命中认领专用通道，双方锁定 direct，ping 通，SN 无新增中继 DATA |
| `s5` | v6 出访完整路径（批次 6）：出口节点 C 第二块网卡挂纯 v6"互联网"段（fd00:66::/64），A ping6 第三台主机 I——A 的 v6 策略路由断言（not to <v6池> → 表 100）+ ping6 通（I 无 overlay 回程路由，通即证明 NAT66）+ C 的 `exit: forward6` 日志 + ip6tables MASQUERADE 命中计数 > 0 + I 邻居表只见 C 的地址 |
| `s6` | NAT66 环境 v6 打洞（批次 6）：三段纯 v6 --internal 网（隔离宿主 v6 污染），双网关 NAT66（MASQUERADE + 端口保持 DNAT 模拟 full-cone），e1/e2 互不可达（sanity 断言）——注册来源为网关公网 v6 地址、打洞锁定 NAT66 映射地址、ping 通、SN 0 DATA 中继 |
| `s7` | 杀节点路由收敛时间断言（批次 9）：三跳链 A→B→C→D（B/C 转发 + SN 零中继断言），杀 C 后 A/B 上到 D 与 D 上到 A/B 的路由全部清除并计时，断言 ≤25s（直连心跳检测 15s + 触发更新传播秒级；改动前同类场景 ~40s 必然失败） |

### fuzz 测试（解析器鲁棒性，批次 7）

手写的二进制/文本解析器是攻击面——TLV（proto）、握手消息（HANDSHAKE_INIT/RESP、
DATA 解密、ECHO 认证）、ROUTE_UPDATE、控制消息签名拆分（control_verify）、ACL 规则、
配置文件（TOML 子集），各有独立 fuzz 目标。宿主机 g++ 10.2 没有 `-fsanitize=fuzzer`
（clang 特性），故用 AFL 风格手写驱动（内置合法种子 + 随机变异循环）配合
`-fsanitize=address,undefined`：能发现越界/UB/泄漏即达标。

```bash
tests/fuzz/run_fuzz.sh                  # 全部 6 个目标，每个 60s（独立构建在 build-fuzz/）
tests/fuzz/run_fuzz.sh --seconds 10     # 冒烟（CI 里跑的就是这个）
tests/fuzz/run_fuzz.sh tlv acl          # 只跑指定目标
# 崩溃输入保存在 build-fuzz/fuzz-crashes/crash-<目标>.bin，回放复现：
./build-fuzz/fuzz_tlv build-fuzz/fuzz-crashes/crash-tlv.bin
```

fuzz 构建用 `-DPVPN_FUZZ=ON` 单独开目录（`cmake -B build-fuzz -DPVPN_FUZZ=ON`），
sanitizer 选项只作用于 fuzz 目标，不进默认构建、不影响功能代码。

## 已知限制

- **仅 Linux**（TUN/ioctl/ip rule 均平台相关）；依赖系统 `ip`、`iptables` 命令（出口/策略路由/多 supernode 分段场景）。
- 路由协议是距离矢量（批次 9 对"是否重写为链路状态"做了评估，结论保留 DV，论证见 docs/design.md §3.1 末尾：目标规模几十节点下杀节点收敛的瓶颈在故障检测而非传播——传播已被毒化逆转 + 触发更新压到秒级，LS 同样要靠邻居保活发现链路失效）：故障检测靠直连心跳（批次 9 起 5s keepalive / 15s 超时，原 15s/45s；s7 三跳链杀中间节点受控对比收敛 45s→13~14s，≤25s 断言）；路由平面只跑在 Direct 链路上（批次 9，Relayed 目的回退中继），多跳路由因而依赖沿途打洞成功（打洞失败的相邻节点间没有多跳路径，等价于走中继）；更大直径/复杂拓扑下仍可能短暂计数到无穷大，跳数上限 16 兜底。
- restricted-cone 双 Linux NAT 对打洞存在死锁（先入向包抢占 conntrack 元组导致 NAT 把出向端口伪随机改判，双方目标端口永远错位）；已实现两级喷扫：端口预测喷扫（观察端口 ±32 窗口 + 伪随机段，与普通打洞并行）打通**顺序分配/小步长改判**型 NAT（docker m8 端到端验证），真·对称 NAT（端点相关映射 + 端点无关/地址相关过滤）由**多 socket 生日悖论喷扫**覆盖（普通打洞 5s 未通自动升级，128 临时 socket × 640 喷扫端口，单窗口命中率约 92%，docker s4 端到端验证）；双端严格端点相关过滤（如双 Linux conntrack NAT 默认行为）理论上任何打洞方法都无法穿透，仍靠中继兜底。
- supernode 公钥信任默认为 TOFU（首次信任）；可用 `--sn-fingerprint` 预置公钥指纹（`--show-fingerprint` 在 SN 上打印）消除首信窗口，未预置时首次接入被中间人劫持不在防护范围内。
- 出口连通性自测依赖单一探测目标（`--exit-probe`）：目标本身宕机/被运营商劫持时可能误撤或误判出口可用，生产环境建议选稳定就近的探测点。
- 多 supernode 间无状态同步（设计上各自独立，靠 edge 双注册合并视图）。
- 子网路由（改进 23）：默认宣告即全员可用，访问控制用 `[acl]` 配置（改进 24，仅入向白名单、启动时加载改动需重启）；宣告网段与本机接口网段重叠的节点不安装该网段的内核路由（告警冲突），这类节点无法用 overlay 访问该网段；子网转发流量不走 supernode 中继（Relayed 不算可达路径，origin 须经直连/多跳路由可达）；宣告网段内不应包含其他 overlay 节点的 underlay 地址（该网段会被导入各节点 TUN）。
- IPv6：underlay（节点间 UDP 通道）v4/v6 双栈支持；v6 打洞不做端口预测喷扫（v6 通常无 NAT，映射端口不会被改判，喷扫无意义）；NAT66 环境下注册/打洞/直连已端到端验证（docker s6，端口保持型/full-cone NAT66；端点相关过滤的双 Linux MASQUERADE NAT66 与 v4 同理存在 conntrack 死锁，仍靠中继兜底）。overlay 的 v6 出访为 best effort（NAT66 依赖系统 ip6tables；v6 转发/策略路由配置失败只告警退化为纯 v4）；v6 出访经第三台主机的完整 NAT66 转发已端到端验证（docker s5：A → overlay → 出口节点 NAT66 → 外网主机 → 回程，含 MASQUERADE 命中计数与外网主机侧旁证）。v6 虚拟地址派生要求池前缀 ≤ /96。
