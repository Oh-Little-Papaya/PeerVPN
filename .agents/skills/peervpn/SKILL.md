---
name: peervpn
description: PeerVPN 项目的关键信息——架构、代码地图、构建测试、docker 测试环境的坑、调试技巧、使用方法和已知限制
type: prompt
whenToUse: 在本仓库开发、调试、测试、部署或使用 PeerVPN 时（改代码、跑测试、排查打洞/路由/出口问题、部署节点等任何场景）
---

# PeerVPN 项目指南

P2P VPN（L3，TUN），参考 n2n/Tailscale。C++20 + 单线程 epoll，唯一外部依赖 libsodium。设计文档 `docs/design.md`（已定稿，8 个关键决策见 §11），用法详见 `README.md`。

## 架构速览

- 单一二进制 `peervpn`，两种角色：`supernode`（公网，注册中心+地址分配+打洞协助+中继兜底）和 `edge`（普通节点，TUN + 虚拟 IP）。
- 身份：长期 Ed25519 密钥持久化在 `<data-dir>/identity.key`；node_id = SHA-256(公钥) 前 16B，同时充当 overlay 转发地址。
- 数据面：E2E 加密（X25519 握手 + ChaCha20-Poly1305，外层头部做 AAD，**TTL 字节在 AAD 中置 0**——它会被转发节点递减）。中间节点/relay 看不到明文。
- 转包统一外层头部 `type(1B)|dst_id(16B)|src_id(16B)|ttl(1B)`，控制消息 payload 是 TLV。转发节点只读头部、ttl-1。
- 选路优先级：**Direct 直连 > 多跳路由 > supernode 中继**。打洞状态机 Idle/Punching/Direct/Relayed 只决定"到下一跳 peer 的真实地址怎么发"。
- 路由：签名距离矢量（ROUTE_UPDATE，毒化逆转，跳数上限 16，60s 过期，下一跳失联级联删除；**多路径记录**——同一目的各下一跳记录全保留，最优消失次优回填）。**批次 9（项 14）评估过是否重写为链路状态（LS），结论保留 DV**（论证在 design.md §3.1 末尾：杀节点收敛瓶颈在故障检测而非传播，LS 同样靠邻居保活检测链路失效；几十节点/直径 2~4 下 LS 无感收益不覆盖重写出口墓碑/子网三级记录等已验证语义的风险）；落地增强：① 直连心跳 15s/45s → 5s/15s；② **路由平面限定 Direct 链路**（`routing_plane_peer`：ROUTE_UPDATE 只发 Direct peer、只 Direct 算一跳可达——幻影路径构造性消除；先做的"ROUTE_UPDATE 兼作 Relayed 存活证明"原型被 s7 实测否决：非相邻 Relayed 对互通报文把 DV 连成三环，杀节点后计数到无穷大涨至 16 跳（>30s），毒化逆转只防双节点环—— Relayed 目的回退中继覆盖，只损失等价路径）。收敛数据：s7 三跳链杀中间节点受控对比（同拓扑仅换二进制）45s→13~14s，断言 ≤25s。出口能力作为 `0.0.0.0/0` 条目随路由传播，天然支持多跳出口；出口候选按 origin 分通告者记录跳数取最优。
- 子网路由（改进 23）：edge `--route <cidr>`（可重复，v4/v6）把内网网段宣告进 overlay（ROUTE_UPDATE 的 SUBNET_ENTRY，"经 origin 可访问 net/prefix"，随路由签名传播）；学习侧按（网段,origin,通告者）三级记录，最长前缀匹配取最优 origin（跳数小者优先，**Relayed 不算可达**——幻影路径防环），网段装表 101（fwmark 0x70 走主表防自身流量回环）；宣告节点 ip_forward 转发 + `--route-snat`（默认开）MASQUERADE 免回程配置；origin 用 ECHO 探测判死（3 次未应答删宣告+毒化）。
- ACL 访问控制（改进 24）：配置文件 `[acl]` 节入向白名单（仅 edge），`allow = ["src -> dst[:port]", ...]` + `default`（不配 [acl] 全放行；配了缺省 deny）。执行点在 handle_data 解密后——源取 AEAD 认证的对端绑定 vip（内层源 IP 可伪造不用），首个命中放行，端口只匹配 TCP/UDP；同一执行点覆盖本机/宣告网段/出口三种访问。启动时加载，改动需重启。
- 出口节点：`--exit-node`（开 ip_forward + iptables MASQUERADE + **连通性自测**：每 10s TCP connect `--exit-probe`（默认 114.114.114.114）:53，连续 2 次失败改发 hops=16 主动撤回宣告、恢复即重新宣告）；使用方 `--use-exit` 自动选（跳数优先、ECHO RTT 次之、3 次探测失败判死切换；**判死立 60s 防复活墓碑**，忽略邻居通告里该 origin 的出口宣告，否则邻居路由（对端 keepalive 15s 超时 + 级联删除）消失前死候选被立刻学回、选择滞后粘回死出口——批次 6 修 m7_failover 21s~41s 抖动）；fwmark=0x70 策略路由防止自身 UDP 进隧道。

## 代码地图（src/）

- `main.cpp`/`config.*`：参数解析与角色分发（`--supernode` 可重复、`--relay-only`、`--exit-node`、`--use-exit`、`--exit-via`、`--name`、`--data-dir`、`--pool-v6`）
- `tun.*`：TUN 创建 + **ioctl 配置 v4 地址**（SIOCSIFADDR 等，不依赖 ip 命令）；v6 地址用 fork/exec `ip -6 addr add`（改进 16，失败只告警退化为纯 v4）
- `transport.*`：UDP socket + epoll 事件循环；**地址泛化为 sockaddr_storage（改进 16）**：单个 AF_INET6 双栈 socket（V6ONLY=0）同端口收发 v4/v6，v4-mapped 只在收发边界转换、内部一律 AF_INET/AF_INET6 原生表示，内核无 v6 时回退 AF_INET；parse_addr 支持 `[v6]:port`（必须带方括号）；**批量收发**（改进 15，批次 8 起批量上限 64）：`UdpBatchBuf`（recvmmsg，每 epoll 唤醒最多 64 包，level-trigger 兜底剩余）+ `UdpSendQueue`（攒批，处理周期末一次 sendmmsg；拼接缓冲 arena 无逐包堆分配）；`_GNU_SOURCE` 在 transport.cpp 顶部定义
- `proto.*`：外层头部 + TLV 编解码（改协议必同步 tests/test_proto.cpp，含畸形输入 fuzz 用例）；**AddrCand 统一 v4/v6 地址**（is_v6 + 16B 网络序 IP + 主机序 port；v4 线格式不变，v6 走新 tag ADDR6=14/PEER_ENTRY6=15/PEER_ADDRS6=16/POOL_CIDR6=17）；v6 地址工具：ip6_from/to_string、ip6_mask_prefix、ip6_in_pool、**vip6_from_vip4/vip4_from_vip6**（v6 虚拟地址 = 池前缀 | v4 vip 低 32 位，确定性派生）
- `crypto.*`：身份、握手（INIT 带签名时间戳防旧 INIT 重放）、AEAD、ROUTE_UPDATE 签名、防重放窗口、PeerSession（含 rekey 依据/平滑切换宽限期旧密钥）、控制面签名 control_sign/verify（含 PSK 门 + **签名查重缓存 SeenSigCache**，600s 覆盖 ±300s 时间戳窗口，改进 22）、supernode 公钥 TofuStore（含 **pin 指纹预置**，改进 21）、**ECHO 探测 HMAC 认证 build/verify_echo_payload**（E2E 会话密钥，改进 20）
- `peer.*`：peer 表 + PathState 打洞状态；打洞候选地址合并 merge_candidate_addrs（去重/上限 8）与端口预测喷扫端口生成 spray_ports（round 0 = 观察端口 ±1..±32，round 1..4 = 确定性伪随机 64 端口）；**打洞 tick 决策 punch_tick**（改进 14 从 edge 抽出的纯状态机，单测 tests/test_edge.cpp；状态机参数 kPunchTimeout/kDirectTimeout 等在本头文件；改进 25 起签名带 sym_spray_enabled，普通打洞 5s 未通迁移出 sym_start/sym_punch/sym_stop 动作进入多 socket 阶段——kSymSprayWindow 10s 窗口 + kSymSprayGrace 10s 关闭宽限 + kSymSprayRounds 15 轮喷扫上限 + kSymSockets 128 临时 socket）
- `routing.*`：距离矢量路由表；**出口选择比较 select_best_exit**（改进 14 从 edge 抽出的纯逻辑，跳数 > RTT > node_id，单测 tests/test_edge.cpp）；**SubnetRouteTable 子网路由簿**（改进 23：网段->origin->各通告者记录，学习/撤回/级联/过期/最优 origin/最长前缀匹配，单测 tests/test_routing.cpp）
- `edge.*`：**核心状态机**（注册/打洞/会话/选路/转发/出口选择/rekey，改动最频繁）。打洞增强（M8）：注册时枚举本机接口上报局域网候选地址；Punching 中向全部候选并行 PUNCH；与普通打洞并行做端口预测喷扫 send_spray（5 轮 × 64 端口 × 200ms）。**真·对称 NAT 多 socket 生日悖论喷扫**（改进 25）：普通打洞 5s 未通自动升级（--no-symmetric-spray 关闭）——开 128 个临时 UDP socket 向对端观察地址 PUNCH（各占一个不可预测映射端口当对端喷扫的靶子），任一临时 socket 收到 Punching/Relayed peer 的合法包即命中，该 socket 保留为该 peer 专用通道（PeerPath::ded_fd，收发必须经它——对称 NAT 映射绑在 socket 上），命中立即回 PUNCH 绕过节流防单边死直连；窗口 10s 耗尽后临时 socket 进入 10s 关闭宽限（只收不发，收留迟到命中）。on_punch_tick/select_exit 的决策逻辑已抽出到 punch_tick/select_best_exit，本类只留副作用（日志/毒化/收发）
- `supernode.*`：注册表（验签 + 可选 PSK 准入，每节点记录多候选地址并全量下发）、地址分配（`--pool` 为 VPN 网段唯一事实来源，REGISTER_ACK 经 POOL_CIDR TLV 下发；**`--pool-v6` 可选 v6 网段**（POOL_CIDR6 下发，v6 vip 由前缀 | v4 vip 低 32 位派生，无额外绑定，改进 16）；node_id→vip 绑定持久化在 `<data-dir>/bindings`，原子重写、启动加载）、PEER_QUERY 协助、中继转发（源端认证：src 已注册且注册地址==来源地址）
- `binding.*`：supernode 绑定表持久化（保存/加载/原子重写）与地址分配策略（改进 13，单测 tests/test_binding.cpp）
- `acl.*`：ACL 规则解析与匹配（改进 24，纯逻辑可单测 tests/test_acl.cpp；执行点在 edge handle_data 解密后）
- `log.h`：日志 + LogThrottle 限速

## 构建与测试

```bash
bash third_party/fetch_libsodium.sh   # 仅当系统无 sodium.h 时（免 root 拉头文件）
cmake -B build && cmake --build build # -Wall -Wextra 必须零警告；默认 -O2（批次 8，勿用 Release——NDEBUG 会关掉单测 assert）
docker/run_tests.sh                   # 完整回归：干净构建+ctest+22 场景（约 12 分钟）
docker/run_tests.sh --fast            # 日常改代码后用（跳过干净重建）
docker/run_tests.sh m5 m6 / --only m4 / unit / --list
./build/bench_mmsg / ./build/bench_data   # loopback 批量收发基准 / 数据面逐包开销拆解
bash docker/bench_e2e.sh [秒] [并发流]    # 端到端 overlay 吞吐基准（ping flood + peervpn CPU user/sys 拆分）
tests/fuzz/run_fuzz.sh [--seconds N]  # 解析器 fuzz（AFL 风格驱动+ASan/UBSan；-DPVPN_FUZZ=ON 独立构建在 build-fuzz/，崩溃输入在 build-fuzz/fuzz-crashes/，用对应 fuzz_xxx 回放）
```

- 场景日志在 `build/test-logs/<名字>.log`；场景脚本可单跑（`bash docker/test_m4.sh`）。
- **改完代码必须跑 `docker/run_tests.sh --fast`**；改协议/加密/路由核心跑完整版。
- g++ 10.2：避免 ranges 等 gcc10 不完整的 C++20 特性。

## docker 测试环境的坑（都是踩过的，勿重蹈）

1. **全程离线构建**：镜像不 apt。测试工具（ping/ip/iptables/peervpn 依赖库）由 `docker/prepare_rootfs.sh` 从宿主机收集进 `docker/rootfs/`（.gitignore 已排除）。
2. **glibc 核心库绝不能收进镜像**：宿主机 glibc 比 bookworm 镜像旧，覆盖会崩所有程序（SKIP_RE 精确匹配 soname，曾误伤 libmnl）。
3. bookworm 的 `/lib`、`/lib64`、`/bin`、`/sbin` 是指向 `/usr/*` 的符号链接，COPY 路径必须映射到 `/usr/` 下。
4. 宿主机是 Debian 10（glibc 2.28），其二进制跑在镜像新 glibc 上没问题，反向不行。
5. docker 网络模拟 NAT：网关容器跑收集来的 iptables（nf_tables 后端，共享宿主内核）；建网时要关 docker 网桥自带 masquerade，否则二次 SNAT 污染打洞包源地址。
6. **restricted-cone 双 Linux MASQUERADE 打洞有 conntrack 死锁**（先入向包占元组导致端口伪随机改判，双方互打互相毒化喷扫通道），test_m4 场景 A 用入向 DNAT 模拟 full-cone 保证确定性——这不是代码 bug。M8 的喷扫只能打通顺序分配/小步长改判型 NAT（test_m8 用确定性改判 + DNAT 模拟宽松过滤验证）。**Linux conntrack NAT 的入向过滤是严格端点相关的**（入向包必须精确匹配某条出向流 reply 元组的源 IP+端口才被 DNAT 回去），`MASQUERADE --random-fully` 只随机化映射端口、不改变过滤严格性，且映射端口 != 真实端口后静态 DNAT 无法对应 socket——所以 test_s4 用"其余端口静态 DNAT 到 edge（端口保持）+ 观察端口在 filter/FORWARD 按 **conntrack 转换前外部目的端口**（`-m conntrack --ctorigdstport <obs>`）DROP"构造"端点相关映射 + 端点无关过滤"的真·对称 NAT。两个坑：**nf_tables 后端禁止 nat 表 DROP**；过滤必须按外部映射端口而非 DNAT 后的本地端口——端口保持 NAT 下两者相等，按本地端口 DROP 会把经喷扫流合法回程到主 socket 的包一并杀掉（s4 踩过）。另外该拓扑能真实复现"互打观察端口抢占 conntrack 元组 → 出向流被改判随机端口"（e1 主 socket 到 e2 的流被改判 12541 之类），与真·对称 NAT 的改判机理一致。
7. 容器需要 `--cap-add NET_ADMIN --device /dev/net/tun`；exit node 容器还需 `--sysctl net.ipv4.ip_forward=1`（v6 出口加 `net.ipv6.conf.all.forwarding=1`）。**别用 `ip_local_port_range` 窄化端口范围**——ping 的 ICMP echo socket 也从该范围分配，唯一端口被 peervpn 占用会让 ping 直接 EAGAIN（m8 踩过）。
8. **docker IPv6 网络**（m13/m14）：`docker network create --ipv6 --subnet <v4> --subnet fd00:xx::/64`，容器用 `--ip6` 指定 v6 地址；镜像里 v6 配置依赖 `ip -6` 与 `ip6tables`（prepare_rootfs 已收集）。**v6 地址字面量只能是十六进制**——`fd00:pvpn::` 这类带非 hex 字符的写法 inet_pton 直接失败（踩过）。
9. **多段 docker v6 网络做隔离拓扑必须 `--internal`**（s6 踩过）：普通 docker v6 网桥会在宿主机装 per-网段 ip6tables MASQUERADE（dockerd ip6tables），宿主网桥还发 RA/应答 NDP——"私网"段经宿主转发 + 宿主 NAT66 互通且端口被改判，打洞会锁定到宿主网桥地址（fd00:xx::fe）的假直连、NAT 场景前提全毁。`--internal` 网不装宿主 MASQUERADE、不下发默认路由（edge 需手工 `ip -6 route replace default via <gw>`）。另：容器 `--sysctl net.ipv6.conf.all/default.accept_ra=0` 对已创建的 eth0 不生效（per-接口值优先）。宿主机无 root 时可用 `docker run --network host --cap-add NET_ADMIN` 的容器看宿主 ip6tables/conntrack 排查；tcpdump 可 bind-mount 宿主二进制 + 非 glibc 依赖库（LD_LIBRARY_PATH 指独立目录，**绝不能挂宿主 libc**，坑 #2）。
10. **CI（GitHub runner）glibc 方向与本地相反**（批次 7 踩过）：ubuntu-latest 的 glibc 比 bookworm-slim 测试镜像**新**，坑 #2 的"跳过 glibc 核心库"策略反向不成立（新 glibc 链接的 ping/libstdc++ 在镜像里跑不动，GLIBCXX_3.4.29 not found）；且**每个场景脚本自己都会先跑 prepare_rootfs**（在"宿主"重新收集，前置收集一次没用）。解法：整个 `docker/run_tests.sh` 在 `debian:bookworm` 容器内跑（挂 `/var/run/docker.sock` 建兄弟容器——仓库挂同路径使 docker build 上下文有效；场景若 bind-mount 文件，源路径必须在 workspace 下，见坑 #12；容器内需 apt 装 docker.io + 全部构建/网络工具；结尾 chown 产物给 workspace 属主否则日志目录写不了）。见 `.github/workflows/ci.yml`。另外（run #1 实锤）：runner 上 **BuildKit 拉基础镜像 metadata 报 x509（auth.docker.io 证书校验失败），但经典 puller 正常**——CI 里 `DOCKER_BUILDKIT=0` + 预先 `docker pull debian:bookworm-slim`（本地有镜像后经典构建器完全不碰 registry）。
11. **dash 非交互模式 `jobs -p` 不可靠**（批次 8 踩过）：容器内 `sh -c "... & kill -INT $(jobs -p)"` 杀不掉后台进程（ping -f 永不退出、打点输出写到上百 MB）。后台 job 要显式记 `$!` 再 kill；`ping -f` 必须加 `-q` 抑制逐包打点。
12. **CI 容器内跑场景脚本时，bind-mount 源路径必须对宿主 daemon 可见**（run #3 实锤）：run_tests.sh 在 bookworm 容器内跑、daemon 是宿主的，`mktemp -d` 默认 /tmp 是容器内路径、宿主上不存在——daemon 会把缺失的源路径当空目录挂上容器，s1/s3 的 peervpn 读 `/etc/peervpn.conf` 失败打印 usage 直接退出（容器 is not running）。解法：临时目录建在 workspace 下（CI 容器内外同路径挂载），如 `mktemp -d "$PWD/build/test-tmp/s1.XXXXXX"`。
13. **别依赖 `/proc/net/nf_conntrack`**（run #3 实锤）：GH runner 的 Azure 内核没有该文件（NF_CONNTRACK_PROCFS 未开），m8/s4 在 gw 里解析 conntrack 拿端口全挂。替代：edge 主 socket 真实端口用 `peervpn status` 的 `udp_port=`（为此给 edge status 加了该字段，m8 用）；NAT 观察端口从 SN 的 `register:` 日志按 vip 解析（s4 用）。CI 排查通道：docker-scenarios 失败会自动把 `build/test-logs/` 推到 **ci-logs 分支**（orphan + force-push，workflow 需 `permissions: contents: write`），`raw.githubusercontent.com/.../ci-logs/test-logs/<场景>.log` 匿名可读。

## 调试技巧

- 关键日志：`session established`（E2E 握手）、`path to ...: direct/relayed`（打洞结果）、`spray:`（端口预测喷扫轮次）、`sym spray:`（多 socket 喷扫：开启/命中认领/专用 socket 关闭，改进 25）、`learned peer ... candidates=N`（候选地址数）、`fwd:`（多跳转发）、`relay:`（SN 中继）、`exit: forward`（出口转发）、`exit node: <id> (hops=N)`（出口选择）、`exit probe ... ok/failed`、`withdrawing exit advertisement` / `advertising exit capability`（出口自测状态切换）、`subnet route <cidr> via <id>`（网段路由学习/生效/撤销）、`route: forward`（子网转发）、`subnet origin ... lost`（origin 探测判死）、`acl: deny <src> -> <dst>`（ACL 拒绝，限速）。
- 判路径是否正确：数 supernode 的中继 DATA 数——直连/多跳场景应为 0。
- 进容器看状态：`docker exec <c> ip -4 -o addr show dev pvpn0`、`ip rule`、`ip route show table 100`、conntrack 表查打洞映射。
- 转发类日志已限速（LogThrottle，+N suppressed 是正常计数不是丢包）。
- 排查顺序建议：注册是否拿到 vip → peer 表是否有对方 → 打洞状态 → 路由表 → 出口选择。

## 使用要点

```bash
peervpn supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /var/lib/peervpn
peervpn supernode --listen '[::]:9000' --pool 10.0.0.0/24 --pool-v6 fd00:10::/64  # 双栈监听 + v6 虚拟网段
peervpn edge --supernode 1.2.3.4:9000 --tun pvpn0 --data-dir /var/lib/peervpn
peervpn edge --supernode '[2001:db8::1]:9000' --tun pvpn0 --data-dir /var/lib/peervpn  # v6 underlay（必须带方括号）
peervpn edge --supernode 1.2.3.4:9000 --exit-node   # 出口节点（需系统 iptables；--exit-probe <ip> 改探测目标）
peervpn edge --supernode 1.2.3.4:9000 --use-exit    # 经出口访外网（自动选）
peervpn edge --supernode 1.2.3.4:9000 --route 192.168.1.0/24  # 子网路由：宣告内网网段（可重复，v6 亦可；--no-route-snat 关 SNAT）
# 可选：--psk <hex64> 双向一致才准入（supernode/edge 都配）
# 可选：supernode --show-fingerprint 打印公钥指纹；edge --sn-fingerprint <addr>=<64hex>
#       预置（可重复，与 --supernode 按地址对应），消除 TOFU 首信窗口
```

- 多 supernode 容灾：`--supernode` 重复指定，**各 SN 地址段必须预划分不重叠**（如 /25 各半）；edge 的 IP 由第一个响应的 SN 分配，WANT_IP 让其余 SN 记录同一绑定。
- edge 重启拿回同一虚拟 IP（identity.key + WANT_IP + SN 侧 `<data-dir>/bindings` 持久化绑定）；删 data-dir 等于换新身份。VPN 网段以 supernode `--pool` 为准（REGISTER_ACK 下发，edge 无需配置）。
- 生产节点需要系统 `ip`/`iptables` 命令（出口/策略路由场景）。

## 开发约定与已知限制

- 中文注释；风格与现有代码一致；**不主动执行任何 git 操作，用户明确要求才 commit**。
- 改了设计行为要同步更新 `docs/design.md` 和 README；新协议字段同步 proto 单测。
- 已知限制（README §已知限制 完整清单）：仅 Linux；距离矢量无毒化逆转以外的完整防环（多路径备份可能短暂计数到无穷大，跳数上限兜底）；supernode 公钥默认 TOFU 首信风险（可用 --sn-fingerprint 预置指纹消除）；出口自测依赖单一 --exit-probe 目标；节点漫游靠 45s 心跳收敛（漫游主动检测已秒级）；伪随机改判 + 元组互抢的死锁由多 socket 生日悖论喷扫覆盖（改进 25，s4 验证），双端严格端点相关过滤（双 Linux conntrack NAT 默认行为）理论上不可打洞仍靠中继兜底；v6 出访 NAT66 为 best effort，经第三台主机的完整 NAT66 转发已端到端验证（s5：A→overlay→出口 NAT66→外网主机→回程，含 MASQUERADE 命中计数与外网侧旁证）；NAT66 环境 v6 打洞/注册/直连已验证（s6，端口保持型/full-cone NAT66，三段 --internal 纯 v6 网；端点相关过滤型与 v4 同理中继兜底）；子网流量不走中继；ACL 仅入向白名单、启动时加载（改动需重启）。
- docker 出口场景（m6/m7_failover/m10）必须给 exit 容器传 `--exit-probe 203.0.113.1`（默认探测目标在测试拓扑不可达，不传则 exit 永不宣告）。
- 后续增强候选：exit 多探测点表决、ACL 热加载（SIGHUP 重读配置）。
