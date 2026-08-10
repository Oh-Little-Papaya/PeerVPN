# PeerVPN 设计报告（v0.1 草案）

## 1. 目标与场景

构建一个 P2P VPN，覆盖以下场景：

1. **全互联（mesh）**：多台内网机器 + 一台或多台公网机器，任意两台机器之间可以互相通信（虚拟 IP 互通）。
2. **出口转发（exit node）**：某台机器访问外网不通时，可以把外网流量转给其他能通外网的节点，由它代为访问。例如 `A(内网) <-> B(公网) -> 外网`。
3. **多跳出口**：节点之间连通关系不对称/不完整时，支持多跳。例如 A 能到 B，B 能到 C，A/B 都不通外网，C 通外网；A 通过 B 认识 C，并把外网流量经 `A -> B -> C -> 外网` 转发。

约束：

- C++ 实现，CMake 构建。
- 第一阶段只支持 Linux。
- 工作在网络层（L3，IP 层），基于 TUN 设备，这样对上层应用透明（任意 TCP/UDP/ICMP 都能走 VPN）。

~~明确不做（v1 范围外）：子网路由~~ —— **已实现（改进 23，见 §3.2 / §5.1）**：节点可用 `--route <cidr>` 把自己所在的内网网段宣告进 overlay，其他节点经它访问该网段主机（Tailscale subnet router 语义）。

## 2. 总体架构

### 2.1 节点角色

参考 n2n / Tailscale 的思路，分两种角色（同一进程，通过配置区分）：

- **Edge 节点**：普通节点（内网或公网均可）。创建 TUN 设备，持有虚拟 IP，与其他节点建立加密隧道，收发 IP 包。
- **Supernode（汇聚/介绍节点）**：必须部署在公网可达的机器上。职责：
  - 注册中心：edge 上线后向其注册（虚拟 IP、公网/内网地址、能力标记）。
  - 介绍人（rendezvous）：帮助两个 edge 交换地址，完成 NAT 打洞。
  - 中继（relay）：打洞失败时兜底转发两端流量。
  - 可以部署多台，edge 配置多个 supernode 做容灾；supernode 之间初期互不通信（各自独立），edge 向所有 supernode 注册即可。

注意 supernode 是"逻辑角色"：公网机器通常同时运行 edge + supernode（自己也是网内一员，且天然适合当出口节点）。

### 2.2 关键设计取舍

| 问题 | 选择 | 理由 |
|---|---|---|
| L2 还是 L3 | L3（TUN，纯 IP） | 不需要以太网广播/ARP，协议简单、开销小、路由清晰 |
| 传输层 | UDP 封装 | 便于 NAT 打洞，避免 TCP-over-TCP 的重传叠加问题 |
| 拓扑 | 全互联 P2P + supernode 兜底中继 | 打洞成功后流量点对点直连，supernode 不成为瓶颈 |
| 虚拟 IP 分配 | supernode 统一分配 | 免去逐台手工配置；节点 ID 与 IP 绑定，防止冒用 |
| 加密 | **端到端**：X25519 握手 + ChaCha20-Poly1305（libsodium） | 中间转发节点和 relay 都看不到明文 |
| 路由 | 节点间用简化的链路状态/距离矢量交换 | 支持多跳和出口宣告，规模小不需要复杂协议 |

## 3. 网络模型

- 每个节点一个虚拟 IP（如 `10.0.0.x/24`），写入本地 TUN 设备并配置系统路由。
- 本地进程从 TUN 读到 IP 包 → 查 overlay 路由表 → 找到下一跳 peer → 加密后经 UDP 发往下一跳的真实地址（或经 relay）。
- 反向：UDP 收到包 → 解密 → 写入 TUN，交给内核协议栈。
- **多跳转发**：中间节点解密后查路由表发现目的不是自己，则转发给下一跳 peer（overlay 层转发，类似 IP 路由，但发生在用户态）。

### 3.1 Overlay 路由

每个节点维护一张 overlay 转发/路由表，**以节点 ID 为键**（节点 ID 见 §6，即节点公钥指纹）：

```
目的节点ID (+其宣告的虚拟IP) -> 下一跳节点ID, 跳数, 过期时间
```

数据平面按外层头部的**目的节点 ID** 查表转发，与虚拟 IP 解耦：虚拟 IP 只在两个端点上有意义（源节点查"目的虚拟 IP -> 节点 ID"映射决定发给谁；目的节点解密后写入本地 TUN）。

路由来源：

1. **直连路由**：与本节点直接建立 UDP 通道的 peer，即一跳可达。
2. **路由通告**：peer 之间周期性交换"我能到达哪些节点、跳数多少"（距离矢量）。A 从 B 得知 B 能到 C，A 就生成 `C -> 下一跳 B` 的路由。这解决"A 通过 B 认识 C"。
3. **出口路由（默认路由）**：能通外网的节点宣告自己是 exit node（`0.0.0.0/0` 可用）。其他节点按需把默认路由指向某个 exit node 的虚拟 IP。

路由条目带跳数和超时，用于防环（跳数上限，如 16）和故障收敛（超时删除 + 触发更新）。收敛加速（已实现）：**毒化逆转**——向 peer X 通告时，下一跳为 X 的路由以跳数=16（不可达）回告，X 永远不会把经本节点的路径当作可行路由，防计数到无穷大；**触发更新**——本地路由失效（删除/过期/下一跳失联）立即（1s tick 内）向所有 peer 发不可达通告并持有传播窗口（30s），不等 60s 过期自然消失；收到 hops≥16 的条目视为不可达，仅删除经该通告者学到的记录并视情况继续传播。ROUTE_UPDATE 时间戳为墙钟毫秒（签名覆盖），同秒多次通告不会被误拒。**多路径记录（已实现，改进 11）**：同一目的从不同下一跳学到的记录全部保留（各记录按自身刷新时间分别过期），对外生效跳数最小者（不再 last-writer-wins）；最优记录消失（撤回/过期/下一跳失联）时次优自动回填并触发重通告，全部消失才判目的不可达并传播毒化。出口候选同样按 origin 分通告者记录跳数（见 §5）。

**链路状态 vs 距离矢量评估（批次 9，项 14）：论证后保留距离矢量，做检测侧增强。** 收敛时间 = 故障检测 + 传播。m5 实测杀节点收敛 39s，其中传播部分（毒化逆转 + 触发更新）已是秒级，瓶颈是 45s 直连心跳超时的**检测**环节；链路状态协议同样要靠邻居保活发现链路失效（OSPF dead interval 默认也是 40s 量级），换 LS 不解决瓶颈。目标规模为私网几十节点、拓扑直径 2~4 跳：DV 收敛轮数 ≈ 直径（1s tick 下秒级），计数到无穷大已由毒化逆转 + 多路径记录 + 跳数上限 16 组合兜住；LS 的优势（大拓扑无环收敛、直径无关泛洪）在该规模无感。而完整 LS 重写要动 ROUTE_UPDATE 线格式、签名方案、LSA 泛洪状态机，并在新模型下重新推导全部路由消费方语义（出口多通告者记录与 ECHO 墓碑、子网三级记录与幻影路径防环——每条都是实测踩坑修出、由 docker 场景验证的语义），收益/风险不划算。落地的增强（检测侧）：

- **直连心跳提速**：keepalive 15s→5s、超时 45s→15s（3 次心跳未确认判死，与原 3×15 同构；空闲开销每 peer 每 5s 一个 34B PUNCH，可忽略，NAT 映射保活反而更稳）——直连故障检测最坏 45s→15s。
- **路由平面限定 Direct 链路**（routing_plane_peer）：ROUTE_UPDATE 只向 Direct peer 发送、只有 Direct peer 算一跳可达（与改进 23 子网路由的严格路径同一规则；Relayed 目的由 route_send 回退中继覆盖——经中继的多跳本就要付中继带宽，只损失这条等价路径）。两个动机：(a) **幻影路径构造性消除**——Relayed 没有 PUNCH 心跳，死 peer 的中继"1 跳可达"通告曾被邻居学到后互相刷新、永不消失；(b) **防 DV 环**——这是实现过程中实测发现的：先做过"ROUTE_UPDATE 兼作 Relayed 存活证明"的原型（周期 5s、15s 无证明不算一跳），s7 三跳链杀中间节点时，A-B-D（互为中继可达）经中继学到的备份路由形成**三环计数到无穷大**，跳数涨到 16 才清除（收敛 >30s；毒化逆转只防双节点环，证明的 15s 检测窗口内的幻影通告足以喂环）。限定 Direct 后路由平面退化为真实链路图，上述环不存在，原型弃用。
- **收敛数据（受控对比）**：docker s7 三跳链杀中间节点 C，A/B 上到 D 与 D 上到 A/B 的路由全部清除计时——同拓扑同断言仅切换新旧二进制：旧代码 **45s**（= 45s 心跳检测上限 + 秒级传播），批次 9 后 **13~14s**（= 15s 检测上限 + 秒级传播，连续两次复测 14s/13s），场景断言 ≤25s。若未来规模上到数百节点/更大拓扑直径，按本论证重估 LS。

### 3.2 子网路由（subnet router，已实现，改进 23）

节点可用 `--route <cidr>`（可重复，v4/v6 网段均可）把自己所在的内网网段宣告进 overlay，其他节点经它访问该网段的主机（Tailscale subnet router 语义）。

- **宣告与传播**：ROUTE_UPDATE 新增 SUBNET_ENTRY（"经 origin 可访问 net/prefix"，origin = 宣告节点 node_id；v4 22B / v6 34B，随同一签名覆盖）。宣告节点记跳数 0；复用距离矢量机制逐跳传播（跳数 +1、毒化逆转、触发更新、60s 过期、/0 不收——默认路由留给出口节点语义）。学习侧按（网段, origin, 通告者）三级记录（复用改进 11 的多路径语义：撤回只影响经该通告者的记录，origin 记录全空才传播撤回并重选）。
- **选路**：目的 IP 对学到的网段做**最长前缀匹配**，取最优 origin（有效跳数最小、并列取 node_id 小者，须当下有可达路径）；DATA 的外层目的就是 origin 的 node_id——之后复用既有选路（Direct > 多跳 > 中继），**多跳子网路由天然成立**（A→B→R→内网）。网段路由比出口默认路由更具体，优先匹配。
- **宣告节点转发**：解密后内层目的落在本机宣告网段内的包写回 TUN，交内核转发（ip_forward）进内网；落在本机宣告网段之外的非 VPN 包丢弃（防被当成任意流量的开放转发器；`--exit-node` 的语义不变）。回包反向：内网主机的回包经宣告节点查 vip→peer 加密送回。
- **回程免配（--route-snat，默认开）**：宣告节点对"VPN 网段 → 宣告网段"的转发流量做 MASQUERADE（SNAT 到自己的内网 IP），内网主机看到的来源是宣告节点本身，回包自然回到它——内网侧零配置。`--no-route-snat` 关闭（此时内网主机需自行配置回 VPN 网段的路由）。
- **使用侧零配置**：学到网段路由的节点自动 `ip route replace <cidr> dev tun`（主表；use-exit 节点的 `not to <vpn网段>` 策略路由结果一致），把该网段流量导入 TUN；网段撤销/全 origin 失联时删路由。规则在添加成功时登记撤销命令，优雅停机清理（改进 18 同机制）。
- **冲突处理**：多节点宣告同一网段时各 origin 记录并存，跳数最小者生效（并列取 node_id 小者，先到与否不影响），日志告警冲突；宣告网段与本机接口网段重叠时告警且**不安装**内核路由（避免抢走本地直连路由）。
- **边界**：默认宣告即全员可用；访问控制已实现（改进 24，见 §6 的 ACL 条目）——宣告/出口节点可用 `[acl]` 白名单限制哪些节点能经自己访问网段/出口。

## 4. 连接建立流程

### 4.1 注册、地址分配与发现

**虚拟 IP 由 supernode 统一分配**（已确定）：

1. Supernode 配置一个地址池（如 `10.0.0.0/24`），自身占用池内第一个地址。**地址池是 VPN 网段的唯一事实来源（已实现，改进 12）**：池网段随 `REGISTER_ACK` 下发（POOL_CIDR TLV，tag 13），edge 据此配置 TUN 地址前缀、use-exit 策略路由的 `not to <网段>` 规则与 exit 节点 MASQUERADE 源网段，全链路不再有写死的网段；旧 supernode 未下发时 edge 回退与 vip 同段的 /24（默认 `10.0.0.0/24` 兼容）。池前缀合法性在 supernode 启动时校验（限 /8~/30，非私网地址只警告不拒绝）。
2. Edge 首次启动时只持有长期密钥对（节点 ID），向 supernode 发送 `REGISTER`（不含虚拟 IP，或携带"希望续用的旧 IP"）。
3. Supernode 为节点 ID 分配池内空闲 IP，**持久化 `节点 ID -> 虚拟 IP` 映射**（已实现，改进 13）：`<data-dir>/bindings` 文本文件（每行 `node_id_hex vip`），每次分配变化后原子重写（写临时文件再 rename），启动时加载；已持久化的绑定是分配权威——同一节点重启拿回相同 IP，WANT_IP 与已有绑定冲突时以绑定为准，新节点拿不到已被绑定的 IP。
4. `REGISTER_ACK` 返回分配结果与池网段，edge 拿到后才配置 TUN 并上线。IP 与节点 ID 绑定，其他节点可据此校验"这个虚拟 IP 确实属于这个公钥"，防止冒用。
5. 多 supernode 场景（**已确定：预划分不重叠地址段**）：部署时给每个 supernode 配置互不重叠的地址池段（如 SN1 用 `10.0.0.0/25`、SN2 用 `10.0.0.128/25`）。每个 edge 指定一个"分配 supernode"（默认 supernode 列表第一个），首次注册向它申请 IP；之后向所有 supernode 注册时都携带已分配的 IP，其余 supernode 只记录、不分配。地址段不重叠从配置上保证不同 supernode 的分配互不冲突，supernode 之间无需任何状态同步协议。网段路由（改进 12）：edge 以分配 SN 下发的段为本网段配 TUN 前缀，从其余 SN 的 ACK 学到的段逐个加 TUN 路由（`ip route replace <段> dev tun`）；仍不在任何已知段的 peer vip（来自本节点未注册的 SN）按 /32 补 TUN 路由——否则段外地址会被内核丢给默认路由而不进隧道。

**发现流程**：

1. Edge 向配置的每个 supernode 周期性 `REGISTER`（兼作 keepalive）。
2. Supernode 回应已知 peer 列表（或按需 `PEER_QUERY` 查询）。
3. Edge 拿到目标 peer 的候选地址（公网映射地址 + 内网地址）后，尝试直连。

### 4.2 NAT 打洞

1. A 想和 C 直连，从 supernode 处获取 C 的**候选地址集**；supernode 同时通知 C "A 想连你"。
2. 双方同时向对方各候选地址发 UDP 打洞包（PUNCH），穿透 NAT 映射。
3. 任一方向收到对方打洞包即认为通道可用（以实测来源地址为准），随后进行加密握手（见 §6）。
4. 打洞失败（对称 NAT 等情况）→ 退化为经 supernode **中继**转发。中继通道也要加密，supernode 看不到明文。

**多候选地址并行打洞（已实现）**：edge 注册时枚举本机接口，把局域网地址（IPv4 + IPv6 全球单播，排除回环/链路本地与 TUN 网卡，改进 16）+ UDP 端口随 REGISTER 上报；supernode 注册表为每个节点维护候选地址集——观察到的注册来源地址置顶 + edge 上报的地址，按 (family,IP,port) 去重、上限 8 个、每次注册刷新——并随 REGISTER_ACK / PEER_INFO 全量下发（PEER_ADDRS/PEER_ADDRS6 TLV）。edge 打洞期间向**全部候选地址并行**发 PUNCH（同网段时局域网地址往往直接通，免去 NAT 往返；v6 候选同理，改进 16）；任一候选地址收到合法包即锁定该地址进入 Direct，Direct 后 keepalive 只发已锁定地址。

**端口预测喷扫（已实现）**：restricted-cone / 顺序分配型对称 NAT 可能把节点的出向映射端口改判成与 supernode 观察值不同的端口（如 conntrack 元组冲突、按目的顺序分配），此时向观察地址打洞永远不通。缓解：打洞期间本端源端口固定（同一 UDP socket，Linux MASQUERADE 下出向端口不变），与普通 PUNCH **并行**向对端观察 IP 的一批预测端口喷扫 PUNCH——round 0 为观察端口 ±1..±32（顺序分配型 NAT 的改判端口通常落在附近），round 1..4 为按 peer 确定性派生的伪随机端口各 64 个（[1024,65535]）；每 200ms 一轮、每轮 64 端口、最多 5 轮（限量避免变成端口扫描器）。对端入向收到任何一个喷扫包即锁定本端真实映射端口，回 PUNCH 即打通。喷扫与普通打洞并行（而非超时后才开始）是有意的：首轮喷扫突发抢在对端 PUNCH 到达前建立 conntrack，晚了会被对端 PUNCH 抢占元组毒化出向端口（确定性输掉竞态）。PEER_INFO 推送触发双方同时进入打洞/喷扫窗口，同时性进一步缓解 conntrack 死锁。

注意单 socket 喷扫**不能**解决所有死锁：真实 restricted-cone 双 Linux NAT 的改判偏移是伪随机的（nf_nat 随机起点），且双方互打会互相抢占 conntrack 元组，±N 窗口无法稳定覆盖——这种情况由下面的多 socket 喷扫或中继兜底。

**多 socket 生日悖论喷扫（已实现，改进 25）**：真·对称 NAT（端点相关映射且伪随机不可预测）下同一 socket 换目的地址就换映射端口，单 socket 喷扫无能为力。解法是数量换概率：普通打洞 + 单 socket 喷扫 5s 未通后自动升级（`--no-symmetric-spray` 关闭；v6 无 NAT 不启用）——本端开 128 个临时 UDP socket（各占一个不可预测的映射端口）同时向对端观察地址发 PUNCH 维持映射，对端同时向本端观察 IP 的伪随机端口喷扫（喷扫轮数上限从 5 放宽到 15，即 640 包）。任一对（本端某 socket 的映射端口, 对端某喷扫包的目的端口）命中即打通：单方向命中率 ≈ 1-exp(-N×M/65535)，N=128、M=640 时约 72%，双向独立叠加单次窗口约 92%；窗口 10s 未命中关闭全部临时 socket 回退中继，30s 后重试（两次窗口累计约 99.4%）。**打通识别**：任一临时 socket 收到对端（peer 表内、Punching 状态）的合法包即命中——该 socket 保留为与该 peer 通信的**专用通道**（对称 NAT 下主 socket 换目的会换端口，必须把命中 socket 固定下来收发；keepalive/DATA 都经它），其余临时 socket 立即关闭。临时 socket 随打洞窗口动态开关（EventLoop 支持 remove_fd），fd 占用上限 128/peer；开不成（fd 耗尽）直接回退中继。该机制要求 NAT 入向过滤不是严格端点相关（真实对称 NAT 多为端点无关/地址相关过滤）；双端严格端点相关过滤（如双 Linux conntrack NAT）理论上任何打洞方法都打不通，仍靠中继兜底。

### 4.3 会话维持

- 每个 peer 会话有 keepalive（Direct 状态 5s 空闲发 PUNCH 兼作心跳，维持 NAT 映射；15s 无确认回退重打洞或切中继——批次 9 由 15s/45s 缩短，见 §3.1 末尾评估）。
- 网络切换（IP 变化）时重新注册 + 重建会话；局域网候选地址随每次注册（10s）重新枚举刷新。
- **节点漫游快速收敛（已实现）**：edge 每 5s 枚举本机接口地址，发现地址集变化（漫游/网络切换）立即向所有 supernode 重注册（不等 10s 周期），并对所有 Direct peer 主动发 PUNCH 重建映射；对端视角下，任何来自已知 peer 新地址的合法包（验签/解密通过）都立即更新锁定地址并记日志；supernode 发现节点注册地址变化时主动把新地址 PEER_INFO 推送给其余在线 peer，对端据此向新地址探测打洞（Direct 保留实测地址不盲切，漫游回包到达即切换）。实测漫游后秒级恢复，不再依赖 45s 心跳超时被动收敛。

## 5. 出口节点（访问外网）

这是本项目区别于普通 mesh VPN 的核心功能。

1. **能力宣告**：能通外网的节点（管理员配置 `--exit-node`）在路由通告中声明 `0.0.0.0/0 via 我`（EXIT_ENTRY：出口节点 id + 跳数）。**连通性自测（已实现，改进 10）**：exit node 周期性（10s）向探测目标（`--exit-probe <ip>`，默认 114.114.114.114，TCP connect 53 端口——选 TCP 而非 ICMP，不依赖 raw socket/CAP_NET_RAW；connect 成功或对端 RST 都证明双向 IP 连通）自测外网连通性；连续 2 次失败停止宣告——ROUTE_UPDATE 改发 hops=16 的出口条目**主动撤回**（随毒化持有窗口向下游传播，客户端快速切换，不干等 60s 过期），恢复成功后立即重新宣告。探测 socket 打 SO_MARK（fwmark 0x70），与 use-exit 策略路由兼容不回环。
2. **出口选择（已确定：自动选择）**：节点收集所有 exit node 的宣告，按以下优先级自动选出当前出口：
   - **跳数最少**优先（overlay 路由的跳数）；**按 origin 分通告者记录（已实现，改进 11）**：同一出口的宣告从不同 peer 到达时分别记录跳数，该 origin 的有效跳数取最小值参与比较（多路径通告不再 last-writer-wins）；某通告者撤回/过期只影响其自身记录，全部消失才移除该候选并继续传播撤回；
   - 跳数相同则**延迟最低**优先（对各 exit node 周期性发轻量探测包测 RTT，如每 30s 一轮）；
   - 当前出口失联/超时自动切换到次优节点，出口恢复后不主动切回（避免抖动，除非当前出口失败）。**ECHO 判死防复活墓碑（批次 6）**：ECHO 连续 3 次未应答判死移除候选时，对该 origin 立 60s 墓碑——持有期内忽略邻居距离矢量通告里该 origin 的出口宣告。不挡的后果：邻居的路由过期（对端 keepalive 15s 超时 + 级联删除）前其周期通告会立刻把死出口学回来，而"当前出口仍在候选且有路径则不切"的滞后检查会把节点粘回死出口整一轮探测周期，恢复时间在 21s~41s 间抖动（m7_failover 曾因此阈值失败）。
   - 保留配置项 `exit-node: <节点ID或虚拟IP>` 作为手动覆盖，调试用。
   - 实现方式：用 Linux 策略路由 —— 建一张独立路由表，默认路由指向 TUN，避免与节点自身上网的默认路由冲突（否则自己访问 supernode 的流量会被回环进隧道）。
3. **出口节点转发**：exit node 从 TUN 读到目的地址不在 overlay 网段的 IP 包后：
   - 做 SNAT/MASQUERADE（netfilter，程序自动配置 iptables/nftables 规则）；
   - 开启内核 `ip_forward`；
   - 回包走反向路径写回 TUN。
4. **多跳出口**：A 的出口是 C，但 A 到 C 不直连 —— 无所谓，overlay 路由表里有 `C via B`，包按多跳转发走到 C，再由 C 出访外网。出口功能与多跳路由自然组合。

**子网路由（§3.2）与出口节点互为补充**：出口节点把"任意外网目的"（0.0.0.0/0）引入 overlay，子网路由把"指定内网网段"引入 overlay；两者共用同一套宣告/传播/多跳转发/MASQUERADE 机制，网段路由最长前缀匹配优先于出口默认路由。

## 6. 安全设计

**已确定：端到端加密（E2E）。** 多跳转发路径上的中间节点（包括 supernode relay 和其他 edge）只能看到外层路由元数据（源/目的节点 ID、TTL），看不到 IP 明文。唯一例外是 exit node：出访外网的流量以它为终点，它必须解密后才能转发到外网（与 Tailscale exit node 语义相同，属预期行为，管理员自行选择信任哪个 exit node）。

- **身份**：每个节点一对长期 Ed25519 密钥，**节点 ID = 公钥的 SHA-256 哈希截断至 128 bit（16B，已确定）**。supernode 用节点 ID 做注册认证；节点 ID 同时充当 overlay 转发地址（见 §3.1）。握手时双方交换完整公钥，各自校验公钥哈希与对端节点 ID 一致，截断不构成认证弱化。
- **会话建立（任意两节点间，含不直连的情况）**：
  - 握手消息作为控制包，按目的节点 ID 经 overlay 多跳路由送达（此时双方可能还没有会话）。握手的安全性不依赖传输路径，因为消息用双方长期密钥签名认证，中间节点无法伪造。
  - 握手流程（简化 Noise-IK 思路）：发起方发送临时 X25519 公钥 + 长期 Ed25519 签名；响应方同样回复。双方 ECDH 后经 HKDF 导出双向会话密钥，同时完成双向身份认证；带随机数防握手重放。
  - **握手 DoS 收紧**：HANDSHAKE_INIT 携带发起方时间戳（墙钟毫秒，签名覆盖，对同一 peer 单调递增）。响应方已有会话时，只接受时间戳更新的 INIT——旧的、不同的 INIT（验签合法但为重放）直接忽略，不重置已建会话；逐字节相同的 INIT 重传保持幂等（重放缓存的 RESP，不重建会话）。
- **数据加密**：ChaCha20-Poly1305 AEAD，收发方向各一把密钥；nonce 为单调递增计数器，接收方滑动窗口防重放。外层头部（源/目的节点 ID、TTL 等）作为 AEAD 的 AAD 绑定进认证标签，防止转发节点篡改路由元数据。
- **rekey 与平滑切换**：会话定期（120s）或计数器接近上限时由 node_id 小的一方重新握手更换密钥，提供前向安全性。rekey 期间旧会话保持可用（对端无响应不中断通信，按指数退避 1s~30s 重试）；新会话建立后发送立即切换新密钥，旧接收密钥保留 15s 宽限期仅用于解密在途包——接收方按 DATA 的 session_index 区分新旧会话选密钥，宽限期过后旧密钥安全擦除。切钥瞬间的在途包不再被丢弃。
- **路由通告认证**：ROUTE_UPDATE 由发布节点用长期密钥签名，防止恶意节点伪造路由把流量引向自己。v1 先做签名 + 跳数限制，完整防路由投毒（如路径验证）留作后续增强。
- **控制面签名（已实现）**：REGISTER / PEER_QUERY 由发送 edge 用长期密钥签名，REGISTER_ACK / PEER_INFO 由 supernode 签名；签名覆盖消息类型、外层 dst/src、时间戳（unix 秒）与全部 TLV 字段，接收方校验时间戳偏差（±300s 窗口）防旧消息重放。**签名查重缓存（已实现，改进 22）**：Ed25519 是确定性签名，窗口内的重放消息签名逐字节相同——supernode 与 edge 各自缓存最近 600s（> 300s 时间戳窗口）内验签通过的签名，重复直接拒；缓存有容量上限（默认 64k 条），插入时先清过期条目、仍满则淘汰最旧。supernode 验签通过才处理注册/查询（PEER_QUERY 还要求发送者是已注册节点）。edge 对 supernode 公钥做 TOFU：首次注册响应时记下其公钥并持久化到 `<data-dir>/tofu_supernodes`，之后同一地址公钥不一致即拒绝并告警（防中间人替换 supernode）。**公钥指纹预置（已实现，改进 21）**：edge `--sn-fingerprint <addr>=<64hex>`（可重复）预置 supernode 公钥指纹后，该地址不走 TOFU 首信——ACK 携带的公钥必须匹配指纹，否则拒绝信任并告警，消除首信窗口的中间人风险；未预置的地址保持 TOFU。supernode 用 `--show-fingerprint` 打印自身公钥指纹供预置。
- **ECHO 出口探测认证（已实现，改进 20）**：出口 RTT 探测 ECHO/ECHO_REPLY 的 payload 为 `cookie(8B) || HMAC-SHA256(32B)`，MAC 密钥是探测方与出口节点间的 **E2E 会话密钥**（发送方向 tx 密钥），覆盖 `域前缀 || cookie || prober_id || exit_id`——域前缀区分探测/应答防反射，双方 node_id 绑定会话对防跨节点重放。密钥端到端与传输路径无关，ECHO 可经多跳/中继转发。无会话的候选先握手再探测（本轮不参与 RTT 比较，跳数兜底）；验不过的 ECHO/REPLY 直接丢弃（限速日志），伪造 REPLY 不再能操纵其他节点的出口选择。
- **网络级准入（已实现，可选）**：`--psk <hex64>` 配置 32B 预共享密钥后，REGISTER/PEER_QUERY 追加 AUTH_MAC = HMAC-SHA256(psk, 签名覆盖内容)；supernode 配了 PSK 才强制校验（缺门/不匹配拒绝并记录明确日志），未配则保持开放注册。edge 侧收不到 ACK 会周期性提示检查 PSK。
- **中继源端认证（已实现）**：supernode 中继转发前校验外层 src node_id 已注册、且其最近注册的 UDP 地址 == 包来源地址，不符丢弃 + 限速日志——伪造外层头部的定向垃圾流量不再消耗中继带宽。打洞后 peer 间真实地址会变化，但发给 supernode 的中继包永远来自 edge 与 supernode 的注册通道，校验不受影响。
- **ACL 访问控制（已实现，改进 24）**：入网不再默认全通——edge 可用配置文件 `[acl]` 节配置入向白名单：`allow = ["<源> -> <目的>[:端口]", ...]`（源/目的为虚拟 IP、网段或 `*`，v4/v6 均可，v6 带端口写作 `[addr]:port`），`default = "accept"/"deny"`（不配 `[acl]` 节保持全放行的原行为；配了缺省 deny）。**执行点在 DATA 解密之后**（handle_data）：外层 src node_id 已经过 AEAD 认证，其绑定虚拟 IP 可信——匹配用的是对端虚拟 IP 而不是内层 IP 源地址（后者可伪造，不参与判定）。规则按配置顺序首个命中即放行，全部不命中按 default 策略；端口只匹配 TCP/UDP（v4 首片/未分片取传输层端口，后续分片与 ICMP 等其他协议只按 IP 层匹配），拒绝即丢弃 + 限速日志。一个执行点同时覆盖"谁能访问我本机"、"谁能经我访问我宣告的网段"与"谁能用我的出口"（出口/子网路由节点据此限制使用方）。supernode 中继不解密 DATA，无执行点（中继只转发密文，拒绝由接收方完成）。ACL 在启动时加载，改动需重启节点（不做热加载）。
- **库选型**：libsodium（提供 X25519/Ed25519/ChaCha20-Poly1305/HKDF，API 简单不易误用）。

## 7. 协议设计（草案）

所有控制/数据消息走同一个 UDP 端口。每个包共享一个**明文外层头部**（转发节点只读它，不触碰 payload）：

```
+---------+----------------+----------------+-----+----------+
| 1B type | 16B dst nodeID | 16B src nodeID | 1B  | payload  |
|         |                |                | TTL |          |
+---------+----------------+----------------+-----+----------+
```

转发规则：中间节点（supernode relay / 多跳 edge）收到包后 TTL-1，按 dst nodeID 查 overlay 路由表发给下一跳；TTL 为 0 丢弃。payload 的机密性由端到端加密保证（握手消息则靠签名认证），转发节点无需也无法解密。

控制消息（payload 用**定长二进制 + TLV**，已确定。TLV 格式：`1B tag | 2B length(网络字节序) | value`，定长字段如节点 ID、虚拟 IP 可省略 length 直接按 tag 隐含长度；编解码集中在 `proto.{h,cpp}`，便于以后替换）：

| 类型 | 方向 | 说明 |
|---|---|---|
| REGISTER / REGISTER_ACK | edge -> supernode | 注册 + keepalive，携带节点 ID、长期公钥、希望续用的虚拟 IP、本机局域网候选地址（ADDR * n）；REGISTER 由 edge 签名（+时间戳，可选 PSK 的 AUTH_MAC），REGISTER_ACK 由 supernode 签名并带其公钥（edge TOFU）+ 地址池网段（POOL_CIDR，改进 12）+ 各 peer 的候选地址（PEER_ADDRS） |
| PEER_QUERY / PEER_INFO | edge <-> supernode | 查询某节点地址（PEER_QUERY 由已注册 edge 签名）；supernode 签名应答，也可主动推送（打洞协助） |
| PUNCH | edge <-> edge | NAT 打洞包 |
| HANDSHAKE_INIT / RESP | edge <-> edge（可多跳路由） | 端到端会话握手（临时 X25519 公钥 + 发起方时间戳 + 长期密钥签名） |
| ROUTE_UPDATE | edge <-> edge | 路由通告（可达节点列表 + 跳数 + 出口标志 + 网段条目），周期 + 触发式，发布节点签名；时间戳为 8B 墙钟毫秒（TIMESTAMP TLV，签名覆盖，单调防重放）；毒化逆转（下一跳为接收方的路由以跳数=16 回告）+ 失效立即触发不可达通告（见 §3.1） |
| RELAY | edge <-> supernode | 请求/响应中继关系（中继转发的仍是上面的完整包，supernode 只看外层头部；转发前做源端认证：src 已注册且注册地址 == 包来源地址） |

控制消息签名相关 TLV（改进 3）：TIMESTAMP（tag 8，控制面为 4B unix 秒 BE；ROUTE_UPDATE 为 8B 墙钟毫秒 BE，改进 9）、SIGNATURE（tag 9，64B Ed25519）、AUTH_MAC（tag 11，32B HMAC-SHA256，仅配 PSK 时）；签名/HMAC 覆盖 `msg_type || dst || src || timestamp || 其余全部 TLV 原文`，由 `control_sign` / `control_verify`（crypto.*）统一处理。

多候选地址相关 TLV（改进 5/6）：ADDR（tag 3，6B IPv4+port，REGISTER 中重复出现，edge 上报的本机局域网地址）、PEER_ADDRS（tag 12，`node_id(16B) + addr(6B)*n`，REGISTER_ACK / PEER_INFO 中每 peer 的额外候选地址；主地址仍在 PEER_ENTRY 里）。候选地址在 supernode 侧去重、上限 8 个（观察地址置顶），见 §4.2。

网段下发相关 TLV（改进 12）：POOL_CIDR（tag 13，5B = 网段地址 4B 网络序 + 前缀长度 1B），仅出现在 REGISTER_ACK；edge 未收到时回退与 vip 同段的 /24（向后兼容）。

IPv6 相关 TLV（改进 16）：ADDR6（tag 14，18B = IPv6 16B + port 2B，REGISTER 的 v6 候选地址）、PEER_ENTRY6（tag 15，70B = node_id + vip + ip6(16B) + port + pk，主地址为 v6 的 peer 条目；主地址 v4 仍走 PEER_ENTRY）、PEER_ADDRS6（tag 16，node_id + addr6(18B)*n，v6 候选地址；v4/v6 候选按 family 分组各自成 TLV）、POOL_CIDR6（tag 17，17B = v6 池前缀 16B + 前缀长度 1B，仅 REGISTER_ACK，配了 --pool-v6 才下发）。peer 主地址/候选地址统一抽象为 AddrCand（is_v6 + 16B 网络序 IP + 主机序 port），v4 编码保持原 6B/58B 线格式不变。

子网路由相关 TLV（改进 23）：SUBNET_ENTRY（tag 18，22B = origin node_id(16B) + IPv4 网段(4B 网络序) + 前缀长度(1B) + hops(1B)）、SUBNET_ENTRY6（tag 19，34B = origin + IPv6 网段(16B) + 前缀 + hops），仅出现在 ROUTE_UPDATE，语义"经 origin 可访问该网段"（见 §3.2）；签名覆盖在出口条目之后追加 `0x03 || 网段条目`（定长规范编码：origin || is_v6 || net(16B) || prefix || hops），上限 32 条。

数据消息：

| 类型 | payload 格式 |
|---|---|
| DATA | `4B session index \| 8B counter(nonce) \| AEAD 密文（内含原始 IP 包）`，外层头部作为 AAD |

## 8. 模块划分与代码结构

```
PeerVPN/
├── CMakeLists.txt
├── docs/design.md
├── src/
│   ├── main.cpp            # 入口：解析配置、启动各模块（同一代码可跑 edge/supernode）
│   ├── config.{h,cpp}      # 配置文件解析（v1 用简单 key=value 或命令行）
│   ├── tun.{h,cpp}         # TUN 设备创建、读写、系统路由/策略路由配置
│   ├── transport.{h,cpp}   # UDP socket、收发、地址管理（epoll 事件循环）
│   ├── crypto/
│   │   ├── keys.{h,cpp}    # 长期密钥加载/生成、节点 ID
│   │   └── session.{h,cpp} # 握手、AEAD 加解密、防重放、rekey
│   ├── peer.{h,cpp}        # peer 表：会话状态、地址集、打洞状态机
│   ├── routing.{h,cpp}     # overlay 路由表、距离矢量交换、出口选择
│   ├── exitnode.{h,cpp}    # exit node：NAT 规则配置、转发开关
│   ├── relay.{h,cpp}       # supernode 中继逻辑
│   ├── supernode.{h,cpp}   # supernode 注册表、查询、介绍
│   └── proto.{h,cpp}       # 消息编解码
└── tests/                  # 单元测试（v1 可少量，先保证协议编解码和路由逻辑）
```

并发模型：单线程 epoll 事件循环（TUN fd + UDP socket + 定时器），够用且无锁。**批次 8（项 13）对"是否上 io_uring/多线程"做了定量评估，结论：不做架构改动**（数据见 §10 M20）——饱和负载下 peervpn 进程 CPU 的约 2/3 是内核态（UDP/veth/TUN 协议栈逐包处理，用户态无法削减），用户态约 1/3 且大半在 libsodium 内部（AVX2 chacha20poly1305 已是预编译优化代码）；多线程加解密卸载理论上限约 +25~30%（主线程仍独占全部内核路径，同步开销另计），io_uring 只能省 syscall 入口（5.10 内核无 multishot recv，预估 <10%）。实际落地的是两件零风险事项：默认编译加 `-O2`（此前 -O0，用户态逐包开销被放大近 2 倍）+ 收发批量上限 32→64。

批量收发（已实现，改进 15；批次 8 起批量上限 64）：UDP 收包改用 `recvmmsg`（每次 epoll 唤醒一次系统调用最多收 64 包，socket 队列有剩余时 level-trigger 再次唤醒，与原"循环 recvfrom 到 EAGAIN"等价）；发送改为攒批——一个事件/定时器处理周期内的发送先入 `UdpSendQueue`（拼接缓冲，push 无逐包堆分配），周期结束一次 `sendmmsg` 刷出；TUN 读保持非阻塞 read 循环榨干。语义不变（非阻塞、UDP 尽力而为、地址学习不受影响），收发两侧系统调用次数降为 1/64。`_GNU_SOURCE` 在 transport.cpp 顶部显式定义（g++ 编译 C++ 默认已带）。

## 9. 技术选型

- **C++20**（已确定）。
- 构建：CMake ≥ 3.16（建议 3.22+，发行版自带即可）。
- 第三方依赖尽量少：
  - libsodium（加密）——唯一硬依赖，系统包或 CMake FetchContent。
  - 事件循环自己写 epoll，不引入 asio/libuv（保持轻量；C++20 协程暂不使用，回调式状态机即可）。
- 系统交互：`/dev/net/tun`、`ioctl`、`rtnetlink`（或直接调 `ip` 命令，v1 用 `system("ip ...")` 也可以先跑通）。
- 日志：先 stdout + 级别控制，不引第三方。

## 10. 里程碑（建议）

- **M1 最小骨架**：两个节点 + 一个 supernode，全在同一局域网。TUN 互通 ping。无加密、无打洞、无中继。✅ 已完成
- **M2 加密**：会话握手 + AEAD，节点身份认证。✅ 已完成
  - 身份：Ed25519 长期密钥持久化在 `<data-dir>/identity.key`（hex 私钥，0600），node_id = SHA-256(公钥) 前 16B；REGISTER 携带公钥，supernode 校验公钥哈希 == node_id 防冒名。
  - 握手：HANDSHAKE_INIT（160B：临时 X25519 公钥 32B + Ed25519 公钥 32B + nonce 24B + 时间戳 8B + 签名 64B），HANDSHAKE_RESP 同构并多带 4B session index + 32B 发起方临时公钥回显；ECDH 后 HKDF-HMAC-SHA256 导出双向会话密钥（`pvpn-key-i2r` / `pvpn-key-r2i`）。双向认证，签名覆盖双方 node_id 与 INIT 时间戳防重放/防中间人。
  - DATA：`4B session index | 8B counter | AEAD 密文`（chacha20poly1305-ietf，外层 34B 头部作 AAD），64 位滑动窗口防重放。无"明文模式"，未建会话的 peer 先发握手、期间数据包丢弃。
- **M3 注册/发现/中继**：跨 NAT 经 supernode 中继互通。✅ 已完成
  - 中继：不加 RELAY 包装，直接复用外层头部——supernode 收到 dst 不是自己（且非全零控制消息）的包就 ttl-1 后按注册表 node_id→地址转发，只读外层头部（§7 的既定转发规则）；握手消息与 DATA 同样走中继，端到端加密保证 supernode 看不到明文。防环：TTL 耗尽丢弃 + 不发回来源地址。
  - AAD 修正：TTL 是中继可变字段，DATA 的 AEAD AAD 计算时 TTL 字节置 0（否则经中继的包验签失败）。
  - 发现：新增 PEER_QUERY / PEER_INFO（0x03/0x04），TUN 有包去往未知 vip 时按需向 supernode 查询（每 vip 限速 2s），不再干等 10s 周期注册刷新；周期全量列表保留作为兜底。
  - edge 新增 `--relay-only` 强制所有 peer 流量走中继（M4 打洞失败时的回退路径）。
- **M4 NAT 打洞**：打洞成功走直连，失败回退中继。✅ 已完成
  - PUNCH（0x13）：仅外层头部、无 payload；只接受 peer 表内节点且 dst 是自己的 PUNCH，防任意 UDP 包冒充打通。
  - 打洞状态机（per-peer）：Idle -> Punching（500ms 周期 PUNCH，5s 超时）-> Direct / Relayed；Relayed 每 30s 重试打洞；Direct 5s 空闲发 PUNCH 心跳、15s 无确认回退重打洞（批次 9 由 15s/45s 缩短）。有流量才打洞（REGISTER_ACK 只入表），PEER_INFO 推送/查询触发双方同时打洞（supernode 收到 PEER_QUERY 时把查询者推给目标）。
  - 直连确认：任何来自 peer 真实地址（非 supernode 地址）的合法包（PUNCH / 验签通过的握手 / 解密通过的 DATA）都确认 Direct 并以实测来源地址为准。
  - Punching 期间 DATA 丢弃、控制消息（握手）走中继，会话建立不依赖打洞结果；打洞只切换下一跳真实地址，会话密钥不受影响。
  - 注意：Linux netfilter MASQUERADE 是"近似 restricted-cone"——单方先到 NAT 的入向 PUNCH 会占用 conntrack 元组，导致对端出向映射被改判端口形成死锁（靠双方同时打洞 + 中继兜底缓解）；docker 测试场景 A 用入向 DNAT 模拟 full-cone 保证确定性，场景 B 用防火墙规则模拟打洞必失败验证中继回退。
- **M5 多跳路由**：距离矢量路由交换，A->B->C 三跳 ping 通。✅ 已完成
  - 路由表（routing.{h,cpp}）：`目的 node_id -> 下一跳 node_id, 跳数, 刷新时间`；同下一跳权威更新、异下一跳只接受更优；跳数上限 16；60s 未刷新过期；下一跳失联级联删除。
  - ROUTE_UPDATE（0x14）：`TIMESTAMP + ROUTE_ENTRY(17B: node_id+hops)*n + SIGNATURE(64B)`，签名覆盖通告者 id + 时间戳 + 全部条目；时间戳单调防重放；周期 15s + 变化触发（1s tick）；**只向 Direct peer 发送**（批次 9 起路由平面 Direct 限定，见 §3.1 末尾）。改进 8 起为**毒化逆转**（从 X 学到的以跳数=16 回告 X）+ 失效立即触发不可达通告；改进 9 起时间戳为 8B 毫秒（原 4B 秒，不兼容）。
  - 选路优先级：Direct 直连 > 多跳路由 > supernode 中继。注意 Relayed（经中继可达）不算"1 跳直连"——有多跳路由时照样学，否则回包会错误地走中继。
  - 转发：edge 收到 dst 不是自己的包 ttl-1 后按优先级发下一跳，payload 不触碰（AAD 不含 TTL，中继/多跳不破坏 AEAD）。E2E 握手消息同样按路由表转发，跨多跳建会话验证通过。
  - 邻接 proactive 化：新 peer 入表即打洞（多跳路由要求邻接先于用户流量存在）。
- **M6 出口节点**：exit node 宣告 + 策略路由 + NAT，A 经 B 出访外网；多跳出口（A 经 B 到 C 出访外网）。✅ 已完成
  - 宣告：`--exit-node` 开启 ip_forward + iptables MASQUERADE（fork/exec，依赖系统 iptables）；ROUTE_UPDATE 增加 EXIT_ENTRY（17B：出口节点 node_id + hops），随距离矢量传播、同一签名覆盖。
  - 选择（`--use-exit`）：候选出口按跳数最少优先、同跳数比 ECHO（0x15/0x16）RTT；当前出口不失联不切换，失联自动切次优；`--exit-via <vip>` 手动覆盖。
  - 客户端策略路由：`ip rule fwmark 0x70 -> main`（peervpn 自身 UDP 打 SO_MARK，防回环进隧道）+ `ip rule not to <vpn>/24 -> 表 100` + 表 100 `default dev pvpn0`；rp_filter 置宽松。
  - 出口转发：解密后内层 IP 目的不在 VPN 网段的包直接写 TUN，内核转发 + MASQUERADE 出访；回包反向。多跳出口由 M5 选路天然支持（DATA dst=出口节点 id，经 route_send 按 Direct>多跳>中继选路）。
- **M7 加固**：rekey、故障收敛、多 supernode 容灾、配置完善、文档。✅ 已完成
  - rekey：会话满 120s 或发送计数器接近上限时由 node_id 小的一方重新握手。平滑切换：rekey 期间旧会话保持可用（失败按 1s~30s 指数退避重试不中断），新会话建立后旧接收密钥保留 15s 宽限期解密在途包后安全擦除；INIT 带签名时间戳，旧 INIT 重放不再重置已建会话（见 §6）。
  - 故障收敛：出口候选 ECHO 探测周期 5s，连续 3 次无应答判死立即切换（不等 60s 路由过期）。
  - 多 supernode：`--supernode` 可重复，edge 向全部注册；未分配 IP 时第一个响应的 SN 即分配 SN，之后携带 WANT_IP 注册，非分配 SN 对池外 WANT_IP 只记录不分配（含绑定纠偏）；中继/查询走最近有响应的 SN。
  - 日志限速：转发/中继逐包日志 1s 窗口最多一条 + 抑制计数汇总。
  - README.md 补齐（用法/测试/已知限制清单）。
- **M8 打洞增强**：多候选地址并行打洞 + 端口预测喷扫。✅ 已完成
  - 多候选地址（改进 6）：edge 注册上报本机局域网地址（ADDR TLV）；supernode 注册表每节点维护候选集（观察地址置顶 + 上报地址，去重上限 8，随注册刷新），REGISTER_ACK / PEER_INFO 经 PEER_ADDRS TLV 全量下发；打洞向全部候选并行 PUNCH，同网段走局域网直连（m1 断言日志可见）。
  - 端口预测喷扫（改进 5）：与普通打洞并行，向对端观察 IP 喷扫预测端口（round 0：观察端口 ±1..±32；round 1..4：确定性伪随机 64 端口；每 200ms 一轮最多 5 轮，见 §4.2）。docker 场景 m8 用确定性端口改判 NAT（观察端口 +30 + 改判端口入向 DNAT 模拟宽松过滤）端到端验证"预测窗口命中 -> 锁定真实映射端口 -> 打通"；真·对称 NAT（伪随机改判 + 元组互抢）由改进 25 的多 socket 生日悖论喷扫覆盖（见 M18，docker s4 端到端验证）。
- **M9 收敛加速**：漫游快速收敛 + 距离矢量毒化逆转/触发更新 + ROUTE_UPDATE 毫秒时间戳。✅ 已完成
  - 节点漫游（改进 7）：edge 每 5s 枚举本机接口地址，变化立即重注册 + 对 Direct peer 主动 PUNCH；已知 peer 新地址的合法包立即切换锁定地址；supernode 注册地址变化主动 PEER_INFO 推送其余 peer（见 §4.3）。docker m9：edge 容器换 IP 后 <15s 恢复 ping（实测秒级，旧行为需 45s 心跳超时）。
  - 毒化逆转 + 触发更新（改进 8）：下一跳为 X 的路由以 hops=16 回告（替代水平分割）；路由失效（删除/过期/下一跳失联）立即触发不可达通告并持有 30s 传播窗口；接收方对 hops>=16 条目仅删除"正是经通告者学到"的路由（见 §3.1）。docker m5 杀 B 后 A/C 路由远小于 60s 清除。
  - ROUTE_UPDATE 时间戳（改进 9）：4B 秒级改 8B 墙钟毫秒（签名覆盖同步更新），同秒多次通告不再误拒；与旧格式不兼容，直接切换。
- **M10 出口强化**：出口连通性自测 + 出口/路由多路径记录。✅ 已完成
  - 出口连通性自测（改进 10）：exit node 每 10s 向 `--exit-probe`（默认 114.114.114.114）发非阻塞 TCP connect（53 端口），连续 2 次失败停止宣告（ROUTE_UPDATE 以 hops=16 主动撤回并经持有窗口传播），恢复即重新宣告（见 §5）。docker m10：断开 exit 的"外网"后 A 的出口宣告在触发更新内消失、恢复后重新选中。
  - 出口/路由多路径记录（改进 11）：出口候选按 origin 分通告者记录跳数取最优；路由表同一目的保留各下一跳记录，最优消失（撤回/过期/下一跳失联）次优自动回填，不可达通告只影响经该通告者的记录（见 §3.1）。单元测试覆盖多路径取值与回填；docker m6/m7_failover 回归出口选择。
- **M11 网段与绑定**：VPN 网段可配置 + supernode 绑定持久化。✅ 已完成
  - VPN 网段可配置（改进 12）：supernode `--pool` 是网段唯一事实来源，REGISTER_ACK 新增 POOL_CIDR TLV 下发池网段；edge 据此配 TUN 前缀、use-exit 策略路由（`ip rule not to <网段>`）与 exit 节点 MASQUERADE 源网段，消除写死的 `10.0.0.0/24`；旧 supernode 未下发时回退 /24 兼容。池校验限 /8~/30，非私网只警告。docker m11：`--pool 10.99.0.0/16` 下断言 TUN 前缀、ip rule、MASQUERADE 均为新网段并跑通直连 ping + 出口。
  - 绑定持久化（改进 13）：supernode 的 node_id->vip 绑定持久化到 `<data-dir>/bindings`（文本，每行 `node_id_hex vip`；每次分配变化后写临时文件原子 rename；启动时加载）。持久化绑定是分配权威：WANT_IP 冲突以绑定为准，新节点拿不到已被绑定的 IP；多 SN 各自只持久化自己的表，语义不变。单元测试 tests/test_binding.cpp 覆盖保存/加载/冲突/池满；docker m12：重启 supernode 容器后绑定保留。
- **M12 工程质量**：单测扩充 + 批量收发。✅ 已完成
  - 单元测试扩充（改进 14）：edge 核心状态机的可测纯逻辑抽出——打洞 tick 决策抽为 `punch_tick`（peer.*，状态迁移/计时复位就地完成，返回收发动作，edge 只负责日志/毒化/收发），出口选择比较抽为 `select_best_exit`（routing.*，跳数/RTT/node_id 优先级与确定性）；新 tests/test_edge.cpp 覆盖两者。补齐：supernode 注册过期（60s）、PEER_QUERY 双索引查找、中继源端认证的候选地址边界（test_peer.cpp）；防重放窗口死角——超大起始值、0 起步、满窗口、跳变恰好 64、跳变超窗、UINT64_MAX 回绕边界（test_crypto.cpp）；TLV 畸形输入 fuzz 风格用例——头截断、长度溢出、零长度、畸形定长字段、未知 node_id 引用、穷举单字节翻转 + 逐长度截断（test_proto.cpp）。ctest 7 项全绿、零警告。
  - 批量收发（改进 15）：UDP 收包 `recvmmsg`（每 epoll 唤醒最多 32 包）、发送攒批 `sendmmsg`（`UdpSendQueue` 周期末一次刷出）、TUN 读保持 read 循环榨干（见 §8 并发模型）。loopback 基准（tests/bench_mmsg.cpp，200k 包 × 1200B）：收发系统调用均降为 1/32，接收吞吐 +约 30%，发送吞吐持平无回归。docker 全量回归通过。
- **M13 IPv6**：v6 underlay（节点间 UDP 通道）+ v6 overlay（虚拟网段）。✅ 已完成
  - v6 underlay（改进 16 维度 A）：地址结构从 sockaddr_in 泛化为 sockaddr_storage；**单个 AF_INET6 双栈 socket**（IPV6_V6ONLY=0）同端口收发 v4/v6——v4-mapped 地址只在 socket 收发边界转换（收包规范化回 AF_INET、发包按需转 mapped），内部表示不出现 mapped 形式，v4 路径零变化；内核无 IPv6 时回退 AF_INET socket。supernode `--listen '[::]:9000'`、edge `--supernode '[2001:db8::1]:9000'`（v6 字面量必须带方括号消歧）。候选地址 TLV 支持 v6（ADDR6/PEER_ENTRY6/PEER_ADDRS6，见 §7），打洞/中继/漫游/TOFU 逻辑 family 无关自然成立；v6 无 NAT 故不对 v6 peer 做端口预测喷扫。docker m13：全 v6 underlay 注册 + ping 通 v4 虚拟 IP + SN 0 DATA 中继。
  - v6 overlay（改进 16 维度 B）：supernode 可选 `--pool-v6 fd00:10::/64`（ULA，前缀 8..96；不配则纯 v4 行为不变）。**v6 虚拟地址 = 池前缀 | v4 虚拟 IP 低 32 位**（确定性派生：复用 v4 绑定即 v6 绑定，无额外分配/持久化状态，前缀 ≤ /96 保证 32 位嵌得下），随 REGISTER_ACK 经 POOL_CIDR6 下发；TUN 用 `ip -6 addr add` 配置（ioctl 仅 v4；v6 配置失败只告警退化为纯 v4）。数据面：TUN 读出 v6 包按目的地址低 32 位反推 v4 vip 走既有 vip→node 查找与 PEER_QUERY；池外目的走出口节点（exit 侧配 ip6tables NAT66 + v6 策略路由，均 best effort 不影响 v4）。docker m14：underlay 故意走 v4，edge 间 ping6 虚拟 v6 地址 + ping6 出口节点 eth0 v6 地址验证 v6 出访/回程；docker s5（批次 6）：第三台"互联网"主机挂出口节点的纯 v6 外网段，ping6 全链路（overlay → NAT66 → 外网 → 回程）+ MASQUERADE 命中计数 + 外网侧邻居表旁证，v6 出访完整路径端到端验证；docker s6（批次 6）：NAT66（端口保持型/full-cone）环境下 v6 注册/打洞/直连端到端验证（三段 --internal 纯 v6 网隔离宿主 v6 网桥污染；端点相关过滤型 NAT66 与 v4 同理靠中继兜底）。

- **M14 运维三件套**：状态查询 IPC + 优雅停机 + 配置文件。✅ 已完成
  - 状态查询（改进 17）：运行中的节点（两种角色）监听 unix domain socket（默认 `<data-dir>/peervpn.sock`，`--status-socket` 覆盖，"off" 关闭；启动失败只告警不影响主流程），`peervpn status [--socket <path>]` 连接取回纯文本 kv 快照（不引 JSON 库，脚本可直接 grep）。协议极简：客户端一连接服务端即写出全部状态行后关闭。edge 快照：角色/node_id/vip(vip6)/VPN 网段/uptime/各 supernode 的 ACK 年龄与 active 标记/peer 列表（vip、路径状态 idle/punching/direct/relayed、锁定地址、会话状态与年龄、出口 RTT、最近见到时间）/当前出口节点/出口自测状态/UDP 与 TUN 收发计数；supernode 快照：注册表（vip/注册来源地址/候选数/最近注册时间）、绑定数、中继与注册计数。docker s1：断言 SN/edge 快照关键字段。
  - 优雅停机（改进 18）：本进程添加的系统配置在添加成功时即登记对应的删除命令（`cleanup_cmds_`），SIGINT/SIGTERM 使事件循环退出后逆序逐条执行——use-exit 的 `ip rule fwmark 0x70` / `not to <网段> lookup 100` 与表 100 默认路由、exit node 的 iptables MASQUERADE（含多 SN 学习段）、v6 侧的 `ip -6 rule`/表 100/ip6tables NAT66；单条失败只告警不中断其余清理。运行中异常（如出口配置失败抛错）同样经 run() 的 catch 清理后再退出。已存在的规则（非本进程添加）不登记不动；TUN 设备随 close 内核回收（其上的段路由/派生 v6 地址一并消失）。status socket 文件随停机删除。docker s1：sh 为 PID1 的容器里 SIGTERM peervpn 后断言 `ip rule`/表 100/MASQUERADE/socket 文件无残留。
  - 配置文件（改进 19）：`--config <file>`，手写 TOML 子集解析器（src/configfile.*，不引库）：`#` 注释（引号内除外）、可选 `[section]`（`[edge]`/`[supernode]` 角色专属，顶层公共）、`key = value`（字符串可带双引号、布尔 true/false、字符串数组元素必须带引号；以 `[` 开头且以 `]` 结尾才视为数组，`[::]:9000` 这类 v6 监听地址不受影响）；畸形输入报 `文件:行号`。应用侧（config.cpp::apply_config_file）校验全部已知 key、未知 key 告警忽略；命令行同名项覆盖配置文件（两遍解析：先找 --config 应用，CLI 出现 --supernode 时整体替换配置文件数组）。单元测试 tests/test_config.cpp 覆盖解析器（含 10 种畸形输入）与 --config 集成（覆盖/角色节过滤/非法值）；docker s1 用配置文件跑起 edge 并断言 CLI 覆盖生效。
- **M15 安全小三项**：ECHO 出口探测认证 + supernode 公钥指纹预置 + 控制面防重放收紧。✅ 已完成
  - ECHO 认证（改进 20）：ECHO/ECHO_REPLY payload 由明文 8B cookie 改为 `cookie(8B) || HMAC-SHA256(32B)`，密钥为探测方与出口节点间的 E2E 会话密钥（与传输路径无关，多跳/中继转发不受影响），MAC 覆盖域前缀 + cookie + 双方 node_id（见 §6）；无会话候选先握手再探测、本轮跳数兜底。单测覆盖伪造/篡改/方向混淆/节点对混淆拒绝与合法往返。
  - supernode 指纹预置（改进 21）：edge `--sn-fingerprint <addr>=<64hex>`（可重复，addr 与某个 --supernode 对应）预置后该 SN 不走 TOFU 首信，公钥不匹配即拒绝并告警；supernode `--show-fingerprint` 打印自身公钥指纹（见 §6）。单测覆盖预置匹配/拒绝、未预置保持 TOFU、预置不落盘。
  - 控制面签名查重（改进 22）：supernode 与 edge 各持签名缓存（600s 有效期 > ±300s 时间戳窗口，容量上限 + FIFO 淘汰），验签通过的签名重复出现即拒（见 §6）。单测覆盖重放拒绝、过期淘汰、容量上限与 control_verify 集成。
- **M16 子网路由**：subnet router（--route 宣告内网网段进 overlay）。✅ 已完成
  - 宣告/传播（改进 23）：edge `--route <cidr>`（可重复，v4/v6）把本机所在内网网段经 ROUTE_UPDATE 的 SUBNET_ENTRY（"经 origin 可访问 net/prefix"，随同一签名覆盖）宣告进 overlay，跳数 0 起随距离矢量传播（毒化逆转/触发更新/60s 过期/跳数上限，/0 不收）。学习侧按（网段, origin, 通告者）三级记录（复用改进 11 多路径语义，routing.cpp::SubnetRouteTable，纯逻辑单测覆盖学习/撤销/冲突/级联/过期/最长前缀匹配）。
  - 转发：使用侧对目的 IP 做最长前缀匹配取最优 origin（跳数最小、并列 node_id 小者），DATA 外层目的即 origin——复用既有选路，多跳子网路由（A→B→R→内网）天然成立；宣告节点解密后目的落在本机宣告网段内的包写 TUN 交内核转发（ip_forward），不在宣告网段的非 VPN 包丢弃（防开放转发器）。--route-snat（默认开）对"VPN 网段→宣告网段"流量做 MASQUERADE，内网主机免配回程路由。
  - 使用侧系统配置：学到的网段装进独立路由表 101（priority 250 规则先于主表查阅；peervpn 自身 UDP 打 SO_MARK 0x70 经 priority 150 规则永远走主表——否则打洞/注册包被网段路由劫回 TUN，经 overlay 绕回对端 socket 会被误判"直连到虚拟 IP"形成环路；note_peer_packet 另加 VPN 网段来源守卫双保险）。撤销/失联即删路由；规则路由均登记清理命令（优雅停机无残留）。网段与本机接口网段重叠时告警且不装路由；多 origin 宣告同一网段告警冲突、最优者生效。
  - origin 存活探测：网段宣告随距离矢量传播后被邻居互相刷新，到 origin 的路径失效（直连心跳检测 + 级联删除）不会自动清除这些宣告（幻影宣告，永不消失）——对簿中全部 origin 周期发 ECHO（复用改进 20 的 HMAC 认证机制），连续 3 次未应答判死：删全部宣告 + 毒化传播。子网路由的路径判定与节点路由一致（Relayed 不算可达，只认 Direct/多跳路由——批次 9 起整个路由平面都是此规则），子网转发流量不走中继。docker s2：多跳拓扑 A 经 B 到 R 访问内网主机 H（ping 通 + B 转发 + R SNAT/转发日志 + SN 零中继），杀 R 后 19s 内 A 撤销网段路由。
  - 边界：默认宣告即全员可用；**ACL（谁能用谁的网段/出口）已实现（改进 24，见 M17）**。
- **M17 ACL 访问控制**：入向白名单（改进 24）。✅ 已完成
  - 策略表达（改进 24）：配置文件 `[acl]` 节（复用改进 19 的 TOML 子集解析器），`allow = ["src -> dst[:port]", ...]`（网段/单 IP/`*` 通配，v4/v6，v6 带端口用 `[addr]:port`），`default = "accept"/"deny"`（不配 `[acl]` 全放行保持原行为，配了缺省 deny）；规则合法性在配置加载时即校验（启动期快速报错）。规则解析/匹配为纯逻辑模块 src/acl.{h,cpp}（单测 tests/test_acl.cpp 覆盖解析含 14 种畸形输入、网段/端口/通配/顺序/协议退化匹配、默认策略）。
  - 执行点：edge 的 handle_data 解密 DATA 之后（外层 src 经 AEAD 认证，绑定虚拟 IP 可信；内层 IP 源地址可伪造不参与判定），按 "对端虚拟 IP -> 内层目的 IP:端口" 首个命中放行、不命中按 default；端口只匹配 TCP/UDP，拒绝丢弃 + 限速日志。同一执行点覆盖本机访问、宣告网段转发与出口使用三种场景。docker s3：A 白名单只放行 B——B↔A、B↔C 通，C→A 不通且 A 有 `acl: deny` 日志。
  - 边界：仅入向、仅 edge（supernode 中继不解密 DATA）；启动时加载不做热加载，改动需重启。
- **M18 真·对称 NAT 多 socket 喷扫**：生日悖论式打洞（改进 25）。✅ 已完成
  - 机制（改进 25，见 §4.2）：普通打洞 + 单 socket 喷扫 5s 未通自动升级（`--no-symmetric-spray` 关闭；v6 不启用）——开 128 个临时 UDP socket 同时向对端观察地址发 PUNCH（各占一个不可预测映射端口），对端喷扫轮数上限放宽到 15（640 包），N×M 生日碰撞命中即通（单窗口约 92%，重试累计约 99.4%）；10s 窗口未命中关全部临时 socket 回退中继。状态机决策并入 `punch_tick`（新增 sym_start/sym_stop/sym_punch 动作，单测覆盖升级/窗口/超时/复位）。
  - 打通识别与专用通道：临时 socket 收到 Punching 状态 peer 的合法包即命中，该 socket 保留为该 peer 的专用通道（`PeerPath::ded_fd`；对称 NAT 下映射绑在 socket 上，必须经它收发，keepalive/DATA 同路径），其余即关；EventLoop 新增 `remove_fd` 支持动态摘除。直连失效（DirectTimeout）关专用 socket 回主 socket 重打洞。
  - docker s4：双网关确定性构造对称 NAT 行为（观察端口入向 DROP 模拟端点相关过滤——普通打洞/单 socket 喷扫确定性失败；其余端口静态 DNAT 模拟端点无关过滤——生日碰撞点），端到端验证"升级多 socket -> 喷扫命中 -> 保留专用通道 -> 直连"。说明：`MASQUERADE --random-fully` 模拟不了该场景——Linux conntrack NAT 的入向过滤是严格端点相关的（入向包必须精确匹配出向流 reply 元组的源 IP+端口），且随机化后映射端口 != 真实端口使静态 DNAT 无法对应 socket；双端严格端点相关过滤的真实 NAT 理论上不可打洞（任何方法），仍靠中继兜底（README 已知限制）。

- **M19 测试基建**：CI（GitHub Actions）+ 解析器 fuzz（批次 7）。✅ 已完成
  - CI（.github/workflows/ci.yml，push/PR 到 master 触发）：job 1 ubuntu-latest 干净构建（-Wall -Wextra）+ ctest + fuzz 冒烟；job 2 docker 场景全量。job 2 整个 `run_tests.sh` 在 `debian:bookworm` 容器内执行（挂宿主机 docker.sock 建兄弟容器，场景不 bind-mount、仓库挂同路径使 build 上下文对 daemon 有效）——runner 的 glibc 比 bookworm-slim 测试镜像新，而每个场景脚本都会跑 prepare_rootfs 从"宿主"收集工具，其"跳过 glibc 核心库"策略只在收集方 glibc ≤ 镜像 glibc 时成立（本地 Debian 宿主成立，runner 上必须进 bookworm 容器收集）。
  - fuzz：tests/fuzz/ 六个 AFL 风格手写驱动目标——TLV（proto）、握手消息（verify_handshake_init/resp、DATA 解密、ECHO 认证）、ROUTE_UPDATE（verify_route_update）、控制消息（control_verify 签名拆分/PSK/查重）、ACL 规则、配置文件（TOML 子集）。宿主 g++ 10.2 无 `-fsanitize=fuzzer`，驱动为内置合法种子 + 随机变异循环，配合 `-fsanitize=address,undefined -fno-sanitize-recover=all`；每轮迭代先把输入落盘再调解析器，sanitizer 中止后崩溃文件即为触发输入。`-DPVPN_FUZZ=ON` 独立构建目录（build-fuzz/），sanitizer 选项只作用于 fuzz 目标，不进默认构建。首轮 60s×6（约 1000 万次迭代）无崩溃——解析器在单测畸形用例之外再确认无越界/UB。

- **M20 性能评估与构建优化**：项 13（io_uring/多线程收发评估）。✅ 已完成
  - 测量先行（批次 8）：新增两个可复跑基准——tests/bench_data.cpp（数据面逐包开销拆解：raw AEAD 上下限 / 当前发送路径 / 接收解密路径 / 堆分配裸开销）与 docker/bench_e2e.sh（1 SN + 2 edge 直连拓扑，ping flood 打流：underlay 单流上限、overlay 单流延迟节奏、overlay 16 并发流吞吐容量 + 两端 peervpn 进程 user/sys CPU 拆分）。
  - 基线数据（Xeon E5-2696 v3 / 内核 5.10 / docker veth，1200B ICMP 往返）：-O0 下 overlay 容量 28.7k pps（16 并发）、单流 32.9k pps（RTT ~30µs），CPU 拆分 user 39% / sys 51%。瓶颈定位：bench_data 显示 raw AEAD 加密 408k pps（3.9 Gbps，libsodium 1.0.18 走 AVX2）、malloc/free 33M/s 无感，但"当前发送路径内存段"仅 270k pps——**低于 raw 加密本身，说明开销大头是 -O0 编译的本仓库代码而非密码学**。
  - 实施（两项，零架构改动）：① 未指定 CMAKE_BUILD_TYPE 时默认 `-O2`（不用 Release 是避免其附带 -DNDEBUG 关掉单测 assert）；② `kUdpBatchMax` 32→64（UdpBatchBuf 内存 2MB→4MB/实例）。
  - 结果：overlay 容量 28.7k → 44~47k pps（**+55%~64%**），单流 32.9k → 53~55k pps（RTT ~30µs → ~18µs）；饱和点 CPU 变为 user ~33% / sys ~64%。
  - 不做 io_uring/多线程的理由（定量）：-O2 后饱和负载下 sys 时间约占 2/3——内核 UDP/veth/TUN 逐包协议栈处理，任何用户态改动都无法削减；用户态 1/3 中大半是 libsodium 内部（已是预编译优化代码，AVX2 生效）。多线程加解密卸载的理论上限仅 +25~30%（主线程仍独占全部内核路径），而会话密钥/rekey/防重放窗口的跨线程归属是 edge.cpp 最要害状态机的实质侵入；io_uring 只省 syscall 入口开销（5.10 内核无 multishot recv），预估 <10%。判定当前已接近"用户态 UDP VPN 单线程 + 内核协议栈"成本结构的极限，不为改而改。

- **M21 路由协议评估（链路状态 vs 距离矢量）与故障检测加速**：项 14。✅ 已完成
  - 评估结论（批次 9，完整论证见 §3.1 末尾）：不做完整链路状态（LS）重写——杀节点收敛的瓶颈在故障检测（45s 心跳）而非传播（改进 8 触发更新已把传播压到秒级），LS 同样依赖邻居保活发现链路失效；目标规模（私网几十节点、拓扑直径 2~4 跳）下 DV 收敛轮数 ≈ 直径，计数到无穷大已被毒化逆转 + 多路径记录 + 跳数上限兜住；LS 重写要动线格式/签名/泛洪状态机并重新推导出口墓碑、子网三级记录、幻影路径防环等已验证语义，收益/风险不划算。
  - 增强（检测侧）：① 直连心跳 kDirectKeepalive 15s→5s、kDirectTimeout 45s→15s（3 次心跳未确认判死，与原 3×15 同构；空闲开销每 peer 每 5s 一个 34B PUNCH）；② **路由平面限定 Direct 链路**（routing_plane_peer：ROUTE_UPDATE 只发 Direct peer、只 Direct 算一跳可达，与改进 23 子网严格路径同规则）——幻影路径构造性消除（死 peer 的中继"1 跳"不再存在）；先做的"ROUTE_UPDATE 兼作 Relayed 存活证明"原型在 s7 实测中暴露了更根本的问题：非相邻 Relayed 对互通报会把 DV 信息连成三环（A-B-D 互为中继可达），杀节点后计数到无穷大涨至 16 跳才清除（>30s，毒化逆转只防双节点环），故弃用原型改为 Direct 限定（路由平面退化为真实链路图，环不存在）。故障检测最坏 45s→15s。
  - docker s7（收敛时间断言）：三跳链 A-B-C-D（B/C 转发 + SN 零中继断言），杀 C 后 A/B 上到 D 与 D 上到 A/B 的路由全部清除并计时，断言 ≤25s。受控对比（同拓扑同断言，仅切换新旧二进制）：旧代码 **45s**（45s 心跳检测上限 + 秒级传播）→ 批次 9 后 **13~14s**（15s 检测上限 + 秒级传播，连续复测 14s/13s）。

每个里程碑都保持可运行、可演示。

## 11. 待讨论问题

1. ~~逐跳 vs 端到端加密~~ —— **已确定：端到端加密**（见 §6）。
2. ~~虚拟 IP 分配~~ —— **已确定：supernode 统一分配**（见 §4.1）。
3. ~~控制消息格式~~ —— **已确定：定长二进制 TLV**（见 §7）。
4. ~~出口节点选择~~ —— **已确定：自动选择**（跳数优先，同跳数比延迟，故障自动切换，保留手动覆盖；见 §5）。
5. ~~网络分区/多 supernode~~ —— **已确定：预划分不重叠地址段**（见 §4.1）。supernode 之间不同步状态，各自持有部分视图；edge 向所有 supernode 注册，发现层面天然互补。
6. ~~C++17 还是 C++20~~ —— **已确定：C++20**；libsodium 保持唯一外部依赖。
7. ~~子网路由~~ —— **已确定：做，已实现（改进 23，见 §3.2）**：`--route <cidr>` 宣告内网网段，签名距离矢量传播，使用侧零配置（表 101 + SNAT 免回程配置）；ACL 已实现（改进 24，见 §6）。
8. ~~节点 ID 长度~~ —— **已确定：公钥 SHA-256 哈希截断至 128 bit（16B）**（见 §6）。握手时交换完整公钥并校验哈希，截断不弱化认证。
