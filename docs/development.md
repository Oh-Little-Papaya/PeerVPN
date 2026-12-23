# 构建与测试

Linux，C++20、CMake 3.16 及以上、libsodium 开发包。Debian 和 Ubuntu 可安装 `g++ cmake make libsodium-dev`。缺头文件但已有运行库时，也可用 `bash third_party/fetch_libsodium.sh`。

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j2
(cd build && ctest --output-on-failure)
```

常规测试无需 root。隧道测试启动一个注册服务和两个设备进程，用真实回环 UDP 验证共享配置、握手、直连、中继和双栈数据。TUN 和状态查询通道以 socketpair 替代。网络规则测试记录命令和失败回滚，不修改主机路由。

| 任务 | 命令 |
| --- | --- |
| 安装编译结果 | `sudo cmake --install build` |
| Docker 全部 23 个网络场景 | `docker/run_tests.sh` |
| 列出场景或只测 NAT 和子网 | `docker/run_tests.sh --list`、`docker/run_tests.sh --fast m4 s2` |
| 6 个模糊测试，每项 60 秒 | `tests/fuzz/run_fuzz.sh` |
| 节点、选路、子网与地址分配基准 | `./build/bench_tables` |
| 封包、解包与批量收发基准 | `./build/bench_data`、`./build/bench_mmsg` |
| 批量加解密、签名缓存 | `./build/bench_batch` |
| 与旧版比较 TCP 接收吞吐 | `bash docker/bench_throughput.sh /path/to/old/peervpn` |
| 端到端性能基准 | `bash docker/bench_e2e.sh` |

Docker 场景使用真实 TUN、网络命名空间和防火墙，建议在专用测试机运行。日志在 `build/test-logs/`。

`bench_tables` 使用固定种子，分别测试 16、256、1,024 个节点。表中每个目的有 8 条路径，IPv4 和 IPv6 各有同等数量的网段。输出预热后 5 轮的单次操作耗时中位数和校验和。分配测试只测内存，最多 256 个地址。

## 自动测试

每次推送分支时，[GitHub Actions](https://github.com/Oh-Little-Papaya/PeerVPN/actions/workflows/ci.yml) 测试该次推送的最新提交。外部 PR 也会触发测试。同仓库 PR 复用分支测试。

Release、ASan/UBSan、模糊测试和 Docker 四组并行，任一组失败不取消其余组。Docker 包含安装和[首页](../README.md)的双向互通测试。性能基准记录实测值，不设机器相关的速度门槛。失败日志可在对应运行页下载，保留 7 天。

以 `perf:` 开头的推送额外对比当前提交与本轮优化前的版本。沿第一父提交最多回溯 7 次，选最近的非 `perf:` 提交，找不到则对比父版本。同一台机器上用 Release 构建，轮换旧版、新版默认值和新版 `--workers 2`。分别测试直连、中继的 1 流和 16 流，取 3 轮 iperf3 接收速率中位数。复现时使用 Debian bookworm，另装 iperf3 和 Python 3。

## 数据包处理

每次最多取 64 个 TUN 包，直接读入可复用的发送槽，原地加密后借给 UDP 队列。仅把同一目的地址的连续等长包交给 GSO。GRO 接收视图在下一次读取前消费完毕，每个包仍单独认证。

工作线程只处理独立报文。发送按内层流分配，分片省略端口。接收时先分段并行认证，按收包顺序检查重放窗口和 ACL，再按内层流写 TUN。控制消息前先完成已收批次。小批次直接在事件循环处理，不等待攒满。签名缓存使用定长环形槽和哈希桶，按原有有效期和 FIFO 规则回收。

## 从哪里读代码

| 关注点 | 对应源码 |
| --- | --- |
| 帮助、接入、选项优先级 | `main.cpp`、`config.cpp`、`configfile.cpp` |
| 注册、分配地址和中继 | `supernode.cpp`、`binding.cpp`、`edge_discovery.cpp` |
| 事件分发、UDP 和 TUN | `edge.cpp`、`transport.cpp`、`tun.cpp` |
| 直连、打洞和漫游 | `edge_punch.cpp`、`peer.cpp` |
| 握手、换钥和协议 | `edge_session.cpp`、`crypto.cpp`、`proto.cpp` |
| 收发、内层 IP 和访问控制 | `edge_data.cpp`、`batch.cpp`、`ip_packet.h`、`acl.cpp` |
| 多跳选路、出口与子网探测 | `edge_routing.cpp`、`routing.cpp`、`edge_probes.cpp` |
| 出口、子网和系统规则 | `edge_gateway.cpp`、`network_rules.cpp` |
| 运行状态 | `edge_status.cpp`、`status.cpp` |

[设计与历史决策](design.md)记录了原理和早期实验。当前接口以 [使用指南](usage.md) 和各命令的 `--help` 为准。
