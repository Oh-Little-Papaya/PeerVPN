# PeerVPN

让多台 Linux 设备像在同一局域网里一样互访。流量端到端加密，优先直连，必要时自动切换到多跳或中继。

## 1. 安装

每台机器在仓库目录运行一次。Debian 和 Ubuntu 缺少依赖时会提示安装。

```bash
./install.sh
```

## 2. 启动服务器

放行 UDP 9000，把 `192.0.2.1` 换成设备能访问的服务器 IP。第一条命令只需运行一次。

```bash
sudo peervpn init 192.0.2.1
sudo peervpn supernode --config peervpn.conf
```

## 3. 接入设备

把生成的 **`peervpn.conf`** 安全复制到每台设备。文件包含共享密钥，请勿公开。每台设备在文件所在目录运行以下命令。

```bash
sudo peervpn edge --config peervpn.conf
```

另开终端运行 `sudo peervpn status`，查看本机 `vip=`。用另一台设备的虚拟 IP 测试，例如 `ping 10.0.0.3`。首次握手可能需要几秒，按 `Ctrl+C` 停止程序。

[无配置试用和常用选项](docs/usage.md) · [连接排查](docs/usage.md#排查连接问题) · [开发和测试](docs/development.md)
