#!/usr/bin/env bash
# M13 端到端测试：IPv6 underlay（改进 16 维度 A）——节点间 UDP 通道走 IPv6。
# 拓扑：1 supernode + 2 edge，纯 v6 --internal 网络（fd00:33::/64；批次 6 起改为
#   v6-only——双栈网下 v4 候选同样可达，打洞锁定 v4/v6 是竞态，断言会偶发失败）。
#   supernode 监听 [::]:9000（双栈），edge 用 v6 地址 --supernode [fd00:33::2]:9000 注册。
# 验证：注册/打洞/数据面全走 v6 地址（SN 日志注册来源为 v6、edge 直连锁定 v6 候选地址），
#       ping 通 v4 虚拟 IP 证明 v6 传输通道端到端工作；supernode 0 DATA 中继。
# 用法：docker/test_m13.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m13
NET=pvpn-m13-net
SN=pvpn-m13-sn
E1=pvpn-m13-edge1
E2=pvpn-m13-edge2

cleanup() {
    docker rm -f "$SN" "$E1" "$E2" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

if [ ! -x build/peervpn ]; then
    echo "FAIL: build/peervpn not found, run 'cmake -B build && cmake --build build' first"
    exit 1
fi

echo "== prepare rootfs (offline ping) =="
bash docker/prepare_rootfs.sh

echo "== build image =="
docker build -q -f docker/Dockerfile -t "$IMAGE" . >/dev/null || { echo "FAIL: image build"; exit 1; }

echo "== create v6-only internal network & containers =="
# 纯 v6 + --internal（批次 6 改动）：原双栈网下 edge 的 v4 候选地址同样可达，
# 打洞锁定 v4/v6 是竞态（曾锁定 172.33.0.12 使"直连锁定 v6 地址"断言偶发失败）；
# v6-only 让候选地址只有 v6，锁定确定性；--internal 免宿主 v6 网桥污染（见 s6 注释）
docker network create --internal --ipv6 --subnet fd00:33::/64 --gateway fd00:33::fe "$NET" >/dev/null || { echo "FAIL: network create (docker 需支持 --ipv6)"; exit 1; }
# supernode 监听 [::]：双栈 socket，v4/v6 同端口可达
docker run -d --name "$SN" --network "$NET" --ip6 fd00:33::2 \
    "$IMAGE" supernode --listen '[::]:9000' --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1
# edge 用 v6 地址注册（underlay 全程 IPv6）
docker run -d --name "$E1" --network "$NET" --ip6 fd00:33::11 \
    --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode '[fd00:33::2]:9000' --tun pvpn0 --name edge1 --data-dir /data >/dev/null || { echo "FAIL: run edge1"; exit 1; }
docker run -d --name "$E2" --network "$NET" --ip6 fd00:33::12 \
    --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode '[fd00:33::2]:9000' --tun pvpn0 --name edge2 --data-dir /data >/dev/null || { echo "FAIL: run edge2"; exit 1; }

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

echo "== wait for virtual IPs（经 v6 通道注册分配）=="
VIP1=""; VIP2=""
for _ in $(seq 1 20); do
    VIP1=$(get_vip "$E1")
    VIP2=$(get_vip "$E2")
    [ -n "$VIP1" ] && [ -n "$VIP2" ] && break
    sleep 1
done
echo "edge1 vip=$VIP1  edge2 vip=$VIP2"
if [ -z "$VIP1" ] || [ -z "$VIP2" ]; then
    echo "FAIL: virtual IP not assigned"
    echo "--- sn logs ---";    docker logs "$SN" 2>&1 | tail -10
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi

echo "== 断言注册走的是 v6 通道（SN 观察到的来源地址为 v6）=="
docker logs "$SN" 2>&1 | grep "register:" | head -2
if ! docker logs "$SN" 2>&1 | grep -q "register: node=.* addr=\[fd00:33::11\]:"; then
    echo "FAIL: edge1 not registered via IPv6"
    exit 1
fi
if ! docker logs "$SN" 2>&1 | grep -q "register: node=.* addr=\[fd00:33::12\]:"; then
    echo "FAIL: edge2 not registered via IPv6"
    exit 1
fi
echo "ok: both edges registered over IPv6"

echo "== ping $VIP2 from edge1（v4 虚拟 IP 经 v6 underlay 传输）=="
# edge 靠周期重注册（10s）刷新 peer 列表，等待 edge1 学到 edge2，最多 30s
ok=0
for i in $(seq 1 6); do
    if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping"
    echo "--- sn logs ---";    docker logs "$SN" 2>&1 | tail -10
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi
docker exec "$E1" ping -c 3 -W 2 "$VIP2" || exit 1

echo "== 断言直连锁定的是 v6 候选地址（v6 打洞/直连）=="
docker logs "$E1" 2>&1 | grep "path to" | tail -2
if ! docker logs "$E1" 2>&1 | grep -q "path to .* direct (\[fd00:33::12\]:"; then
    echo "FAIL: direct path not using edge2 IPv6 address"
    exit 1
fi
echo "ok: direct path to edge2 via IPv6 address"

echo "== 断言 supernode 0 DATA 中继（v6 直连，无中继兜底）=="
relay_n=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_n" != "0" ]; then
    echo "FAIL: $relay_n DATA packets went via supernode relay"
    exit 1
fi
echo "ok: supernode relayed 0 DATA packets"

echo "M13 TEST PASSED"
exit 0
