#!/usr/bin/env bash
# M3 端到端测试：edge 之间 IP 不可达，流量经 supernode 中继（端到端加密不变）。
# 拓扑：net1(172.31.0.0/24) + net2(172.32.0.0/24)，supernode 双网卡跨两个网络；
#       edge1 只在 net1，edge2 只在 net2，两者互不可达，都 --relay-only。
# 验证：edge1 ping 通 edge2 虚拟 IP；supernode 日志有 relay 转发记录；双方向握手成功。
# 用法：docker/test_m3.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m3
NET1=pvpn-m3-net1
NET2=pvpn-m3-net2
SN=pvpn-m3-sn
E1=pvpn-m3-edge1
E2=pvpn-m3-edge2

cleanup() {
    docker rm -f "$SN" "$E1" "$E2" >/dev/null 2>&1
    docker network rm "$NET1" "$NET2" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

if [ ! -x build/peervpn ]; then
    echo "FAIL: build/peervpn not found, run 'cmake -B build && cmake --build build' first"
    exit 1
fi

echo "== prepare rootfs (offline ping + libsodium) =="
bash docker/prepare_rootfs.sh

echo "== build image =="
docker build -q -f docker/Dockerfile -t "$IMAGE" . >/dev/null || { echo "FAIL: image build"; exit 1; }

echo "== create networks & containers =="
docker network create --subnet 172.31.0.0/24 "$NET1" >/dev/null || { echo "FAIL: net1"; exit 1; }
docker network create --subnet 172.32.0.0/24 "$NET2" >/dev/null || { echo "FAIL: net2"; exit 1; }
# supernode 同时在两个网络上
docker run -d --name "$SN" --network "$NET1" --ip 172.31.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
docker network connect --ip 172.32.0.2 "$NET2" "$SN" || { echo "FAIL: connect sn to net2"; exit 1; }
sleep 1
# edge 各自只能看到自己一侧的 supernode 地址，且互相不可达 -> 强制 --relay-only
docker run -d --name "$E1" --network "$NET1" --ip 172.31.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.31.0.2:9000 --tun pvpn0 --name edge1 --data-dir /data --relay-only >/dev/null || { echo "FAIL: run edge1"; exit 1; }
docker run -d --name "$E2" --network "$NET2" --ip 172.32.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.32.0.2:9000 --tun pvpn0 --name edge2 --data-dir /data --relay-only >/dev/null || { echo "FAIL: run edge2"; exit 1; }

echo "== sanity: edge1 与 edge2 的真实 IP 必须不可达（否则中继测试无意义）=="
if docker exec "$E1" ping -c 1 -W 2 172.32.0.11 >/dev/null 2>&1; then
    echo "FAIL: edge1 can reach edge2 directly, topology broken"
    exit 1
fi
echo "ok: direct path unreachable"

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

echo "== wait for virtual IPs =="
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

echo "== ping $VIP2 from edge1 (经 supernode 中继) =="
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
    echo "--- sn logs ---";    docker logs "$SN" 2>&1 | tail -15
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi

echo "== ping $VIP1 from edge2 (反方向) =="
if ! docker exec "$E2" ping -c 3 -W 2 "$VIP1"; then
    echo "FAIL: ping reverse"
    exit 1
fi

echo "== check logs: 握手成功 + supernode 有转发记录 =="
hs_ok=1
docker logs "$E1" 2>&1 | grep -q "session established" || hs_ok=0
docker logs "$E2" 2>&1 | grep -q "session established" || hs_ok=0
if [ "$hs_ok" != 1 ]; then
    echo "FAIL: no 'session established' in edge logs"
    exit 1
fi
docker logs "$E1" 2>&1 | grep "session established" | head -2
docker logs "$E2" 2>&1 | grep "session established" | head -2
relay_n=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10")
echo "supernode relayed DATA packets: $relay_n"
if [ "$relay_n" -eq 0 ]; then
    echo "FAIL: no relayed DATA in supernode logs"
    echo "--- sn logs ---"; docker logs "$SN" 2>&1 | tail -15
    exit 1
fi
docker logs "$SN" 2>&1 | grep "relay: type=0x10" | head -3

echo "== ping $VIP2 from edge1 (确认中继链路稳定) =="
if docker exec "$E1" ping -c 3 -W 2 "$VIP2"; then
    echo "M3 TEST PASSED"
    exit 0
fi
echo "FAIL: ping"
exit 1
