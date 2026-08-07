#!/usr/bin/env bash
# M7 多 supernode 容灾测试（design.md §4.1：预划分不重叠地址段）。
# 拓扑：单网段 172.50.0.0/24：SN1(.2, 池 10.0.0.0/25)、SN2(.3, 池 10.0.0.128/25)、E1、E2、E3。
# 验证：1) 双 SN 下 edge 互通（E1 双注册，E2 仅从 SN2 拿 IP——段不同可区分分配来源）
#       2) 杀掉 SN1 后既有通信不受影响
#       3) 新节点 E3 经 SN2 完成分配+发现并 ping 通 E1
# 用法：docker/test_m7_multisn.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m7
NET=pvpn-m7-net
SN1=pvpn-m7-sn1
SN2=pvpn-m7-sn2
E1=pvpn-m7-e1
E2=pvpn-m7-e2
E3=pvpn-m7-e3

cleanup() {
    docker rm -f "$SN1" "$SN2" "$E1" "$E2" "$E3" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

if [ ! -x build/peervpn ]; then
    echo "FAIL: build/peervpn not found, run 'cmake -B build && cmake --build build' first"
    exit 1
fi

echo "== prepare rootfs =="
bash docker/prepare_rootfs.sh

echo "== build image =="
docker build -q -f docker/Dockerfile -t "$IMAGE" . >/dev/null || { echo "FAIL: image build"; exit 1; }

echo "== create network & containers =="
docker network create -o com.docker.network.bridge.enable_ip_masquerade=false \
    --subnet 172.50.0.0/24 --gateway 172.50.0.254 "$NET" >/dev/null || { echo "FAIL: net"; exit 1; }
docker run -d --name "$SN1" --network "$NET" --ip 172.50.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/25 --data-dir /data >/dev/null || { echo "FAIL: sn1"; exit 1; }
docker run -d --name "$SN2" --network "$NET" --ip 172.50.0.3 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.128/25 --data-dir /data >/dev/null || { echo "FAIL: sn2"; exit 1; }
sleep 1
# E1 向两个 SN 注册；E2 只配 SN2（IP 必定出自 10.0.0.128/25，可验证分配来源）
docker run -d --name "$E1" --network "$NET" --ip 172.50.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.50.0.2:9000 --supernode 172.50.0.3:9000 \
    --tun pvpn0 --name e1 --data-dir /data >/dev/null || { echo "FAIL: e1"; exit 1; }
docker run -d --name "$E2" --network "$NET" --ip 172.50.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.50.0.3:9000 \
    --tun pvpn0 --name e2 --data-dir /data >/dev/null || { echo "FAIL: e2"; exit 1; }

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
echo "e1 vip=$VIP1  e2 vip=$VIP2"
if [ -z "$VIP1" ] || [ -z "$VIP2" ]; then
    echo "FAIL: virtual IP not assigned"
    exit 1
fi
third=$(echo "$VIP2" | cut -d. -f4)
if [ "$third" -lt 128 ]; then
    echo "FAIL: e2 vip $VIP2 not from SN2 pool (10.0.0.128/25)"
    exit 1
fi
echo "ok: e2 vip from SN2 pool"

ping_until_ok() {  # $1=from容器 $2=目标vip $3=尝试次数
    for i in $(seq 1 "$3"); do
        if docker exec "$1" ping -c 1 -W 2 "$2" >/dev/null 2>&1; then return 0; fi
        echo "  ping attempt $i failed, retrying..."
        sleep 4
    done
    return 1
}

echo "== 双 SN 下 e1 ping e2 =="
ping_until_ok "$E1" "$VIP2" 6 || { echo "FAIL: ping e2"; exit 1; }
docker exec "$E1" ping -c 2 -W 2 "$VIP2" || exit 1

echo "== 杀掉 SN1 =="
docker rm -f "$SN1" >/dev/null

echo "== 既有通信不受影响（e1 <-> e2 直连会话不依赖 SN）=="
ping_until_ok "$E1" "$VIP2" 4 || { echo "FAIL: ping after SN1 down"; exit 1; }
docker exec "$E1" ping -c 2 -W 2 "$VIP2" || exit 1

echo "== 新节点 E3 经 SN2 分配+发现（SN1 已死）=="
docker run -d --name "$E3" --network "$NET" --ip 172.50.0.13 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.50.0.2:9000 --supernode 172.50.0.3:9000 \
    --tun pvpn0 --name e3 --data-dir /data >/dev/null || { echo "FAIL: e3"; exit 1; }
VIP3=""
for _ in $(seq 1 20); do
    VIP3=$(get_vip "$E3")
    [ -n "$VIP3" ] && break
    sleep 1
done
echo "e3 vip=$VIP3"
if [ -z "$VIP3" ]; then
    echo "FAIL: e3 got no vip from SN2"
    exit 1
fi
third3=$(echo "$VIP3" | cut -d. -f4)
if [ "$third3" -lt 128 ]; then
    echo "FAIL: e3 vip $VIP3 not from SN2 pool"
    exit 1
fi

echo "== e3 ping e1（经 SN2 发现）=="
# E1 要等下一轮注册（10s）从 SN2 学到 E3，留足重试时间
ping_until_ok "$E3" "$VIP1" 8 || {
    echo "FAIL: e3 ping e1"
    echo "--- sn2 logs ---"; docker logs "$SN2" 2>&1 | tail -8
    echo "--- e1 logs ---";  docker logs "$E1" 2>&1 | tail -8
    echo "--- e3 logs ---";  docker logs "$E3" 2>&1 | tail -8
    exit 1
}
docker exec "$E3" ping -c 2 -W 2 "$VIP1" || exit 1

echo "M7 MULTISN TEST PASSED"
exit 0
