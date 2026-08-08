#!/usr/bin/env bash
# M1 端到端测试：1 supernode + 2 edge（docker bridge 网络），edge1 ping edge2 的虚拟 IP。
# 用法：docker/test_m1.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m1
NET=pvpn-m1-net
SN=pvpn-m1-sn
E1=pvpn-m1-edge1
E2=pvpn-m1-edge2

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

echo "== create network & containers =="
docker network create --subnet 172.30.0.0/24 "$NET" >/dev/null || { echo "FAIL: network create"; exit 1; }
docker run -d --name "$SN" --network "$NET" --ip 172.30.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1
docker run -d --name "$E1" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.30.0.2:9000 --tun pvpn0 --name edge1 --data-dir /data >/dev/null || { echo "FAIL: run edge1"; exit 1; }
docker run -d --name "$E2" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.30.0.2:9000 --tun pvpn0 --name edge2 --data-dir /data >/dev/null || { echo "FAIL: run edge2"; exit 1; }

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

echo "== ping $VIP2 from edge1 =="
# edge 靠周期重注册（10s）刷新 peer 列表，等待 edge1 学到 edge2，最多 30s
ok=0
for i in $(seq 1 6); do
    if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" = 1 ] && docker exec "$E1" ping -c 3 -W 2 "$VIP2"; then
    echo "== 改进 6：同网段直连应走局域网候选地址（日志可见） =="
    E2IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$E2")
    if docker logs "$E1" 2>&1 | grep -q "path to .* direct ($E2IP:"; then
        echo "ok: direct path to edge2 via LAN address $E2IP"
    else
        echo "FAIL: direct path not using edge2 LAN address $E2IP"
        docker logs "$E1" 2>&1 | grep "path to" | tail -3
        exit 1
    fi
    echo "== restart edge1：身份密钥持久化 + WANT_IP，vip 应保持不变 =="
    docker restart "$E1" >/dev/null
    VIP1B=""
    for _ in $(seq 1 20); do
        VIP1B=$(get_vip "$E1")
        [ -n "$VIP1B" ] && break
        sleep 1
    done
    if [ "$VIP1B" != "$VIP1" ]; then
        echo "FAIL: vip changed after restart ($VIP1 -> $VIP1B)"
        exit 1
    fi
    echo "ok: vip kept after restart ($VIP1)"
    # 重启后数据面恢复（edge2 需要等 edge1 重新注册刷新地址，最多 30s）
    ok=0
    for i in $(seq 1 6); do
        if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then ok=1; break; fi
        echo "  ping after restart attempt $i failed, retrying..."
        sleep 4
    done
    if [ "$ok" != 1 ]; then
        echo "FAIL: ping after restart"
        exit 1
    fi
    echo "M1 TEST PASSED"
    exit 0
else
    echo "FAIL: ping"
    echo "--- sn logs ---";    docker logs "$SN" 2>&1 | tail -10
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi
