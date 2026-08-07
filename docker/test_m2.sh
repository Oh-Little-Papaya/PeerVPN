#!/usr/bin/env bash
# M2 端到端测试：1 supernode + 2 edge（docker bridge 网络），DATA 全程加密。
# 验证：edge1 ping 通 edge2 虚拟 IP；双方日志都有 "session established"（握手成功）。
# 用法：docker/test_m2.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m2
NET=pvpn-m2-net
SN=pvpn-m2-sn
E1=pvpn-m2-edge1
E2=pvpn-m2-edge2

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

echo "== prepare rootfs (offline ping + libsodium) =="
bash docker/prepare_rootfs.sh

echo "== build image =="
docker build -q -f docker/Dockerfile -t "$IMAGE" . >/dev/null || { echo "FAIL: image build"; exit 1; }

echo "== create network & containers =="
docker network create --subnet 172.30.0.0/24 "$NET" >/dev/null || { echo "FAIL: network create"; exit 1; }
docker run -d --name "$SN" --network "$NET" --ip 172.30.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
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

echo "== ping $VIP2 from edge1 (触发握手 + 加密 DATA) =="
# edge 靠周期重注册（10s）刷新 peer 列表；首次 ping 触发握手，等待最多 30s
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

echo "== ping $VIP1 from edge2 (反方向，复用已建会话) =="
if ! docker exec "$E2" ping -c 3 -W 2 "$VIP1"; then
    echo "FAIL: ping reverse"
    exit 1
fi

echo "== check handshake logs =="
hs_ok=1
docker logs "$E1" 2>&1 | grep -q "session established" || hs_ok=0
docker logs "$E2" 2>&1 | grep -q "session established" || hs_ok=0
if [ "$hs_ok" != 1 ]; then
    echo "FAIL: no 'session established' in edge logs"
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi
docker logs "$E1" 2>&1 | grep "session established" | head -2
docker logs "$E2" 2>&1 | grep "session established" | head -2

# 直连场景不应出现中继转发（防 M3 改动让直连退化成全走中继）
relay_n=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_n" != "0" ]; then
    echo "FAIL: direct-path scenario relayed $relay_n DATA packets via supernode"
    exit 1
fi
echo "ok: no relayed DATA on direct path"

echo "== ping $VIP2 from edge1 (确认加密链路稳定) =="
if docker exec "$E1" ping -c 3 -W 2 "$VIP2"; then
    echo "M2 TEST PASSED"
    exit 0
fi
echo "FAIL: ping"
exit 1
