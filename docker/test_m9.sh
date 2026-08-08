#!/usr/bin/env bash
# M9 端到端测试：节点漫游快速收敛（改进 7）。
# 拓扑：单网络 sn + edge1 + edge2（同 m1）。直连打通后把 edge2 换 IP
# （docker network disconnect/connect），断言 edge1 在远小于 45s（<15s）内恢复 ping。
# 机制：edge2 每 5s 枚举本机接口，发现地址集变化立即重注册 + 对 Direct peer 发 PUNCH；
#       supernode 发现注册地址变化主动把新地址 PEER_INFO 推送给 edge1；
#       edge1 从 edge2 新地址收到合法包即更新锁定地址（note_peer_packet）。
# 用法：docker/test_m9.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m9
NET=pvpn-m9-net
SN=pvpn-m9-sn
E1=pvpn-m9-edge1
E2=pvpn-m9-edge2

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

echo "== prepare rootfs =="
bash docker/prepare_rootfs.sh

echo "== build image =="
docker build -q -f docker/Dockerfile -t "$IMAGE" . >/dev/null || { echo "FAIL: image build"; exit 1; }

echo "== create network & containers =="
docker network create --subnet 172.50.0.0/24 "$NET" >/dev/null || { echo "FAIL: network create"; exit 1; }
docker run -d --name "$SN" --network "$NET" --ip 172.50.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1
docker run -d --name "$E1" --network "$NET" --ip 172.50.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.50.0.2:9000 --tun pvpn0 --name edge1 --data-dir /data >/dev/null || { echo "FAIL: run edge1"; exit 1; }
docker run -d --name "$E2" --network "$NET" --ip 172.50.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.50.0.2:9000 --tun pvpn0 --name edge2 --data-dir /data >/dev/null || { echo "FAIL: run edge2"; exit 1; }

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
    exit 1
fi

echo "== ping $VIP2 from edge1（直连建立）=="
ok=0
for i in $(seq 1 6); do
    if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then ok=1; break; fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: initial ping"
    docker logs "$E1" 2>&1 | tail -10
    docker logs "$E2" 2>&1 | tail -10
    exit 1
fi
# 确认直连（而非中继），漫游恢复才有意义
if ! docker logs "$E1" 2>&1 | grep -q "path to .* direct"; then
    echo "FAIL: no direct path before roaming"
    docker logs "$E1" 2>&1 | grep "path to" | tail -3
    exit 1
fi
echo "ok: direct path established"

echo "== roam: edge2 换 IP（172.50.0.12 -> 172.50.0.22）=="
T0=$(date +%s)
docker network disconnect "$NET" "$E2" || { echo "FAIL: disconnect"; exit 1; }
docker network connect --ip 172.50.0.22 "$NET" "$E2" || { echo "FAIL: reconnect"; exit 1; }

echo "== 断言 <15s 内恢复 ping（旧行为要等 45s 心跳超时）=="
recovered=0
for _ in $(seq 1 15); do
    if docker exec "$E1" ping -c 1 -W 1 "$VIP2" >/dev/null 2>&1; then recovered=1; break; fi
    sleep 1
done
ELAPSED=$(( $(date +%s) - T0 ))
if [ "$recovered" != 1 ]; then
    echo "FAIL: ping not recovered within 15s after roaming"
    echo "--- sn logs ---";    docker logs "$SN" 2>&1 | tail -10
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi
echo "ok: ping recovered ${ELAPSED}s after roaming (<15s)"
if [ "$ELAPSED" -ge 15 ]; then
    echo "FAIL: recovery took ${ELAPSED}s, expected <15s"
    exit 1
fi

echo "== check logs: 漫游检测 / SN 推送 / 对端地址切换 =="
docker logs "$E2" 2>&1 | grep -q "local addresses changed" || { echo "FAIL: edge2 did not detect roaming"; exit 1; }
docker logs "$E2" 2>&1 | grep "local addresses changed" | head -1
docker logs "$SN" 2>&1 | grep -q "addr changed" || { echo "FAIL: supernode did not push new address"; exit 1; }
docker logs "$SN" 2>&1 | grep "addr changed" | head -1
docker logs "$E1" 2>&1 | grep -q "roamed" || { echo "FAIL: edge1 did not update peer addr"; exit 1; }
docker logs "$E1" 2>&1 | grep "roamed" | head -2
# 恢复后 ping 稳定
docker exec "$E1" ping -c 3 -W 2 "$VIP2" || exit 1

echo "M9 TEST PASSED"
exit 0
