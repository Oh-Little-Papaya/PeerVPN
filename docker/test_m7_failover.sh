#!/usr/bin/env bash
# M7 出口故障快速切换测试。
# 拓扑：m6 同款（net-ab: A,B,SN; net-bc: B,C,D,SN; net-inet: C,D,inet），C 和 D 都是 exit node。
# 验证：A 自动选中一个出口 -> ping inet 通；杀掉当前出口容器 -> A 经 ECHO 探测失败（3x5s）
#       判死并在 <30s 内切换到另一个出口恢复 ping；overlay 内部通信不受影响。
# 用法：docker/test_m7_failover.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m7f
NETAB=pvpn-m7f-ab
NETBC=pvpn-m7f-bc
NETINET=pvpn-m7f-inet
SN=pvpn-m7f-sn
EA=pvpn-m7f-a
EB=pvpn-m7f-b
EC=pvpn-m7f-c
ED=pvpn-m7f-d
INET=pvpn-m7f-inet-srv

cleanup() {
    docker rm -f "$SN" "$EA" "$EB" "$EC" "$ED" "$INET" >/dev/null 2>&1
    docker network rm "$NETAB" "$NETBC" "$NETINET" >/dev/null 2>&1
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

echo "== create networks & containers =="
NOMASQ="-o com.docker.network.bridge.enable_ip_masquerade=false"
docker network create $NOMASQ --subnet 172.40.0.0/24 --gateway 172.40.0.254 "$NETAB" >/dev/null || exit 1
docker network create $NOMASQ --subnet 172.41.0.0/24 --gateway 172.41.0.254 "$NETBC" >/dev/null || exit 1
docker network create $NOMASQ --subnet 203.0.113.0/24 --gateway 203.0.113.254 "$NETINET" >/dev/null || exit 1

docker run -d --name "$SN" --network "$NETAB" --ip 172.40.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || exit 1
docker network connect --ip 172.41.0.2 "$NETBC" "$SN" || exit 1
sleep 1
docker run -d --name "$EA" --network "$NETAB" --ip 172.40.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.conf.all.rp_filter=2 \
    "$IMAGE" edge --supernode 172.40.0.2:9000 --tun pvpn0 --name A --data-dir /data --use-exit >/dev/null || exit 1
docker run -d --name "$EB" --network "$NETAB" --ip 172.40.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.40.0.2:9000 --tun pvpn0 --name B --data-dir /data >/dev/null || exit 1
docker network connect --ip 172.41.0.12 "$NETBC" "$EB" || exit 1
# 两个出口节点 C、D（--exit-probe 指向模拟外网，改进 10）
docker run -d --name "$EC" --network "$NETBC" --ip 172.41.0.13 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 \
    "$IMAGE" edge --supernode 172.41.0.2:9000 --tun pvpn0 --name C --data-dir /data \
    --exit-node --exit-probe 203.0.113.1 >/dev/null || exit 1
docker network connect --ip 203.0.113.2 "$NETINET" "$EC" || exit 1
docker run -d --name "$ED" --network "$NETBC" --ip 172.41.0.14 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 \
    "$IMAGE" edge --supernode 172.41.0.2:9000 --tun pvpn0 --name D --data-dir /data \
    --exit-node --exit-probe 203.0.113.1 >/dev/null || exit 1
docker network connect --ip 203.0.113.3 "$NETINET" "$ED" || exit 1
docker run -d --name "$INET" --network "$NETINET" --ip 203.0.113.1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || exit 1

echo "== wait for exit selection on A =="
sel=""
for _ in $(seq 1 30); do
    sel=$(docker logs "$EA" 2>&1 | grep "exit node: " | grep -oE '[0-9a-f]{32}' | head -1)
    [ -n "$sel" ] && break
    sleep 1
done
if [ -z "$sel" ]; then
    echo "FAIL: no exit selected on A"
    docker logs "$EA" 2>&1 | tail -10
    exit 1
fi
# 判断选中的是 C 还是 D
VICTIM=""
if docker logs "$EC" 2>&1 | grep -q "node_id=$sel"; then VICTIM=$EC; fi
if docker logs "$ED" 2>&1 | grep -q "node_id=$sel"; then VICTIM=$ED; fi
if [ -z "$VICTIM" ]; then
    echo "FAIL: cannot map selected exit $sel to a container"
    exit 1
fi
echo "selected exit: $sel ($VICTIM)"

echo "== ping inet via selected exit =="
ok=0
for i in $(seq 1 8); do
    if docker exec "$EA" ping -c 1 -W 2 203.0.113.1 >/dev/null 2>&1; then ok=1; break; fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
[ "$ok" = 1 ] || { echo "FAIL: initial ping"; exit 1; }
echo "ok: ping works via $VICTIM"

echo "== kill current exit ($VICTIM), expect failover < 30s =="
start=$(date +%s)
docker rm -f "$VICTIM" >/dev/null
recovered=0
elapsed=0
for i in $(seq 1 10); do
    if docker exec "$EA" ping -c 1 -W 2 203.0.113.1 >/dev/null 2>&1; then
        recovered=1
        elapsed=$(( $(date +%s) - start ))
        break
    fi
    sleep 3
done
if [ "$recovered" != 1 ]; then
    echo "FAIL: no failover within timeout"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -15
    exit 1
fi
echo "recovered after ${elapsed}s"
docker logs "$EA" 2>&1 | grep -E "lost|exit node:" | tail -4
if [ "$elapsed" -ge 30 ]; then
    echo "FAIL: failover took ${elapsed}s (>= 30s)"
    exit 1
fi
docker exec "$EA" ping -c 3 -W 2 203.0.113.1 || exit 1

echo "== overlay 内部通信不受影响（A ping B 虚拟 IP）=="
VIPB=$(docker exec "$EB" sh -c "ip -4 -o addr show dev pvpn0" | awk '{print $4}' | cut -d/ -f1)
docker exec "$EA" ping -c 2 -W 2 "$VIPB" || { echo "FAIL: overlay ping"; exit 1; }

echo "M7 FAILOVER TEST PASSED"
exit 0
