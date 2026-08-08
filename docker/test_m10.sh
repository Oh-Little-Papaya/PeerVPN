#!/usr/bin/env bash
# M10 端到端测试：出口节点连通性自测（改进 10）。
# 拓扑同 m6（net-ab: A,B,SN; net-bc: B,C,SN; net-inet: C,inet），C 是 --exit-node，
# --exit-probe 指向模拟外网 203.0.113.1。
# 验证：
#   1. C 自测通过 -> 宣告出口 -> A 选中并 ping 通 inet；
#   2. 断开 C 的 inet 网络（docker network disconnect）-> C 探测连续失败，日志记录
#      "withdrawing exit advertisement"，撤回随 ROUTE_UPDATE 传播（不等 60s 过期）——
#      A 的出口消失（日志 "exit node: (none available)"），ping inet 失败；
#   3. 恢复 C 的 inet 网络 -> 探测恢复（"advertising exit capability"）-> A 重新选中
#      出口，ping 恢复。
# 用法：docker/test_m10.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m10
NETAB=pvpn-m10-ab
NETBC=pvpn-m10-bc
NETINET=pvpn-m10-inet
SN=pvpn-m10-sn
EA=pvpn-m10-a
EB=pvpn-m10-b
EC=pvpn-m10-c
INET=pvpn-m10-inet-srv

cleanup() {
    docker rm -f "$SN" "$EA" "$EB" "$EC" "$INET" >/dev/null 2>&1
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
docker network create $NOMASQ --subnet 172.40.0.0/24 --gateway 172.40.0.254 "$NETAB" >/dev/null || { echo "FAIL: net-ab"; exit 1; }
docker network create $NOMASQ --subnet 172.41.0.0/24 --gateway 172.41.0.254 "$NETBC" >/dev/null || { echo "FAIL: net-bc"; exit 1; }
docker network create $NOMASQ --subnet 203.0.113.0/24 --gateway 203.0.113.254 "$NETINET" >/dev/null || { echo "FAIL: net-inet"; exit 1; }

docker run -d --name "$SN" --network "$NETAB" --ip 172.40.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
docker network connect --ip 172.41.0.2 "$NETBC" "$SN" || { echo "FAIL: connect sn"; exit 1; }
sleep 1
docker run -d --name "$EA" --network "$NETAB" --ip 172.40.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.conf.all.rp_filter=2 \
    "$IMAGE" edge --supernode 172.40.0.2:9000 --tun pvpn0 --name A --data-dir /data --use-exit >/dev/null || { echo "FAIL: run A"; exit 1; }
docker run -d --name "$EB" --network "$NETAB" --ip 172.40.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.40.0.2:9000 --tun pvpn0 --name B --data-dir /data >/dev/null || { echo "FAIL: run B"; exit 1; }
docker network connect --ip 172.41.0.12 "$NETBC" "$EB" || { echo "FAIL: connect B"; exit 1; }
# C：出口节点，--exit-probe 指向模拟外网
docker run -d --name "$EC" --network "$NETBC" --ip 172.41.0.13 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 \
    "$IMAGE" edge --supernode 172.41.0.2:9000 --tun pvpn0 --name C --data-dir /data \
    --exit-node --exit-probe 203.0.113.1 >/dev/null || { echo "FAIL: run C"; exit 1; }
docker network connect --ip 203.0.113.2 "$NETINET" "$EC" || { echo "FAIL: connect C to inet"; exit 1; }
docker run -d --name "$INET" --network "$NETINET" --ip 203.0.113.1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || { echo "FAIL: run inet"; exit 1; }

echo "== phase 1: wait for probe ok on C and exit selection on A =="
ok=0
for _ in $(seq 1 30); do
    if docker logs "$EC" 2>&1 | grep -q "exit probe .* ok"; then ok=1; break; fi
    sleep 1
done
if [ "$ok" != 1 ]; then
    echo "FAIL: exit probe not ok on C"
    docker logs "$EC" 2>&1 | tail -10
    exit 1
fi
docker logs "$EC" 2>&1 | grep "exit probe" | head -1
sel=0
for _ in $(seq 1 30); do
    if docker logs "$EA" 2>&1 | grep -q "exit node: "; then sel=1; break; fi
    sleep 1
done
if [ "$sel" != 1 ]; then
    echo "FAIL: no exit selected on A"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -12
    echo "--- C logs ---"; docker logs "$EC" 2>&1 | tail -8
    exit 1
fi
docker logs "$EA" 2>&1 | grep "exit node: " | head -1

echo "== phase 1: ping inet via C =="
ok=0
for i in $(seq 1 8); do
    if docker exec "$EA" ping -c 1 -W 2 203.0.113.1 >/dev/null 2>&1; then ok=1; break; fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
[ "$ok" = 1 ] || { echo "FAIL: initial ping via exit"; exit 1; }
echo "ok: ping works via C"

echo "== phase 2: cut C's internet (network disconnect), expect withdrawal =="
docker network disconnect "$NETINET" "$EC" || { echo "FAIL: disconnect"; exit 1; }
# C 应探测连续失败并主动撤回
ok=0
for _ in $(seq 1 60); do
    if docker logs "$EC" 2>&1 | grep -q "withdrawing exit advertisement"; then ok=1; break; fi
    sleep 1
done
if [ "$ok" != 1 ]; then
    echo "FAIL: C did not withdraw exit advertisement within 60s"
    docker logs "$EC" 2>&1 | tail -10
    exit 1
fi
docker logs "$EC" 2>&1 | grep -E "exit probe|withdrawing" | tail -3
# 撤回传播到 A：出口消失（触发更新，远小于 60s 过期）
ok=0
for i in $(seq 1 60); do
    if docker logs "$EA" 2>&1 | grep -q "exit node: (none available)"; then ok=1; break; fi
    sleep 1
done
if [ "$ok" != 1 ]; then
    echo "FAIL: exit advertisement still present on A after C's withdrawal"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -12
    echo "--- B logs ---"; docker logs "$EB" 2>&1 | tail -8
    exit 1
fi
echo "ok: A sees exit withdrawn (elapsed since disconnect <= 120s)"
# 无出口后 ping inet 应失败
if docker exec "$EA" ping -c 1 -W 2 203.0.113.1 >/dev/null 2>&1; then
    echo "FAIL: ping succeeded after exit withdrawal"
    exit 1
fi
echo "ok: ping fails without exit"

echo "== phase 3: restore C's internet, expect re-advertisement =="
docker network connect --ip 203.0.113.2 "$NETINET" "$EC" || { echo "FAIL: reconnect"; exit 1; }
# 恢复后的重新宣告是第二次 "advertising exit capability"（第一次在 phase 1）
ok=0
for _ in $(seq 1 60); do
    n=$(docker logs "$EC" 2>&1 | grep -c "advertising exit capability" || true)
    if [ "$n" -ge 2 ]; then ok=1; break; fi
    sleep 1
done
if [ "$ok" != 1 ]; then
    echo "FAIL: C did not re-advertise after internet restored"
    docker logs "$EC" 2>&1 | tail -10
    exit 1
fi
# A 重新选中出口（在 "(none available)" 之后出现新的选择日志）
ok=0
for _ in $(seq 1 60); do
    if docker logs "$EA" 2>&1 | awk '
        /exit node: \(none available\)/ { none = NR }
        /exit node: [0-9a-f]/ { if (none > 0 && NR > none) found = 1 }
        END { exit !found }'; then ok=1; break; fi
    sleep 1
done
if [ "$ok" != 1 ]; then
    echo "FAIL: A did not re-select exit after recovery"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -12
    exit 1
fi
echo "ok: A re-selected exit"
ok=0
for i in $(seq 1 8); do
    if docker exec "$EA" ping -c 1 -W 2 203.0.113.1 >/dev/null 2>&1; then ok=1; break; fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
[ "$ok" = 1 ] || { echo "FAIL: ping not recovered after re-advertisement"; exit 1; }
docker exec "$EA" ping -c 3 -W 2 203.0.113.1 || exit 1

echo "M10 TEST PASSED"
exit 0
