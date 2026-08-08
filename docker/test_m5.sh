#!/usr/bin/env bash
# M5 端到端测试：多跳路由转发（距离矢量）。
# 拓扑：net-ab (172.40.0.0/24)：A、B、supernode；net-bc (172.41.0.0/24)：B、C、supernode。
#   A 与 C 真实 IP 互不可达（不同网桥，docker 默认隔离）；A->C 必须经 B 在 overlay 层转发。
# 验证：A ping 通 C 的虚拟 IP；B 日志有 fwd 转发记录；A/C 日志 E2E 会话建立；
#       supernode 无 DATA 中继记录（证明走多跳路由而非中继兜底）。
# 用法：docker/test_m5.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m5
NETAB=pvpn-m5-ab
NETBC=pvpn-m5-bc
SN=pvpn-m5-sn
EA=pvpn-m5-a
EB=pvpn-m5-b
EC=pvpn-m5-c

cleanup() {
    docker rm -f "$SN" "$EA" "$EB" "$EC" >/dev/null 2>&1
    docker network rm "$NETAB" "$NETBC" >/dev/null 2>&1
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
# 关掉 docker 网桥自带 masquerade（同 test_m4，避免宿主机 SNAT 污染地址）
NOMASQ="-o com.docker.network.bridge.enable_ip_masquerade=false"
docker network create $NOMASQ --subnet 172.40.0.0/24 --gateway 172.40.0.254 "$NETAB" >/dev/null || { echo "FAIL: net-ab"; exit 1; }
docker network create $NOMASQ --subnet 172.41.0.0/24 --gateway 172.41.0.254 "$NETBC" >/dev/null || { echo "FAIL: net-bc"; exit 1; }

docker run -d --name "$SN" --network "$NETAB" --ip 172.40.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
docker network connect --ip 172.41.0.2 "$NETBC" "$SN" || { echo "FAIL: connect sn"; exit 1; }
sleep 1
docker run -d --name "$EA" --network "$NETAB" --ip 172.40.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.40.0.2:9000 --tun pvpn0 --name A --data-dir /data >/dev/null || { echo "FAIL: run A"; exit 1; }
docker run -d --name "$EB" --network "$NETAB" --ip 172.40.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.40.0.2:9000 --tun pvpn0 --name B --data-dir /data >/dev/null || { echo "FAIL: run B"; exit 1; }
docker network connect --ip 172.41.0.12 "$NETBC" "$EB" || { echo "FAIL: connect B"; exit 1; }
docker run -d --name "$EC" --network "$NETBC" --ip 172.41.0.13 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.41.0.2:9000 --tun pvpn0 --name C --data-dir /data >/dev/null || { echo "FAIL: run C"; exit 1; }

echo "== sanity: A 与 C 的真实 IP 必须不可达（否则多跳测试无意义）=="
if docker exec "$EA" ping -c 1 -W 2 172.41.0.13 >/dev/null 2>&1; then
    echo "FAIL: A can reach C directly, topology broken"
    exit 1
fi
echo "ok: A cannot reach C directly"

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

echo "== wait for virtual IPs =="
VIPA=""; VIPB=""; VIPC=""
for _ in $(seq 1 20); do
    VIPA=$(get_vip "$EA")
    VIPB=$(get_vip "$EB")
    VIPC=$(get_vip "$EC")
    [ -n "$VIPA" ] && [ -n "$VIPB" ] && [ -n "$VIPC" ] && break
    sleep 1
done
echo "A vip=$VIPA  B vip=$VIPB  C vip=$VIPC"
if [ -z "$VIPA" ] || [ -z "$VIPB" ] || [ -z "$VIPC" ]; then
    echo "FAIL: virtual IP not assigned"
    exit 1
fi

echo "== wait for route convergence (A 学到经 B 到 C 的路由，且 C 学到经 B 到 A 的路由) =="
# 双向都要等：只等 A 就 ping 存在竞态——C 回包时若还没学到经 B 到 A 的路由，
# 第一拍回包会退到 supernode 中继，触发"零中继"断言误报
conv=0
for _ in $(seq 1 20); do
    a_ok=0; c_ok=0
    docker logs "$EA" 2>&1 | grep -q "route:" && a_ok=1
    docker logs "$EC" 2>&1 | grep -q "route:" && c_ok=1
    [ "$a_ok" = 1 ] && [ "$c_ok" = 1 ] && { conv=1; break; }
    sleep 1
done
if [ "$conv" != 1 ]; then
    echo "FAIL: route not learned on A or C"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -10
    echo "--- B logs ---"; docker logs "$EB" 2>&1 | tail -10
    echo "--- C logs ---"; docker logs "$EC" 2>&1 | tail -10
    exit 1
fi
docker logs "$EA" 2>&1 | grep "route:" | head -3

echo "== ping $VIPC from A (经 B 多跳) =="
ok=0
for i in $(seq 1 8); do
    if docker exec "$EA" ping -c 1 -W 2 "$VIPC" >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping"
    echo "--- sn logs ---"; docker logs "$SN" 2>&1 | tail -12
    echo "--- A logs ---";  docker logs "$EA" 2>&1 | tail -12
    echo "--- B logs ---";  docker logs "$EB" 2>&1 | tail -12
    echo "--- C logs ---";  docker logs "$EC" 2>&1 | tail -12
    exit 1
fi
docker exec "$EA" ping -c 3 -W 2 "$VIPC" || exit 1

echo "== check logs: E2E 会话 + B 转发 + supernode 无 DATA 中继 =="
hs_ok=1
docker logs "$EA" 2>&1 | grep -q "session established" || hs_ok=0
docker logs "$EC" 2>&1 | grep -q "session established" || hs_ok=0
if [ "$hs_ok" != 1 ]; then
    echo "FAIL: no 'session established' on A/C"
    exit 1
fi
docker logs "$EA" 2>&1 | grep "session established" | head -1
docker logs "$EC" 2>&1 | grep "session established" | head -1
fwd_n=$(docker logs "$EB" 2>&1 | grep -c "fwd: type=0x10" || true)
echo "B forwarded DATA packets: $fwd_n"
if [ "$fwd_n" = "0" ]; then
    echo "FAIL: no forwarded DATA on B"
    docker logs "$EB" 2>&1 | tail -12
    exit 1
fi
docker logs "$EB" 2>&1 | grep "fwd: type=0x10" | head -3
relay_n=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_n" != "0" ]; then
    echo "FAIL: $relay_n DATA packets went via supernode relay instead of multihop"
    exit 1
fi
echo "ok: supernode relayed 0 DATA packets (multihop confirmed)"

echo "== 改进 8：杀掉 B，A/C 上到对端的路由应快速清除（触发更新 + 毒化传播，远小于 60s 过期）=="
A_RM_BEFORE=$(docker logs "$EA" 2>&1 | grep -c "removed" || true)
C_RM_BEFORE=$(docker logs "$EC" 2>&1 | grep -c "removed" || true)
T0=$(date +%s)
docker rm -f "$EB" >/dev/null || { echo "FAIL: kill B"; exit 1; }
cleared=0
for _ in $(seq 1 28); do
    a_rm=$(docker logs "$EA" 2>&1 | grep -c "removed" || true)
    c_rm=$(docker logs "$EC" 2>&1 | grep -c "removed" || true)
    [ "$a_rm" -gt "$A_RM_BEFORE" ] && [ "$c_rm" -gt "$C_RM_BEFORE" ] && { cleared=1; break; }
    sleep 2
done
ELAPSED=$(( $(date +%s) - T0 ))
if [ "$cleared" != 1 ]; then
    echo "FAIL: routes not removed on A/C within 56s after killing B (elapsed ${ELAPSED}s)"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -10
    echo "--- C logs ---"; docker logs "$EC" 2>&1 | tail -10
    exit 1
fi
echo "ok: routes removed on A and C ${ELAPSED}s after killing B (<60s expiry)"
docker logs "$EA" 2>&1 | grep "removed" | tail -1
docker logs "$EC" 2>&1 | grep "removed" | tail -1

echo "M5 TEST PASSED"
exit 0
