#!/usr/bin/env bash
# s7 端到端测试：杀节点后的路由收敛时间断言（批次 9，项 14）。
# 拓扑（三跳链）：net-ab (172.50.0.0/24)：A、B、supernode；
#   net-bc (172.51.0.0/24)：B、C、supernode；net-cd (172.52.0.0/24)：C、D、supernode。
#   A 与 D 跨三个网桥互不可达，A->D 必须经 B、C 两跳 overlay 转发。
# 验证：A ping 通 D（经 B/C 转发，supernode 零 DATA 中继）；
#       杀掉 C 后，A/B 上到 D 的路由与 D 上到 A/B 的路由在 25s 内全部清除并计时
#       （批次 9 把直连心跳检测 45s->15s：检测 <=15s + 触发更新传播秒级；
#        同拓扑受控对比：旧代码实测 45s（必然超阈值失败），批次 9 后实测 13~14s）。
# 用法：docker/test_s7.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-s7
NETAB=pvpn-s7-ab
NETBC=pvpn-s7-bc
NETCD=pvpn-s7-cd
SN=pvpn-s7-sn
EA=pvpn-s7-a
EB=pvpn-s7-b
EC=pvpn-s7-c
ED=pvpn-s7-d

cleanup() {
    docker rm -f "$SN" "$EA" "$EB" "$EC" "$ED" >/dev/null 2>&1
    docker network rm "$NETAB" "$NETBC" "$NETCD" >/dev/null 2>&1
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
docker network create $NOMASQ --subnet 172.50.0.0/24 --gateway 172.50.0.254 "$NETAB" >/dev/null || { echo "FAIL: net-ab"; exit 1; }
docker network create $NOMASQ --subnet 172.51.0.0/24 --gateway 172.51.0.254 "$NETBC" >/dev/null || { echo "FAIL: net-bc"; exit 1; }
docker network create $NOMASQ --subnet 172.52.0.0/24 --gateway 172.52.0.254 "$NETCD" >/dev/null || { echo "FAIL: net-cd"; exit 1; }

docker run -d --name "$SN" --network "$NETAB" --ip 172.50.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
docker network connect --ip 172.51.0.2 "$NETBC" "$SN" || { echo "FAIL: connect sn bc"; exit 1; }
docker network connect --ip 172.52.0.2 "$NETCD" "$SN" || { echo "FAIL: connect sn cd"; exit 1; }
sleep 1
docker run -d --name "$EA" --network "$NETAB" --ip 172.50.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.50.0.2:9000 --tun pvpn0 --name A --data-dir /data >/dev/null || { echo "FAIL: run A"; exit 1; }
docker run -d --name "$EB" --network "$NETAB" --ip 172.50.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.50.0.2:9000 --tun pvpn0 --name B --data-dir /data >/dev/null || { echo "FAIL: run B"; exit 1; }
docker network connect --ip 172.51.0.12 "$NETBC" "$EB" || { echo "FAIL: connect B"; exit 1; }
docker run -d --name "$EC" --network "$NETBC" --ip 172.51.0.13 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.51.0.2:9000 --tun pvpn0 --name C --data-dir /data >/dev/null || { echo "FAIL: run C"; exit 1; }
docker network connect --ip 172.52.0.13 "$NETCD" "$EC" || { echo "FAIL: connect C"; exit 1; }
docker run -d --name "$ED" --network "$NETCD" --ip 172.52.0.14 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.52.0.2:9000 --tun pvpn0 --name D --data-dir /data >/dev/null || { echo "FAIL: run D"; exit 1; }

echo "== sanity: A 与 D 的真实 IP 必须不可达（否则多跳测试无意义）=="
if docker exec "$EA" ping -c 1 -W 2 172.52.0.14 >/dev/null 2>&1; then
    echo "FAIL: A can reach D directly, topology broken"
    exit 1
fi
echo "ok: A cannot reach D directly"

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

echo "== wait for virtual IPs =="
VIPA=""; VIPD=""
for _ in $(seq 1 20); do
    VIPA=$(get_vip "$EA")
    VIPD=$(get_vip "$ED")
    [ -n "$VIPA" ] && [ -n "$VIPD" ] && break
    sleep 1
done
echo "A vip=$VIPA  D vip=$VIPD"
if [ -z "$VIPA" ] || [ -z "$VIPD" ]; then
    echo "FAIL: virtual IP not assigned"
    exit 1
fi

echo "== wait for route convergence (A 学到经 B/C 到 D 的三跳路由，D 学到回程路由) =="
# 双向都要等（同 m5）：回包路由未就位时首包会退到 supernode 中继，触发零中继断言误报
conv=0
for _ in $(seq 1 30); do
    a_ok=0; d_ok=0
    docker logs "$EA" 2>&1 | grep -q "route:" && a_ok=1
    docker logs "$ED" 2>&1 | grep -q "route:" && d_ok=1
    [ "$a_ok" = 1 ] && [ "$d_ok" = 1 ] && { conv=1; break; }
    sleep 1
done
if [ "$conv" != 1 ]; then
    echo "FAIL: route not learned on A or D"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -10
    echo "--- B logs ---"; docker logs "$EB" 2>&1 | tail -10
    echo "--- C logs ---"; docker logs "$EC" 2>&1 | tail -10
    echo "--- D logs ---"; docker logs "$ED" 2>&1 | tail -10
    exit 1
fi
docker logs "$EA" 2>&1 | grep "route:" | head -3

echo "== ping $VIPD from A (经 B、C 三跳) =="
ok=0
for i in $(seq 1 8); do
    if docker exec "$EA" ping -c 1 -W 2 "$VIPD" >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping"
    echo "--- sn logs ---"; docker logs "$SN" 2>&1 | tail -12
    echo "--- A logs ---";  docker logs "$EA" 2>&1 | tail -12
    echo "--- D logs ---";  docker logs "$ED" 2>&1 | tail -12
    exit 1
fi
docker exec "$EA" ping -c 3 -W 2 "$VIPD" || exit 1

echo "== check logs: B/C 转发 + supernode 无 DATA 中继 =="
fwd_b=$(docker logs "$EB" 2>&1 | grep -c "fwd: type=0x10" || true)
fwd_c=$(docker logs "$EC" 2>&1 | grep -c "fwd: type=0x10" || true)
echo "B forwarded DATA packets: $fwd_b ; C forwarded DATA packets: $fwd_c"
if [ "$fwd_b" = "0" ] || [ "$fwd_c" = "0" ]; then
    echo "FAIL: no forwarded DATA on B or C (3-hop path not confirmed)"
    exit 1
fi
relay_n=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_n" != "0" ]; then
    echo "FAIL: $relay_n DATA packets went via supernode relay instead of multihop"
    exit 1
fi
echo "ok: supernode relayed 0 DATA packets (3-hop multihop confirmed)"

echo "== 批次 9：杀掉 C，A/B 上到 D 的路由与 D 上到 A/B 的路由应在 25s 内全部清除 =="
# 收敛 = 故障检测（直连心跳 kDirectTimeout 15s，批次 9 前为 45s）+ 毒化传播（触发更新秒级）。
# B/D 直连 C：<=15s 检测 + 级联删除 + 毒化；A 经 B 的毒化通告再删（多一跳传播）。
A_RM_BEFORE=$(docker logs "$EA" 2>&1 | grep -c "removed" || true)
B_RM_BEFORE=$(docker logs "$EB" 2>&1 | grep -c "removed" || true)
D_RM_BEFORE=$(docker logs "$ED" 2>&1 | grep -c "removed" || true)
T0=$(date +%s)
docker rm -f "$EC" >/dev/null || { echo "FAIL: kill C"; exit 1; }
cleared=0
for _ in $(seq 1 15); do
    a_rm=$(docker logs "$EA" 2>&1 | grep -c "removed" || true)
    b_rm=$(docker logs "$EB" 2>&1 | grep -c "removed" || true)
    d_rm=$(docker logs "$ED" 2>&1 | grep -c "removed" || true)
    [ "$a_rm" -gt "$A_RM_BEFORE" ] && [ "$b_rm" -gt "$B_RM_BEFORE" ] && \
        [ "$d_rm" -gt "$D_RM_BEFORE" ] && { cleared=1; break; }
    sleep 2
done
ELAPSED=$(( $(date +%s) - T0 ))
if [ "$cleared" != 1 ]; then
    echo "FAIL: routes not removed on A/B/D within 30s after killing C (elapsed ${ELAPSED}s)"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -10
    echo "--- B logs ---"; docker logs "$EB" 2>&1 | tail -10
    echo "--- D logs ---"; docker logs "$ED" 2>&1 | tail -10
    exit 1
fi
echo "convergence: routes removed on A, B and D ${ELAPSED}s after killing C"
docker logs "$EA" 2>&1 | grep "removed" | tail -1
docker logs "$EB" 2>&1 | grep "removed" | tail -1
docker logs "$ED" 2>&1 | grep "removed" | tail -1
if [ "$ELAPSED" -gt 25 ]; then
    echo "FAIL: convergence took ${ELAPSED}s (> 25s threshold; 批次 9 前期望 <=15s 检测 + 秒级传播)"
    exit 1
fi
echo "ok: convergence ${ELAPSED}s <= 25s threshold"

echo "S7 TEST PASSED"
exit 0
