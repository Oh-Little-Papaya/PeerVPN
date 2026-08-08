#!/usr/bin/env bash
# M6 端到端测试：出口节点（多跳出口 A->B->C->外网）。
# 拓扑：net-ab (172.40.0.0/24)：A、B、supernode；net-bc (172.41.0.0/24)：B、C、supernode；
#       net-inet (203.0.113.0/24，TEST-NET-3 模拟外网)：C、inet 服务器。
#   A 与 C 不直连（M5 拓扑），C 是 --exit-node，A 是 --use-exit 自动选出口。
# 验证：A ping 通 inet 真实 IP（证明 E2E 加密 + B 转发 + C 内核 NAT 全链路工作）；
#       B 有 fwd 记录；C 有 exit forward 记录；supernode 无 DATA 中继；
#       B（未配置 use-exit）ping 不通 inet（负面对照）。
# 用法：docker/test_m6.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m6
NETAB=pvpn-m6-ab
NETBC=pvpn-m6-bc
NETINET=pvpn-m6-inet
SN=pvpn-m6-sn
EA=pvpn-m6-a
EB=pvpn-m6-b
EC=pvpn-m6-c
INET=pvpn-m6-inet-srv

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
# A：使用出口（自动选择）。rp_filter 需宽松（回程包从 TUN 进，主表无反向路由）
docker run -d --name "$EA" --network "$NETAB" --ip 172.40.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.conf.all.rp_filter=2 \
    "$IMAGE" edge --supernode 172.40.0.2:9000 --tun pvpn0 --name A --data-dir /data --use-exit >/dev/null || { echo "FAIL: run A"; exit 1; }
# B：普通中转节点
docker run -d --name "$EB" --network "$NETAB" --ip 172.40.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.40.0.2:9000 --tun pvpn0 --name B --data-dir /data >/dev/null || { echo "FAIL: run B"; exit 1; }
docker network connect --ip 172.41.0.12 "$NETBC" "$EB" || { echo "FAIL: connect B"; exit 1; }
# C：出口节点（ip_forward 用 --sysctl 预置，容器内 /proc/sys 只读）；
# --exit-probe 指向模拟外网（改进 10：默认 114.114.114.114 在测试拓扑里不可达，必须覆盖）
docker run -d --name "$EC" --network "$NETBC" --ip 172.41.0.13 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 \
    "$IMAGE" edge --supernode 172.41.0.2:9000 --tun pvpn0 --name C --data-dir /data \
    --exit-node --exit-probe 203.0.113.1 >/dev/null || { echo "FAIL: run C"; exit 1; }
docker network connect --ip 203.0.113.2 "$NETINET" "$EC" || { echo "FAIL: connect C to inet"; exit 1; }
# inet 服务器：只需要内核能回 ICMP（ping 通即证明出口链路工作）
docker run -d --name "$INET" --network "$NETINET" --ip 203.0.113.1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || { echo "FAIL: run inet"; exit 1; }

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
    docker logs "$EC" 2>&1 | tail -5
    exit 1
fi

echo "== negative control: B（未配 use-exit）ping 不通 inet =="
if docker exec "$EB" ping -c 1 -W 2 203.0.113.1 >/dev/null 2>&1; then
    echo "FAIL: B reached inet without exit node, topology broken"
    exit 1
fi
echo "ok: B cannot reach inet directly"

echo "== wait for exit selection on A =="
sel=0
for _ in $(seq 1 30); do
    if docker logs "$EA" 2>&1 | grep -q "exit node: "; then sel=1; break; fi
    sleep 1
done
if [ "$sel" != 1 ]; then
    echo "FAIL: no exit selected on A"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -12
    echo "--- B logs ---"; docker logs "$EB" 2>&1 | tail -8
    echo "--- C logs ---"; docker logs "$EC" 2>&1 | tail -8
    exit 1
fi
docker logs "$EA" 2>&1 | grep "exit node: " | head -2
docker logs "$EC" 2>&1 | grep "exit node enabled" | head -1

echo "== ping 203.0.113.1 from A (经 B 多跳到 C，由 C 出访) =="
ok=0
for i in $(seq 1 8); do
    if docker exec "$EA" ping -c 1 -W 2 203.0.113.1 >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping inet via exit"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -12
    echo "--- B logs ---"; docker logs "$EB" 2>&1 | tail -8
    echo "--- C logs ---"; docker logs "$EC" 2>&1 | tail -8
    exit 1
fi
docker exec "$EA" ping -c 3 -W 2 203.0.113.1 || exit 1

echo "== check logs: B 转发 + C 出口转发 + supernode 无 DATA 中继 =="
fwd_n=$(docker logs "$EB" 2>&1 | grep -c "fwd: type=0x10" || true)
echo "B forwarded DATA packets: $fwd_n"
if [ "$fwd_n" = "0" ]; then
    echo "FAIL: no forwarded DATA on B"
    exit 1
fi
exit_n=$(docker logs "$EC" 2>&1 | grep -c "exit: forward" || true)
docker logs "$EC" 2>&1 | grep "exit: forward" | head -2
if [ "$exit_n" = "0" ]; then
    echo "FAIL: no exit forward log on C"
    exit 1
fi
relay_n=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_n" != "0" ]; then
    echo "FAIL: $relay_n DATA packets went via supernode relay instead of multihop"
    exit 1
fi
echo "ok: supernode relayed 0 DATA packets (multihop exit confirmed)"

echo "== VPN 内部通信不受影响（A ping C 虚拟 IP）=="
docker exec "$EA" ping -c 2 -W 2 "$VIPC" || { echo "FAIL: overlay ping"; exit 1; }

echo "M6 TEST PASSED"
exit 0
