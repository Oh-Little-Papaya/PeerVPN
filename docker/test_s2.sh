#!/usr/bin/env bash
# S2 端到端测试：子网路由（subnet router，改进 23）。
# 拓扑：net-ab (172.50.0.0/24)：A、B、supernode；net-br (172.51.0.0/24)：B、R、supernode；
#       net-lan (192.168.50.0/24，模拟 R 所在内网)：R、H（内网主机，无 peervpn，只有内核回包能力）。
#   A 与 R 真实 IP 互不可达（多跳 A->B->R）；R 配 --route 192.168.50.0/24 把内网宣告进 overlay。
# 验证：A 学到网段路由并自动安装内核路由（ip route ... dev pvpn0）；A ping 通内网主机 H
#       （E2E 加密 + B 多跳转发 + R 内核转发/MASQUERADE 全链路）；B 有 fwd 记录；R 有
#       route: forward 记录与 SNAT 规则；supernode 无 DATA 中继；ping 网段内不存在的主机失败
#       （证明通的是真主机而非假阳性）；杀 R 后 A 的网段路由撤销（<90s，不等 60s 簿过期）。
# 用法：docker/test_s2.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-s2
NETAB=pvpn-s2-ab
NETBR=pvpn-s2-br
NETLAN=pvpn-s2-lan
SN=pvpn-s2-sn
EA=pvpn-s2-a
EB=pvpn-s2-b
ER=pvpn-s2-r
H=pvpn-s2-h

cleanup() {
    docker rm -f "$SN" "$EA" "$EB" "$ER" "$H" >/dev/null 2>&1
    docker network rm "$NETAB" "$NETBR" "$NETLAN" >/dev/null 2>&1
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
docker network create $NOMASQ --subnet 172.50.0.0/24 --gateway 172.50.0.254 "$NETAB" >/dev/null || { echo "FAIL: net-ab"; exit 1; }
docker network create $NOMASQ --subnet 172.51.0.0/24 --gateway 172.51.0.254 "$NETBR" >/dev/null || { echo "FAIL: net-br"; exit 1; }
docker network create $NOMASQ --subnet 192.168.50.0/24 --gateway 192.168.50.254 "$NETLAN" >/dev/null || { echo "FAIL: net-lan"; exit 1; }

docker run -d --name "$SN" --network "$NETAB" --ip 172.50.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
docker network connect --ip 172.51.0.2 "$NETBR" "$SN" || { echo "FAIL: connect sn"; exit 1; }
sleep 1
docker run -d --name "$EA" --network "$NETAB" --ip 172.50.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.50.0.2:9000 --tun pvpn0 --name A --data-dir /data >/dev/null || { echo "FAIL: run A"; exit 1; }
docker run -d --name "$EB" --network "$NETAB" --ip 172.50.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.50.0.2:9000 --tun pvpn0 --name B --data-dir /data >/dev/null || { echo "FAIL: run B"; exit 1; }
docker network connect --ip 172.51.0.12 "$NETBR" "$EB" || { echo "FAIL: connect B"; exit 1; }
# R：子网路由宣告节点（--route 192.168.50.0/24；ip_forward 用 --sysctl 预置，容器内 /proc/sys 只读）
docker run -d --name "$ER" --network "$NETBR" --ip 172.51.0.13 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 \
    "$IMAGE" edge --supernode 172.51.0.2:9000 --tun pvpn0 --name R --data-dir /data \
    --route 192.168.50.0/24 >/dev/null || { echo "FAIL: run R"; exit 1; }
docker network connect --ip 192.168.50.13 "$NETLAN" "$ER" || { echo "FAIL: connect R to lan"; exit 1; }
# H：内网主机（只在 192.168.50.0/24，无 peervpn；R 的 MASQUERADE 让它只看到 R 的内网 IP，
#    内核直接回包，无需任何回程路由配置）
docker run -d --name "$H" --network "$NETLAN" --ip 192.168.50.10 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || { echo "FAIL: run H"; exit 1; }

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

echo "== wait for virtual IPs =="
VIPA=""; VIPB=""; VIPR=""
for _ in $(seq 1 20); do
    VIPA=$(get_vip "$EA")
    VIPB=$(get_vip "$EB")
    VIPR=$(get_vip "$ER")
    [ -n "$VIPA" ] && [ -n "$VIPB" ] && [ -n "$VIPR" ] && break
    sleep 1
done
echo "A vip=$VIPA  B vip=$VIPB  R vip=$VIPR"
if [ -z "$VIPA" ] || [ -z "$VIPB" ] || [ -z "$VIPR" ]; then
    echo "FAIL: virtual IP not assigned"
    exit 1
fi

echo "== sanity: A 与 R 的真实 IP 必须不可达（否则多跳子网路由测试无意义）=="
if docker exec "$EA" ping -c 1 -W 2 172.51.0.13 >/dev/null 2>&1; then
    echo "FAIL: A can reach R directly, topology broken"
    exit 1
fi
echo "ok: A cannot reach R directly"

echo "== R 侧：子网路由启用 + SNAT 规则 =="
docker logs "$ER" 2>&1 | grep "subnet router enabled" | head -1
if ! docker logs "$ER" 2>&1 | grep -q "subnet router enabled: ip_forward=1, advertising 192.168.50.0/24"; then
    echo "FAIL: no 'subnet router enabled' log on R"
    docker logs "$ER" 2>&1 | tail -10
    exit 1
fi
snat=0
for _ in $(seq 1 10); do
    if docker exec "$ER" iptables -t nat -S POSTROUTING 2>/dev/null | grep -q "192.168.50.0/24"; then
        snat=1; break
    fi
    sleep 1
done
docker exec "$ER" iptables -t nat -S POSTROUTING | grep "192.168.50" || true
if [ "$snat" != 1 ]; then
    echo "FAIL: no MASQUERADE rule for 192.168.50.0/24 on R"
    exit 1
fi

echo "== wait for subnet route on A（经 B 多跳学到 R 的宣告）=="
ok=0
for _ in $(seq 1 30); do
    if docker logs "$EA" 2>&1 | grep -q "subnet route 192.168.50.0/24 via" && \
       docker exec "$EA" sh -c "ip route show 192.168.50.0/24 table 101 2>/dev/null" | grep -q pvpn0; then
        ok=1; break
    fi
    sleep 1
done
docker logs "$EA" 2>&1 | grep "subnet route" | head -2
docker exec "$EA" ip route show 192.168.50.0/24 table 101 || true
if [ "$ok" != 1 ]; then
    echo "FAIL: subnet route not learned/installed on A"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -80
    echo "--- B logs ---"; docker logs "$EB" 2>&1 | grep -E "fwd|session|route" | tail -30
    echo "--- R logs ---"; docker logs "$ER" 2>&1 | grep -vE "route update to|probing .roaming" | tail -40
    exit 1
fi

echo "== negative control: ping 网段内不存在的主机 192.168.50.99 必须失败 =="
if docker exec "$EA" ping -c 2 -W 2 192.168.50.99 >/dev/null 2>&1; then
    echo "FAIL: A reached non-existent host 192.168.50.99, test meaningless"
    exit 1
fi
echo "ok: 192.168.50.99 unreachable (route exists but no host)"

echo "== ping 192.168.50.10 from A（经 B 多跳到 R，由 R 转发进内网）=="
ok=0
for i in $(seq 1 8); do
    if docker exec "$EA" ping -c 1 -W 2 192.168.50.10 >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping H via subnet router"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -80
    echo "--- B logs ---"; docker logs "$EB" 2>&1 | grep -E "fwd|session|route" | tail -30
    echo "--- R logs ---"; docker logs "$ER" 2>&1 | grep -vE "route update to|probing .roaming" | tail -40
    exit 1
fi
docker exec "$EA" ping -c 3 -W 2 192.168.50.10 || exit 1

echo "== check logs: B 多跳转发 + R 子网转发 + supernode 无 DATA 中继 =="
fwd_n=$(docker logs "$EB" 2>&1 | grep -c "fwd: type=0x10" || true)
echo "B forwarded DATA packets: $fwd_n"
if [ "$fwd_n" = "0" ]; then
    echo "FAIL: no forwarded DATA on B"
    exit 1
fi
route_n=$(docker logs "$ER" 2>&1 | grep -c "route: forward" || true)
docker logs "$ER" 2>&1 | grep "route: forward" | head -2
if [ "$route_n" = "0" ]; then
    echo "FAIL: no subnet forward log on R"
    exit 1
fi
relay_n=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_n" != "0" ]; then
    echo "FAIL: $relay_n DATA packets went via supernode relay instead of multihop"
    exit 1
fi
echo "ok: supernode relayed 0 DATA packets (multihop subnet route confirmed)"

echo "== VPN 内部通信不受影响（A ping R 虚拟 IP）=="
docker exec "$EA" ping -c 2 -W 2 "$VIPR" || { echo "FAIL: overlay ping"; exit 1; }

echo "== 杀掉 R：A 的网段路由应撤销（R 失联 -> 路由毒化传播 -> origin 不可达，远小于 60s 簿过期）=="
docker rm -f "$ER" >/dev/null || { echo "FAIL: kill R"; exit 1; }
T0=$(date +%s)
cleared=0
for _ in $(seq 1 45); do
    if docker logs "$EA" 2>&1 | grep -q "subnet route 192.168.50.0/24 lost" && \
       ! docker exec "$EA" sh -c "ip route show 192.168.50.0/24 table 101 2>/dev/null" | grep -q pvpn0; then
        cleared=1; break
    fi
    sleep 2
done
ELAPSED=$(( $(date +%s) - T0 ))
docker logs "$EA" 2>&1 | grep "subnet route" | tail -2
if [ "$cleared" != 1 ]; then
    echo "FAIL: subnet route not withdrawn on A within 90s after killing R (elapsed ${ELAPSED}s)"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -10
    echo "--- B logs ---"; docker logs "$EB" 2>&1 | grep -E "fwd|session|route" | tail -30
    exit 1
fi
echo "ok: subnet route withdrawn on A ${ELAPSED}s after killing R"

echo "S2 TEST PASSED"
exit 0
