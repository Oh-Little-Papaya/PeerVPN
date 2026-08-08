#!/usr/bin/env bash
# M11 端到端测试：VPN 网段可配置（改进 12）——supernode --pool 为网段唯一事实来源。
# 拓扑：net (172.60.0.0/24)：supernode(.2, --pool 10.99.0.0/16)、E1(.11, --use-exit)、
#       E2(.12, --exit-node)；net-inet (203.0.113.0/24 模拟外网)：E2、inet 服务器。
# 验证：1) TUN 地址为非默认网段且前缀为下发的 /16（不再写死 /24）
#       2) m1 式 overlay 直连 ping 通
#       3) E1 策略路由 ip rule 的 not-to 网段是 10.99.0.0/16
#       4) E2 MASQUERADE 源网段是 10.99.0.0/16
#       5) E1 经 E2 出访"外网"ping 通
# 用法：docker/test_m11.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m11
NET=pvpn-m11-net
NETINET=pvpn-m11-inet
SN=pvpn-m11-sn
E1=pvpn-m11-e1
E2=pvpn-m11-e2
INET=pvpn-m11-inet-srv
POOL=10.99.0.0/16

cleanup() {
    docker rm -f "$SN" "$E1" "$E2" "$INET" >/dev/null 2>&1
    docker network rm "$NET" "$NETINET" >/dev/null 2>&1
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

echo "== create networks & containers (pool $POOL) =="
NOMASQ="-o com.docker.network.bridge.enable_ip_masquerade=false"
docker network create $NOMASQ --subnet 172.60.0.0/24 --gateway 172.60.0.254 "$NET" >/dev/null || { echo "FAIL: net"; exit 1; }
docker network create $NOMASQ --subnet 203.0.113.0/24 --gateway 203.0.113.254 "$NETINET" >/dev/null || { echo "FAIL: net-inet"; exit 1; }

docker run -d --name "$SN" --network "$NET" --ip 172.60.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool "$POOL" --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1
# E1：使用出口（自动选择）。rp_filter 需宽松（回程包从 TUN 进，主表无反向路由）
docker run -d --name "$E1" --network "$NET" --ip 172.60.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.conf.all.rp_filter=2 \
    "$IMAGE" edge --supernode 172.60.0.2:9000 --tun pvpn0 --name e1 --data-dir /data \
    --use-exit >/dev/null || { echo "FAIL: run e1"; exit 1; }
# E2：出口节点；--exit-probe 指向模拟外网（默认探测目标在测试拓扑不可达）
docker run -d --name "$E2" --network "$NET" --ip 172.60.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 \
    "$IMAGE" edge --supernode 172.60.0.2:9000 --tun pvpn0 --name e2 --data-dir /data \
    --exit-node --exit-probe 203.0.113.1 >/dev/null || { echo "FAIL: run e2"; exit 1; }
docker network connect --ip 203.0.113.2 "$NETINET" "$E2" || { echo "FAIL: connect e2 to inet"; exit 1; }
docker run -d --name "$INET" --network "$NETINET" --ip 203.0.113.1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || { echo "FAIL: run inet"; exit 1; }

# 带前缀的 TUN 地址，如 10.99.0.2/16
get_tun_addr() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}'
}

echo "== wait for virtual IPs =="
A1=""; A2=""
for _ in $(seq 1 20); do
    A1=$(get_tun_addr "$E1")
    A2=$(get_tun_addr "$E2")
    [ -n "$A1" ] && [ -n "$A2" ] && break
    sleep 1
done
echo "e1 tun=$A1  e2 tun=$A2"
if [ -z "$A1" ] || [ -z "$A2" ]; then
    echo "FAIL: virtual IP not assigned"
    exit 1
fi
VIP1=${A1%/*}; VIP2=${A2%/*}

echo "== 断言：TUN 地址在下发网段内且前缀为 /16（非写死 /24） =="
case "$A1" in 10.99.*/16) ;; *)
    echo "FAIL: e1 tun addr $A1 not in 10.99.0.0/16"; exit 1 ;; esac
case "$A2" in 10.99.*/16) ;; *)
    echo "FAIL: e2 tun addr $A2 not in 10.99.0.0/16"; exit 1 ;; esac
echo "ok: TUN addrs use pool $POOL"

echo "== m1 式 overlay 直连：e1 ping e2 虚拟 IP =="
ok=0
for i in $(seq 1 6); do
    if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then ok=1; break; fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
[ "$ok" = 1 ] || { echo "FAIL: overlay ping"; exit 1; }
docker exec "$E1" ping -c 2 -W 2 "$VIP2" || exit 1

echo "== 断言：e1 策略路由 ip rule 网段为 $POOL =="
docker exec "$E1" ip rule
# ip rule 输出形如 "200: not from all to 10.99.0.0/16 lookup 100"
if ! docker exec "$E1" ip rule | grep -q "to 10.99.0.0/16 lookup 100"; then
    echo "FAIL: ip rule does not reference 10.99.0.0/16"
    exit 1
fi
echo "ok: ip rule not to 10.99.0.0/16"

echo "== 断言：e2 MASQUERADE 源网段为 $POOL =="
docker exec "$E2" iptables -t nat -S POSTROUTING
if ! docker exec "$E2" iptables -t nat -S POSTROUTING | grep -q "MASQUERADE.*-s 10.99.0.0/16"; then
    # -S 输出形如 -A POSTROUTING -s 10.99.0.0/16 -j MASQUERADE
    if ! docker exec "$E2" iptables -t nat -S POSTROUTING | grep -q -- "-s 10.99.0.0/16 .*MASQUERADE"; then
        echo "FAIL: MASQUERADE rule does not use 10.99.0.0/16"
        exit 1
    fi
fi
echo "ok: MASQUERADE src 10.99.0.0/16"

echo "== wait for exit selection on e1 =="
sel=0
for _ in $(seq 1 30); do
    if docker logs "$E1" 2>&1 | grep -q "exit node: "; then sel=1; break; fi
    sleep 1
done
if [ "$sel" != 1 ]; then
    echo "FAIL: no exit selected on e1"
    docker logs "$E1" 2>&1 | tail -8
    exit 1
fi

echo "== ping 203.0.113.1 from e1（经 e2 出口出访） =="
ok=0
for i in $(seq 1 8); do
    if docker exec "$E1" ping -c 1 -W 2 203.0.113.1 >/dev/null 2>&1; then ok=1; break; fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping inet via exit"
    echo "--- e1 logs ---"; docker logs "$E1" 2>&1 | tail -8
    echo "--- e2 logs ---"; docker logs "$E2" 2>&1 | tail -8
    exit 1
fi
docker exec "$E1" ping -c 3 -W 2 203.0.113.1 || exit 1

echo "M11 TEST PASSED"
exit 0
