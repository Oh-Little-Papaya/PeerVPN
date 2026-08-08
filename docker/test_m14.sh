#!/usr/bin/env bash
# M14 端到端测试：IPv6 overlay（改进 16 维度 B）——TUN 上的 v6 虚拟网段。
# 拓扑：1 supernode（--pool-v6 fd00:14::/64）+ 2 edge，docker 双栈网络
#   （underlay 故意走 v4：证明 v6 overlay 与 underlay 协议族无关）。
#   edge2 兼 --exit-node（NAT66），edge1 --use-exit。
# 验证：
#   1. edge 注册后 TUN 配出派生的 v6 虚拟地址（池前缀 | v4 vip 低 32 位）；
#   2. edge1 ping6 edge2 的 v6 虚拟地址（v6 overlay 数据面，E2E 加密）；
#   3. edge1 ping6 edge2 的 eth0 v6 地址（池外目的 => 经出口节点出访/回程）。
# 用法：docker/test_m14.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m14
NET=pvpn-m14-net
SN=pvpn-m14-sn
E1=pvpn-m14-edge1
E2=pvpn-m14-edge2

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

echo "== prepare rootfs (offline ping/ip6tables) =="
bash docker/prepare_rootfs.sh

echo "== build image =="
docker build -q -f docker/Dockerfile -t "$IMAGE" . >/dev/null || { echo "FAIL: image build"; exit 1; }

echo "== create dual-stack network & containers =="
docker network create --ipv6 --subnet 172.34.0.0/24 --subnet fd00:34::/64 "$NET" >/dev/null || { echo "FAIL: network create (docker 需支持 --ipv6)"; exit 1; }
# supernode：v4 地址池 + v6 地址池（fd00:14::/64）；underlay 监听 v4
docker run -d --name "$SN" --network "$NET" --ip 172.34.0.2 --ip6 fd00:34::2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --pool-v6 fd00:14::/64 \
    --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1
# edge1：使用出口（自动选择）。rp_filter 需宽松
docker run -d --name "$E1" --network "$NET" --ip 172.34.0.11 --ip6 fd00:34::11 \
    --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.conf.all.rp_filter=2 \
    "$IMAGE" edge --supernode 172.34.0.2:9000 --tun pvpn0 --name edge1 --data-dir /data \
    --use-exit >/dev/null || { echo "FAIL: run edge1"; exit 1; }
# edge2：出口节点（v4/v6 转发用 --sysctl 预置，容器内 /proc/sys 只读）；
# --exit-probe 指向 SN（TCP connect 53 收 RST 即算连通，测试拓扑没有默认探测目标）
docker run -d --name "$E2" --network "$NET" --ip 172.34.0.13 --ip6 fd00:34::13 \
    --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    "$IMAGE" edge --supernode 172.34.0.2:9000 --tun pvpn0 --name edge2 --data-dir /data \
    --exit-node --exit-probe 172.34.0.2 >/dev/null || { echo "FAIL: run edge2"; exit 1; }

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}
get_vip6() {
    docker exec "$1" sh -c "ip -6 -o addr show dev pvpn0 scope global 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

echo "== wait for virtual IPs (v4 + v6) =="
VIP1=""; VIP2=""; VIP61=""; VIP62=""
for _ in $(seq 1 25); do
    VIP1=$(get_vip "$E1"); VIP2=$(get_vip "$E2")
    VIP61=$(get_vip6 "$E1"); VIP62=$(get_vip6 "$E2")
    [ -n "$VIP1" ] && [ -n "$VIP2" ] && [ -n "$VIP61" ] && [ -n "$VIP62" ] && break
    sleep 1
done
echo "edge1 vip=$VIP1 vip6=$VIP61"
echo "edge2 vip=$VIP2 vip6=$VIP62"
if [ -z "$VIP1" ] || [ -z "$VIP2" ] || [ -z "$VIP61" ] || [ -z "$VIP62" ]; then
    echo "FAIL: virtual IP (v4/v6) not assigned"
    echo "--- sn logs ---";    docker logs "$SN" 2>&1 | tail -10
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi

echo "== 断言 v6 虚拟地址是派生结果（fd00:14:: | v4 vip 低 32 位）=="
expect_vip6() {  # $1=v4 vip（如 10.0.0.3）；派生 = fd00:14:: | vip 低 32 位（即 ::0a00:0003 形式）
    awk -F. '{printf "fd00:14::%x:%x\n", $1*256+$2, $3*256+$4}' <<< "$1"
}
EXP61=$(expect_vip6 "$VIP1")
EXP62=$(expect_vip6 "$VIP2")
echo "expected: edge1 $EXP61  edge2 $EXP62"
if [ "$VIP61" != "$EXP61" ] || [ "$VIP62" != "$EXP62" ]; then
    echo "FAIL: vip6 not derived from v4 vip ($VIP61 != $EXP61 or $VIP62 != $EXP62)"
    exit 1
fi
echo "ok: vip6 derived from v4 vip"

echo "== ping6 $VIP62 from edge1（v6 overlay 数据面）=="
ok=0
for i in $(seq 1 6); do
    if docker exec "$E1" ping -6 -c 1 -W 2 "$VIP62" >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping6 attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping6 overlay"
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi
docker exec "$E1" ping -6 -c 3 -W 2 "$VIP62" || exit 1
echo "ok: v6 overlay ping6 works (over v4 underlay)"

echo "== v4 overlay 回归（同场景 v4 ping 不受影响）=="
docker exec "$E1" ping -c 2 -W 2 "$VIP2" || { echo "FAIL: v4 overlay ping"; exit 1; }

echo "== v6 出口：edge1 ping6 edge2 的 eth0 v6 地址（池外目的经出口出访）=="
# edge2 的 eth0 v6（fd00:34::13）不在 overlay 池 fd00:14::/64 内 => 走出口节点 edge2 出访，
# edge2 本机回复后沿隧道回程（验证 v6 出访/回程全链路，NAT66 配置顺带生效）
sel=0
for _ in $(seq 1 30); do
    if docker logs "$E1" 2>&1 | grep -q "exit node: "; then sel=1; break; fi
    sleep 1
done
if [ "$sel" != 1 ]; then
    echo "FAIL: no exit selected on edge1"
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi
docker logs "$E2" 2>&1 | grep -E "exit node (enabled|v6)" | head -2
ok=0
for i in $(seq 1 8); do
    if docker exec "$E1" ping -6 -c 1 -W 2 fd00:34::13 >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping6 via exit attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping6 to exit node's external v6 address"
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi
docker exec "$E1" ping -6 -c 3 -W 2 fd00:34::13 || exit 1
echo "== 断言出口节点有 v6 出访转发记录 =="
docker logs "$E2" 2>&1 | grep "exit: forward6" | head -1
if ! docker logs "$E2" 2>&1 | grep -q "exit: forward6"; then
    echo "FAIL: no v6 exit forward log on edge2"
    exit 1
fi
echo "ok: v6 traffic exited via exit node"

echo "M14 TEST PASSED"
exit 0
