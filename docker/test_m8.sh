#!/usr/bin/env bash
# M8 端到端测试：端口改判 NAT（模拟顺序分配型对称 NAT）下的端口预测喷扫打洞（改进 5）。
# 拓扑：
#   net-home1 ── gw1(SNAT 改判端口) ── net-public ── gw2(MASQUERADE) ── net-home2
#     edge1                            supernode                         edge2
# gw1 模拟"顺序分配 + 宽松过滤"型对称 NAT：
#   - 到 supernode 的流量 SNAT 成 172.40.0.1:40000（supernode 观察到的 edge1 地址）
#   - 到其他目的地（打洞）的流量 SNAT 成 172.40.0.1:40030（= 观察端口 +30，顺序改判）
#   - 入向到 :40030 的包 DNAT 给 edge1（模拟改判端口上的地址无关宽松过滤——真实对称 NAT
#     端口预测能打通常依赖这类过滤行为；Linux conntrack 是全元组严格过滤，不用 DNAT 时
#     双方互打会互相抢占 conntrack 元组形成死锁，无法确定性模拟）
# gw2 是普通 MASQUERADE（近似 restricted-cone，edge2 的映射端口保持不变）。
# 效果：edge2 向 edge1 观察地址（:40000）普通打洞永远打不通（DNAT 只覆盖 :40030）；
# edge2 喷扫 round 0（±32 窗口）命中 :40030 -> edge1 锁定 edge2 实测地址并回 PUNCH ->
# edge2 锁定 edge1 的改判地址 :40030 -> 打通。
# 说明：真实对称 NAT / restricted-cone conntrack 死锁的改判偏移是伪随机的（nf_nat 随机起点），
# docker 无法模拟；本场景用确定性改判验证"预测窗口命中 -> 锁定真实映射端口 -> 打通"的喷扫路径。
# 用法：docker/test_m8.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m8
NETPUB=pvpn-m8-pub
NETH1=pvpn-m8-h1
NETH2=pvpn-m8-h2
SN=pvpn-m8-sn
GW1=pvpn-m8-gw1
GW2=pvpn-m8-gw2
E1=pvpn-m8-e1
E2=pvpn-m8-e2

cleanup() {
    docker rm -f "$SN" "$GW1" "$GW2" "$E1" "$E2" >/dev/null 2>&1
    docker network rm "$NETPUB" "$NETH1" "$NETH2" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

if [ ! -x build/peervpn ]; then
    echo "FAIL: build/peervpn not found, run 'cmake -B build && cmake --build build' first"
    exit 1
fi

echo "== prepare rootfs (offline ping + iptables + libsodium) =="
bash docker/prepare_rootfs.sh

echo "== build image =="
docker build -q -f docker/Dockerfile -t "$IMAGE" . >/dev/null || { echo "FAIL: image build"; exit 1; }

echo "== create networks =="
# 关掉 docker 网桥自带的出口 masquerade（NAT 由 gw 容器自己负责，同 m4）
NOMASQ="-o com.docker.network.bridge.enable_ip_masquerade=false"
docker network create $NOMASQ --subnet 172.40.0.0/24 --gateway 172.40.0.254 "$NETPUB" >/dev/null || exit 1
docker network create $NOMASQ --subnet 192.168.11.0/24 --gateway 192.168.11.254 "$NETH1" >/dev/null || exit 1
docker network create $NOMASQ --subnet 192.168.12.0/24 --gateway 192.168.12.254 "$NETH2" >/dev/null || exit 1

echo "== create gateways =="
docker run -d --name "$GW1" --network "$NETH1" --ip 192.168.11.1 --cap-add NET_ADMIN \
    --sysctl net.ipv4.ip_forward=1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || exit 1
docker network connect --ip 172.40.0.1 "$NETPUB" "$GW1" || exit 1
docker run -d --name "$GW2" --network "$NETH2" --ip 192.168.12.1 --cap-add NET_ADMIN \
    --sysctl net.ipv4.ip_forward=1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || exit 1
docker network connect --ip 172.40.0.3 "$NETPUB" "$GW2" || exit 1

# gw1：确定性端口改判——到 supernode 的固定在 :40000（观察地址），到其他目的地（打洞）的
# 改判到 :40030（观察端口 +30，落在喷扫 round 0 的 ±32 窗口内）；入向 :40030 DNAT 给
# edge1（模拟改判端口上的宽松过滤，见脚本头部说明；DNAT 目标端口在 edge1 注册后从
# edge1 的 status IPC 动态发现，见下文）
docker exec "$GW1" sh -c 'iptables -t nat -A POSTROUTING -o eth1 -p udp -d 172.40.0.2 --dport 9000 -j SNAT --to-source 172.40.0.1:40000 &&
    iptables -t nat -A POSTROUTING -o eth1 -p udp -j SNAT --to-source 172.40.0.1:40030' || { echo "FAIL: gw1 iptables"; exit 1; }
# gw2：普通 MASQUERADE（restricted-cone 行为，edge2 的映射端口保持不变）
docker exec "$GW2" sh -c 'iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE' || { echo "FAIL: gw2 iptables"; exit 1; }

docker run -d --name "$SN" --network "$NETPUB" --ip 172.40.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || exit 1
sleep 1
docker run -d --name "$E1" --network "$NETH1" --ip 192.168.11.11 --cap-add NET_ADMIN --device /dev/net/tun \
    --entrypoint sh "$IMAGE" -c "ip route replace default via 192.168.11.1 &&
        exec /usr/local/bin/peervpn edge --supernode 172.40.0.2:9000 --tun pvpn0 --name e1 --data-dir /data" >/dev/null || exit 1
docker run -d --name "$E2" --network "$NETH2" --ip 192.168.12.11 --cap-add NET_ADMIN --device /dev/net/tun \
    --entrypoint sh "$IMAGE" -c "ip route replace default via 192.168.12.1 &&
        exec /usr/local/bin/peervpn edge --supernode 172.40.0.2:9000 --tun pvpn0 --name e2 --data-dir /data" >/dev/null || exit 1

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
    docker logs "$SN" 2>&1 | tail -5
    exit 1
fi

echo "== sanity: supernode sees edge1 at 172.40.0.1:40000 (remapped observation) =="
if ! docker logs "$SN" 2>&1 | grep -q "register: node=.* addr=172.40.0.1:40000"; then
    echo "FAIL: supernode did not observe edge1 at 172.40.0.1:40000"
    docker logs "$SN" 2>&1 | grep register | tail -5
    exit 1
fi

echo "== install gw1 DNAT :40030 -> edge1（从 edge1 status 发现真实端口） =="
# 真实端口 = edge1 主 UDP socket 的绑定端口（NAT 映射前），经 status IPC 的 udp_port 查询。
# 之前从 gw1 的 /proc/net/nf_conntrack 解析——依赖宿主内核 CONFIG_NF_CONNTRACK_PROCFS，
# GH Actions 的 Azure 内核上该文件不存在（run #3 实锤），status 途径无此依赖。
E1PORT=""
for _ in $(seq 1 10); do
    E1PORT=$(docker exec "$E1" peervpn status --socket /data/peervpn.sock 2>/dev/null |
        sed -n 's/^udp_port=\([0-9]*\)$/\1/p')
    [ -n "$E1PORT" ] && break
    sleep 1
done
if [ -z "$E1PORT" ]; then
    echo "FAIL: cannot discover edge1 real port via status"
    exit 1
fi
echo "edge1 real port = $E1PORT"
docker exec "$GW1" iptables -t nat -A PREROUTING -i eth1 -p udp -d 172.40.0.1 --dport 40030 \
    -j DNAT --to "192.168.11.11:$E1PORT" || { echo "FAIL: gw1 dnat"; exit 1; }

echo "== ping $VIP2 from edge1（打洞成功前可能先经中继） =="
ok=0
for i in $(seq 1 15); do
    if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping attempt $i failed, retrying..."
    sleep 3
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping"
    echo "--- sn logs ---";    docker logs "$SN" 2>&1 | tail -12
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -15
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -15
    exit 1
fi

echo "== wait for direct path（edge2 喷扫命中 :40030，最迟等到 Relayed 重试轮） =="
direct_ok=0
for _ in $(seq 1 25); do
    if docker logs "$E1" 2>&1 | grep -q "path to .* direct" &&
       docker logs "$E2" 2>&1 | grep -q "path to .* direct (172.40.0.1:40030)"; then
        direct_ok=1; break
    fi
    sleep 3
done
docker logs "$E1" 2>&1 | grep "path to" | head -2
docker logs "$E2" 2>&1 | grep "path to" | head -2
if [ "$direct_ok" != 1 ]; then
    echo "FAIL: no direct path locked to remapped port 172.40.0.1:40030 within 75s"
    exit 1
fi
# edge2 锁定的 edge1 地址必须是改判端口 40030（普通打洞只能拿到观察端口 40000，永远不通）；
# 且打通必经 edge2 喷扫（无喷扫时 edge2 只能打 :40000，与 DNAT 的 :40030 永远错位）
docker logs "$E2" 2>&1 | grep -q "spray:" || { echo "FAIL: no spray round in edge2 logs"; exit 1; }
docker logs "$E2" 2>&1 | grep "spray:" | head -2

echo "== 直连后 ping 不再新增中继 DATA =="
relay_before=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
docker exec "$E1" ping -c 3 -W 2 "$VIP2" || { echo "FAIL: ping after direct"; exit 1; }
relay_after=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_after" != "$relay_before" ]; then
    echo "FAIL: DATA still relayed after direct ($relay_before -> $relay_after)"
    exit 1
fi
echo "ok: direct via spray-predicted port, no new relayed DATA after direct"

echo "M8 TEST PASSED"
exit 0
