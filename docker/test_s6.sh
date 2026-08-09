#!/usr/bin/env bash
# S6 端到端测试：NAT66 环境下的 IPv6 underlay 打洞（批次 6，README 原已知限制
# "v6 打洞假设无 NAT，NAT66 环境未验证" 的验证场景）。
# 拓扑（纯 v6，三段网全部 --internal）：
#   net-h1(fd00:a1::/64) ── gw1(NAT66) ── net-pub(fd00:ab::/64) ── gw2(NAT66) ── net-h2(fd00:a2::/64)
#     e1(fd00:a1::11)                        SN(fd00:ab::2)                          e2(fd00:a2::11)
#   e1/e2 各自在 NAT66 网关之后，互不可直连；注册/打洞全部走 v6。
# 为什么必须 --internal：普通 docker v6 网桥会在宿主机装 per-网段 MASQUERADE 规则
#   （dockerd ip6tables），且宿主网桥会发 RA/应答 NDP——"私网"段经宿主转发+宿主 NAT66
#   互通并改判端口，打洞会锁定到宿主网桥地址的假直连（调试实录，非 peervpn bug）。
#   --internal 网不装宿主 MASQUERADE、不下发默认路由，三段网对宿主完全隔离。
# 与 m4 场景 A 相同的确定性考虑：双 Linux MASQUERADE（端点相关过滤）互打有 conntrack
# 死锁（v4/v6 同理，README 已知限制），这里网关用 "MASQUERADE + 高位端口入向 DNAT
# （端口保持）" 模拟 full-cone 型 NAT66，验证 peervpn 的 v6 注册/打洞/直连数据面在
# NAT66 下端到端工作。
# 验证：
#   1. 注册经 NAT66（SN 观察到的来源是两个网关的公网 v6 地址）；
#   2. e1 ping 通 e2 的 v4 虚拟 IP（v4 overlay over NAT66 v6 underlay）；
#   3. 直连锁定的是对端的 NAT66 映射地址（fd00:ab::x）而非不可达的 LAN 地址；
#   4. supernode 0 DATA 中继。
# 用法：docker/test_s6.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-s6
NETPUB=pvpn-s6-pub
NETH1=pvpn-s6-h1
NETH2=pvpn-s6-h2
SN=pvpn-s6-sn
GW1=pvpn-s6-gw1
GW2=pvpn-s6-gw2
E1=pvpn-s6-e1
E2=pvpn-s6-e2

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

echo "== prepare rootfs (offline ping/ip6tables) =="
bash docker/prepare_rootfs.sh

echo "== build image =="
docker build -q -f docker/Dockerfile -t "$IMAGE" . >/dev/null || { echo "FAIL: image build"; exit 1; }

echo "== create v6-only internal networks（对宿主隔离，无宿主 MASQUERADE/默认路由）=="
# 各网段网桥网关显式指定为 ::fe（把 ::1 让给网关容器）
docker network create --internal --ipv6 --subnet fd00:ab::/64 --gateway fd00:ab::fe "$NETPUB" >/dev/null || { echo "FAIL: pub net (docker 需支持 --ipv6)"; exit 1; }
docker network create --internal --ipv6 --subnet fd00:a1::/64 --gateway fd00:a1::fe "$NETH1" >/dev/null || { echo "FAIL: h1 net"; exit 1; }
docker network create --internal --ipv6 --subnet fd00:a2::/64 --gateway fd00:a2::fe "$NETH2" >/dev/null || { echo "FAIL: h2 net"; exit 1; }

echo "== create NAT66 gateways =="
# 网关：eth0 挂私网、eth1 挂公网；v6 转发用 --sysctl 预置（容器内 /proc/sys 只读）。
# internal 网不给容器默认路由，网关上也无需任何默认路由（"互联网"只有 pub 段）
docker run -d --name "$GW1" --network "$NETH1" --ip6 fd00:a1::1 --cap-add NET_ADMIN \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || { echo "FAIL: run gw1"; exit 1; }
docker network connect --ip6 fd00:ab::1 "$NETPUB" "$GW1" || { echo "FAIL: connect gw1 to pub"; exit 1; }
docker run -d --name "$GW2" --network "$NETH2" --ip6 fd00:a2::1 --cap-add NET_ADMIN \
    --sysctl net.ipv6.conf.all.forwarding=1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || { echo "FAIL: run gw2"; exit 1; }
docker network connect --ip6 fd00:ab::3 "$NETPUB" "$GW2" || { echo "FAIL: connect gw2 to pub"; exit 1; }
for gw in "$GW1" "$GW2"; do
    # full-cone 型 NAT66：出向 MASQUERADE + 高位端口入向 DNAT 到内侧 edge（端口保持），
    # 同 m4 场景 A 的 v4 做法——双 Linux MASQUERADE 的端点相关过滤互打存在 conntrack
    # 死锁（v6 同理），由中继兜底，不在本场景验证范围
    docker exec "$gw" sh -c 'ip6tables -t nat -A POSTROUTING -o eth1 -j MASQUERADE' || { echo "FAIL: $gw masquerade"; exit 1; }
done
docker exec "$GW1" sh -c 'ip6tables -t nat -A PREROUTING -i eth1 -p udp -d fd00:ab::1 --dport 1024:65535 -j DNAT --to-destination [fd00:a1::11]' || { echo "FAIL: gw1 dnat"; exit 1; }
docker exec "$GW2" sh -c 'ip6tables -t nat -A PREROUTING -i eth1 -p udp -d fd00:ab::3 --dport 1024:65535 -j DNAT --to-destination [fd00:a2::11]' || { echo "FAIL: gw2 dnat"; exit 1; }

echo "== create supernode & edges =="
docker run -d --name "$SN" --network "$NETPUB" --ip6 fd00:ab::2 \
    "$IMAGE" supernode --listen '[::]:9000' --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1
# edge 默认路由指向各自 NAT66 网关（internal 网不给默认路由，必须显式加）
docker run -d --name "$E1" --network "$NETH1" --ip6 fd00:a1::11 --cap-add NET_ADMIN --device /dev/net/tun \
    --entrypoint sh "$IMAGE" -c "ip -6 route replace default via fd00:a1::1 &&
        exec /usr/local/bin/peervpn edge --supernode '[fd00:ab::2]:9000' --tun pvpn0 --name e1 --data-dir /data" >/dev/null || { echo "FAIL: run e1"; exit 1; }
docker run -d --name "$E2" --network "$NETH2" --ip6 fd00:a2::11 --cap-add NET_ADMIN --device /dev/net/tun \
    --entrypoint sh "$IMAGE" -c "ip -6 route replace default via fd00:a2::1 &&
        exec /usr/local/bin/peervpn edge --supernode '[fd00:ab::2]:9000' --tun pvpn0 --name e2 --data-dir /data" >/dev/null || { echo "FAIL: run e2"; exit 1; }

echo "== sanity: e1 与 e2 的真实 v6 地址必须互不可达（否则打洞测试无意义）=="
if docker exec "$E1" ping -6 -c 1 -W 2 fd00:a2::11 >/dev/null 2>&1; then
    echo "FAIL: e1 can reach e2 directly, topology broken"
    exit 1
fi
if docker exec "$E2" ping -6 -c 1 -W 2 fd00:a1::11 >/dev/null 2>&1; then
    echo "FAIL: e2 can reach e1 directly, topology broken"
    exit 1
fi
echo "ok: direct path unreachable"

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

echo "== wait for virtual IPs（经 NAT66 v6 通道注册分配）=="
VIP1=""; VIP2=""
for _ in $(seq 1 20); do
    VIP1=$(get_vip "$E1")
    VIP2=$(get_vip "$E2")
    [ -n "$VIP1" ] && [ -n "$VIP2" ] && break
    sleep 1
done
echo "e1 vip=$VIP1  e2 vip=$VIP2"
if [ -z "$VIP1" ] || [ -z "$VIP2" ]; then
    echo "FAIL: virtual IP not assigned"
    echo "--- sn logs ---"; docker logs "$SN" 2>&1 | tail -10
    echo "--- e1 logs ---"; docker logs "$E1" 2>&1 | tail -10
    echo "--- e2 logs ---"; docker logs "$E2" 2>&1 | tail -10
    exit 1
fi

echo "== 断言注册经 NAT66（SN 观察到的来源为两个网关的公网 v6 地址）=="
docker logs "$SN" 2>&1 | grep "register:" | head -2
if ! docker logs "$SN" 2>&1 | grep -q "register: node=.* addr=\[fd00:ab::1\]:"; then
    echo "FAIL: e1 not registered via NAT66 (expected source fd00:ab::1)"
    exit 1
fi
if ! docker logs "$SN" 2>&1 | grep -q "register: node=.* addr=\[fd00:ab::3\]:"; then
    echo "FAIL: e2 not registered via NAT66 (expected source fd00:ab::3)"
    exit 1
fi
echo "ok: both edges registered through NAT66"

echo "== ping $VIP2 from e1（v4 overlay over NAT66 v6 underlay）=="
ok=0
for i in $(seq 1 8); do
    if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping"
    echo "--- sn logs ---"; docker logs "$SN" 2>&1 | tail -10
    echo "--- e1 logs ---"; docker logs "$E1" 2>&1 | tail -12
    echo "--- e2 logs ---"; docker logs "$E2" 2>&1 | tail -12
    exit 1
fi
docker exec "$E1" ping -c 3 -W 2 "$VIP2" || exit 1

echo "== 断言直连锁定的是 NAT66 映射地址（fd00:ab::x，而非不可达的 LAN 地址）=="
docker logs "$E1" 2>&1 | grep "path to" | tail -2
docker logs "$E2" 2>&1 | grep "path to" | tail -2
if ! docker logs "$E1" 2>&1 | grep -q "path to .* direct (\[fd00:ab::3\]:"; then
    echo "FAIL: e1 direct path not using e2's NAT66-mapped address"
    exit 1
fi
if ! docker logs "$E2" 2>&1 | grep -q "path to .* direct (\[fd00:ab::1\]:"; then
    echo "FAIL: e2 direct path not using e1's NAT66-mapped address"
    exit 1
fi
echo "ok: direct paths locked to NAT66-mapped addresses"

echo "== 断言 supernode 0 DATA 中继（打洞直连，无中继兜底）=="
relay_n=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_n" != "0" ]; then
    echo "FAIL: $relay_n DATA packets went via supernode relay"
    exit 1
fi
echo "ok: supernode relayed 0 DATA packets"

echo "S6 TEST PASSED"
exit 0
