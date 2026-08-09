#!/usr/bin/env bash
# S5 端到端测试：v6 出访完整路径（批次 6）——经第三台"互联网"主机的 NAT66 转发。
# m14 只验证过"目的为出口节点自身 eth0 v6 地址"的路径；本场景把目的换成独立第三台主机。
# 拓扑：
#   underlay（纯 v4，172.36.0.0/24）：SN(172.36.0.2) + A/edge1(172.36.0.11) + C/exit(172.36.0.13)
#   internet（纯 v6，fd00:66::/64，网桥网关 fd00:66::fe）：C eth1(fd00:66::2) + I(fd00:66::99)
#   A 与 I 没有任何共同网段——A ping6 I 必须走全链路：
#     A →（v6 策略路由进 TUN）→ overlay → C →（内核转发 + NAT66 MASQUERADE）→ I → 回程。
# 验证：
#   1. A 的 v6 策略路由就位（not to <v6池> lookup 表 100；表 100 默认路由指向 TUN）；
#   2. A ping6 I 的 v6 地址通——I 对 fd00:14::/64 无回程路由，NAT66 不生效则必不通，
#      通即证明 C 的 MASQUERADE 把源改成了自己的 eth1 地址；
#   3. C 有 exit: forward6 日志；C 的 ip6tables MASQUERADE 规则命中计数 > 0；
#   4. I 的 v6 邻居表出现 C 的 eth1 地址（I 侧旁证：包确实来自 NAT66 后的 C）。
# 用法：docker/test_s5.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-s5
NETU=pvpn-s5-underlay
NETI=pvpn-s5-internet
SN=pvpn-s5-sn
EA=pvpn-s5-edge1
EC=pvpn-s5-exit
IH=pvpn-s5-inet

cleanup() {
    docker rm -f "$SN" "$EA" "$EC" "$IH" >/dev/null 2>&1
    docker network rm "$NETU" "$NETI" >/dev/null 2>&1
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

echo "== create networks & containers =="
# underlay 纯 v4（注册/打洞走 v4，与 v6 出访解耦）；internet 纯 v6
docker network create --subnet 172.36.0.0/24 "$NETU" >/dev/null || { echo "FAIL: underlay net"; exit 1; }
docker network create --ipv6 --subnet fd00:66::/64 --gateway fd00:66::fe "$NETI" >/dev/null || { echo "FAIL: internet net (docker 需支持 --ipv6)"; exit 1; }
# supernode：v4/v6 双地址池；underlay 监听 v4
docker run -d --name "$SN" --network "$NETU" --ip 172.36.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --pool-v6 fd00:14::/64 \
    --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1
# A：使用出口（自动选择）。rp_filter 需宽松
docker run -d --name "$EA" --network "$NETU" --ip 172.36.0.11 \
    --cap-add NET_ADMIN --device /dev/net/tun --sysctl net.ipv4.conf.all.rp_filter=2 \
    "$IMAGE" edge --supernode 172.36.0.2:9000 --tun pvpn0 --name edge1 --data-dir /data \
    --use-exit >/dev/null || { echo "FAIL: run edge1"; exit 1; }
# C：出口节点，第二块网卡挂 internet 纯 v6 网段（eth1 fd00:66::2）；
# --exit-probe 指向 SN（TCP connect 53 收 RST 即算连通，测试拓扑没有默认探测目标）
docker run -d --name "$EC" --network "$NETU" --ip 172.36.0.13 \
    --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    "$IMAGE" edge --supernode 172.36.0.2:9000 --tun pvpn0 --name exit --data-dir /data \
    --exit-node --exit-probe 172.36.0.2 >/dev/null || { echo "FAIL: run exit"; exit 1; }
docker network connect --ip6 fd00:66::2 "$NETI" "$EC" || { echo "FAIL: connect exit to internet net"; exit 1; }
# I：第三台"互联网"主机，只在纯 v6 网段上，什么服务都不跑（内核自动回 ICMPv6 echo）
docker run -d --name "$IH" --network "$NETI" --ip6 fd00:66::99 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || { echo "FAIL: run inet host"; exit 1; }

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}
get_vip6() {
    docker exec "$1" sh -c "ip -6 -o addr show dev pvpn0 scope global 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

echo "== wait for virtual IPs (v4 + v6) =="
VIPA=""; VIPC=""; VIP6A=""; VIP6C=""
for _ in $(seq 1 25); do
    VIPA=$(get_vip "$EA"); VIPC=$(get_vip "$EC")
    VIP6A=$(get_vip6 "$EA"); VIP6C=$(get_vip6 "$EC")
    [ -n "$VIPA" ] && [ -n "$VIPC" ] && [ -n "$VIP6A" ] && [ -n "$VIP6C" ] && break
    sleep 1
done
echo "A vip=$VIPA vip6=$VIP6A"
echo "C vip=$VIPC vip6=$VIP6C"
if [ -z "$VIPA" ] || [ -z "$VIPC" ] || [ -z "$VIP6A" ] || [ -z "$VIP6C" ]; then
    echo "FAIL: virtual IP (v4/v6) not assigned"
    echo "--- sn logs ---"; docker logs "$SN" 2>&1 | tail -10
    echo "--- A logs ---";  docker logs "$EA" 2>&1 | tail -10
    echo "--- C logs ---";  docker logs "$EC" 2>&1 | tail -10
    exit 1
fi

echo "== sanity: A 在 underlay/internet 上都够不到 I（无 v6 外网路由，唯一通道是隧道）=="
if docker exec "$EA" sh -c 'ip -6 route show default 2>/dev/null' | grep -qv 'dev pvpn0'; then
    echo "FAIL: A has an unexpected v6 default route outside the tunnel"
    docker exec "$EA" ip -6 route show
    exit 1
fi
echo "ok: A has no v6 route to I except via tunnel"

echo "== 断言 A 的 v6 策略路由就位（not to fd00:14::/64 -> 表 100，表 100 默认 dev pvpn0）=="
docker exec "$EA" ip -6 rule show
docker exec "$EA" ip -6 route show table 100
if ! docker exec "$EA" ip -6 rule show | grep -q "not from all to fd00:14::/64 lookup 100"; then
    echo "FAIL: no v6 policy rule (not to pool -> table 100) on A"
    docker logs "$EA" 2>&1 | tail -10
    exit 1
fi
if ! docker exec "$EA" ip -6 route show table 100 | grep -q "default dev pvpn0"; then
    echo "FAIL: no v6 default route via pvpn0 in table 100 on A"
    docker logs "$EA" 2>&1 | tail -10
    exit 1
fi
echo "ok: v6 policy routing ready on A"

echo "== 断言 C 的 NAT66 已配置（日志 + ip6tables 规则存在）=="
if ! docker logs "$EC" 2>&1 | grep -q "exit node v6 enabled"; then
    echo "FAIL: exit node v6 (NAT66) not enabled on C"
    docker logs "$EC" 2>&1 | tail -10
    exit 1
fi
docker exec "$EC" ip6tables -t nat -S POSTROUTING
if ! docker exec "$EC" ip6tables -t nat -S POSTROUTING | grep -q "\-s fd00:14::/64 .*MASQUERADE"; then
    echo "FAIL: no ip6tables MASQUERADE rule for v6 pool on C"
    exit 1
fi
echo "ok: NAT66 configured on C"

echo "== 等 A 选定出口节点 =="
sel=0
for _ in $(seq 1 30); do
    if docker logs "$EA" 2>&1 | grep -q "exit node: "; then sel=1; break; fi
    sleep 1
done
if [ "$sel" != 1 ]; then
    echo "FAIL: no exit selected on A"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -10
    echo "--- C logs ---"; docker logs "$EC" 2>&1 | tail -10
    exit 1
fi
docker logs "$EA" 2>&1 | grep "exit node: " | head -1

echo "== A ping6 I（fd00:66::99，经 overlay + NAT66 出访的完整路径）=="
ok=0
for i in $(seq 1 8); do
    if docker exec "$EA" ping -6 -c 1 -W 2 fd00:66::99 >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping6 via exit attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping6 to third-party internet host via exit"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -10
    echo "--- C logs ---"; docker logs "$EC" 2>&1 | tail -10
    echo "--- C conntrack ---"; docker exec "$EC" sh -c 'cat /proc/net/nf_conntrack 2>/dev/null' | head -5
    exit 1
fi
docker exec "$EA" ping -6 -c 3 -W 2 fd00:66::99 || exit 1
echo "ok: ping6 to third-party host via exit works"

echo "== 断言 C 有 v6 出访转发记录 =="
docker logs "$EC" 2>&1 | grep "exit: forward6" | head -1
if ! docker logs "$EC" 2>&1 | grep -q "exit: forward6"; then
    echo "FAIL: no v6 exit forward log on C"
    exit 1
fi

echo "== 断言 C 的 NAT66 MASQUERADE 规则真实命中（包计数 > 0）=="
docker exec "$EC" ip6tables -t nat -L POSTROUTING -v -n -x
pkts=$(docker exec "$EC" ip6tables -t nat -L POSTROUTING -v -n -x |
    awk '/MASQUERADE/ && /fd00:14::\/64/ {print $1; exit}')
echo "MASQUERADE rule hit count: ${pkts:-none}"
if [ -z "$pkts" ] || [ "$pkts" = "0" ]; then
    echo "FAIL: NAT66 MASQUERADE rule never matched on C"
    exit 1
fi
echo "ok: NAT66 rule matched $pkts packet(s)"

echo "== I 侧旁证：邻居表出现 C 的 eth1 地址（I 看到的来源是 NAT66 后的 C，而非 A 的虚拟 v6）=="
docker exec "$IH" ip -6 neigh show
if ! docker exec "$IH" ip -6 neigh show | grep -q "^fd00:66::2 "; then
    echo "FAIL: I never saw traffic from C's eth1 address"
    exit 1
fi
if docker exec "$IH" ip -6 neigh show | grep -q "^fd00:14::"; then
    echo "FAIL: I saw A's overlay v6 address directly (NAT66 not applied?)"
    exit 1
fi
echo "ok: I only saw NAT66-masqueraded source (C's eth1)"

echo "S5 TEST PASSED"
exit 0
