#!/usr/bin/env bash
# M4 端到端测试：NAT 打洞 + 失败回退中继。
# 拓扑（两个场景，各一套独立网络/容器）：
#   net-home1 ── gw1(MASQUERADE) ── net-public ── gw2(MASQUERADE) ── net-home2
#     edge1                            supernode                        edge2
# edge1/edge2 都在 "NAT" 之后，互不可直连，只能经各自网关 SNAT 出公网。
#   场景 A：两个网关都是普通 MASQUERADE（近似 restricted-cone），同时打洞应成功 -> direct
#   场景 B：gw2 丢弃入向新 UDP + 出向 PUNCH（模拟打洞必失败的严格防火墙）-> relayed
# 用法：docker/test_m4.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m4

cleanup() {
    docker rm -f pvpn-m4a-sn pvpn-m4a-gw1 pvpn-m4a-gw2 pvpn-m4a-e1 pvpn-m4a-e2 \
                pvpn-m4b-sn pvpn-m4b-gw1 pvpn-m4b-gw2 pvpn-m4b-e1 pvpn-m4b-e2 >/dev/null 2>&1
    docker network rm pvpn-m4a-pub pvpn-m4a-h1 pvpn-m4a-h2 \
                      pvpn-m4b-pub pvpn-m4b-h1 pvpn-m4b-h2 >/dev/null 2>&1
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

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

# 搭一套拓扑并跑 ping。$1=后缀(a/b) $2=公网段 $3=home1段 $4=home2段 $5=block(1=阻断打洞)
# 场景 A 的网关：MASQUERADE + 高位端口入向 DNAT 到 edge（模拟 full-cone NAT，家用路由器常见行为，
# 保证测试确定性；两个纯 Linux MASQUERADE 对打洞是 restricted-cone，先到的入向包会占用
# conntrack 元组导致 NAT 改判源端口形成死锁——那种情况设计上由中继兜底，场景 B 覆盖回退路径）
run_scenario() {
    local SUF=$1 PUB=$2 H1=$3 H2=$4 BLOCK=$5
    local NETPUB=pvpn-m4${SUF}-pub NETH1=pvpn-m4${SUF}-h1 NETH2=pvpn-m4${SUF}-h2
    local SN=pvpn-m4${SUF}-sn GW1=pvpn-m4${SUF}-gw1 GW2=pvpn-m4${SUF}-gw2
    local E1=pvpn-m4${SUF}-e1 E2=pvpn-m4${SUF}-e2
    local PUBIP=${PUB%.*} H1IP=${H1%.*} H2IP=${H2%.*}   # 去掉最后一段

    echo "== scenario $SUF: create networks =="
    # 关掉 docker 网桥自带的出口 masquerade：否则宿主会把"公网"段出向流量再 SNAT 成
    # home 网桥地址，破坏打洞包的真实源地址（NAT 由 gw 容器自己负责）
    local NOMASQ="-o com.docker.network.bridge.enable_ip_masquerade=false"
    docker network create $NOMASQ --subnet "$PUB" --gateway "$PUBIP.254" "$NETPUB" >/dev/null || return 1
    docker network create $NOMASQ --subnet "$H1" --gateway "$H1IP.254" "$NETH1" >/dev/null || return 1
    docker network create $NOMASQ --subnet "$H2" --gateway "$H2IP.254" "$NETH2" >/dev/null || return 1

    # 网关容器：先挂 home 网（eth0），再挂公网（eth1），做 MASQUERADE
    # （/proc/sys 在容器里只读，ip_forward 用 --sysctl 设置）
    docker run -d --name "$GW1" --network "$NETH1" --ip "$H1IP.1" --cap-add NET_ADMIN \
        --sysctl net.ipv4.ip_forward=1 \
        --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || return 1
    docker network connect --ip "$PUBIP.1" "$NETPUB" "$GW1" || return 1
    docker run -d --name "$GW2" --network "$NETH2" --ip "$H2IP.1" --cap-add NET_ADMIN \
        --sysctl net.ipv4.ip_forward=1 \
        --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || return 1
    docker network connect --ip "$PUBIP.3" "$NETPUB" "$GW2" || return 1
    if [ "$BLOCK" = 1 ]; then
        docker exec "$GW1" sh -c 'iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE' || { echo "FAIL: gw1 iptables"; return 1; }
        docker exec "$GW2" sh -c 'iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE' || { echo "FAIL: gw2 iptables"; return 1; }
        # 阻断打洞：入向新 UDP 全丢（ESTABLISHED 放行，保证 edge2<->supernode 正常），
        # 出向 PUNCH（IP 全长 62B 的空 payload 包）也丢，防止对端误判 direct
        docker exec "$GW2" sh -c 'iptables -A FORWARD -p udp -m conntrack --ctstate ESTABLISHED -j ACCEPT &&
            iptables -A FORWARD -i eth1 -p udp -j DROP &&
            iptables -A FORWARD -o eth1 -p udp -m length --length 62 -j DROP' || { echo "FAIL: gw2 block rules"; return 1; }
    else
        # full-cone 模拟：SNAT 出向 + 高位端口入向 DNAT 到内侧 edge
        docker exec "$GW1" sh -c "iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE &&
            iptables -t nat -A PREROUTING -i eth1 -p udp -d $PUBIP.1 --dport 1024:65535 -j DNAT --to $H1IP.11" || { echo "FAIL: gw1 iptables"; return 1; }
        docker exec "$GW2" sh -c "iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE &&
            iptables -t nat -A PREROUTING -i eth1 -p udp -d $PUBIP.3 --dport 1024:65535 -j DNAT --to $H2IP.11" || { echo "FAIL: gw2 iptables"; return 1; }
    fi

    docker run -d --name "$SN" --network "$NETPUB" --ip "$PUBIP.2" \
        "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || return 1
    sleep 1
    # edge 默认路由指向各自网关（容器启动前配好，peervpn 才连得上 supernode）
    docker run -d --name "$E1" --network "$NETH1" --ip "$H1IP.11" --cap-add NET_ADMIN --device /dev/net/tun \
        --entrypoint sh "$IMAGE" -c "ip route replace default via $H1IP.1 &&
            exec /usr/local/bin/peervpn edge --supernode $PUBIP.2:9000 --tun pvpn0 --name e1$SUF --data-dir /data" >/dev/null || return 1
    docker run -d --name "$E2" --network "$NETH2" --ip "$H2IP.11" --cap-add NET_ADMIN --device /dev/net/tun \
        --entrypoint sh "$IMAGE" -c "ip route replace default via $H2IP.1 &&
            exec /usr/local/bin/peervpn edge --supernode $PUBIP.2:9000 --tun pvpn0 --name e2$SUF --data-dir /data" >/dev/null || return 1

    echo "== scenario $SUF: wait for virtual IPs =="
    local VIP1="" VIP2="" i
    for _ in $(seq 1 20); do
        VIP1=$(get_vip "$E1")
        VIP2=$(get_vip "$E2")
        [ -n "$VIP1" ] && [ -n "$VIP2" ] && break
        sleep 1
    done
    echo "edge1 vip=$VIP1  edge2 vip=$VIP2"
    if [ -z "$VIP1" ] || [ -z "$VIP2" ]; then
        echo "FAIL($SUF): virtual IP not assigned"
        docker logs "$SN" 2>&1 | tail -5
        docker logs "$E1" 2>&1 | tail -5
        return 1
    fi

    echo "== scenario $SUF: ping $VIP2 from edge1 =="
    local ok=0
    for i in $(seq 1 8); do
        if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then
            ok=1; break
        fi
        echo "  ping attempt $i failed, retrying..."
        sleep 4
    done
    if [ "$ok" != 1 ]; then
        echo "FAIL($SUF): ping"
        echo "--- sn logs ---";    docker logs "$SN" 2>&1 | tail -12
        echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -12
        echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -12
        return 1
    fi
    # 稳定性确认
    docker exec "$E1" ping -c 3 -W 2 "$VIP2" || return 1
    LAST_VIP1=$VIP1
    LAST_VIP2=$VIP2
    return 0
}

# ---------- 场景 A：打洞成功 -> direct ----------
echo "##### scenario A: NAT hole punching should succeed #####"
run_scenario a 172.31.0.0/24 192.168.1.0/24 192.168.2.0/24 0 || { echo "M4 TEST FAILED (scenario A)"; exit 1; }

echo "== scenario A: check path is direct =="
direct_ok=1
docker logs pvpn-m4a-e1 2>&1 | grep -q "path to .* direct" || direct_ok=0
docker logs pvpn-m4a-e2 2>&1 | grep -q "path to .* direct" || direct_ok=0
if [ "$direct_ok" != 1 ]; then
    echo "FAIL(A): no direct path in edge logs"
    docker logs pvpn-m4a-e1 2>&1 | tail -10
    docker logs pvpn-m4a-e2 2>&1 | tail -10
    exit 1
fi
docker logs pvpn-m4a-e1 2>&1 | grep "path to" | head -2
docker logs pvpn-m4a-e2 2>&1 | grep "path to" | head -2
relay_n=$(docker logs pvpn-m4a-sn 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_n" != "0" ]; then
    echo "FAIL(A): $relay_n DATA packets relayed despite direct path"
    exit 1
fi
echo "ok: supernode relayed 0 DATA packets (direct confirmed)"

# ---------- 场景 B：打洞被阻断 -> relayed ----------
echo "##### scenario B: punch blocked, should fall back to relay #####"
run_scenario b 172.33.0.0/24 192.168.3.0/24 192.168.4.0/24 1 || { echo "M4 TEST FAILED (scenario B)"; exit 1; }

echo "== scenario B: check path is relayed =="
if ! docker logs pvpn-m4b-e1 2>&1 | grep -q "relayed (punch timeout)"; then
    echo "FAIL(B): no relayed fallback in edge1 logs"
    docker logs pvpn-m4b-e1 2>&1 | tail -10
    exit 1
fi
docker logs pvpn-m4b-e1 2>&1 | grep "path to" | head -2
relay_n=$(docker logs pvpn-m4b-sn 2>&1 | grep -c "relay: type=0x10" || true)
echo "supernode relayed DATA packets: $relay_n"
if [ "$relay_n" = "0" ]; then
    echo "FAIL(B): no relayed DATA in supernode logs"
    exit 1
fi

echo "== scenario B: 解除阻断，验证 Relayed -> Direct 自动切回 =="
# 注意：双 Linux MASQUERADE 是 restricted-cone，存在 conntrack 死锁（README 已知限制），
# 单纯放开防火墙打洞仍不通；这里模拟"NAT 行为变为 full-cone"（加入向 DNAT），
# 验证 Relayed 状态的重试打洞能自动切回直连。
docker exec pvpn-m4b-gw2 sh -c 'iptables -F FORWARD' || { echo "FAIL: flush gw2 rules"; exit 1; }
docker exec pvpn-m4b-gw1 sh -c 'iptables -t nat -A PREROUTING -i eth1 -p udp -d 172.33.0.1 --dport 1024:65535 -j DNAT --to 192.168.3.11' || { echo "FAIL: gw1 dnat"; exit 1; }
docker exec pvpn-m4b-gw2 sh -c 'iptables -t nat -A PREROUTING -i eth1 -p udp -d 172.33.0.3 --dport 1024:65535 -j DNAT --to 192.168.4.11' || { echo "FAIL: gw2 dnat"; exit 1; }
# Relayed 状态每 30s 重试打洞，留 45s 窗口
sw=0
for _ in $(seq 1 15); do
    if docker logs pvpn-m4b-e1 2>&1 | grep -q "path to .* direct"; then sw=1; break; fi
    sleep 3
done
if [ "$sw" != 1 ]; then
    echo "FAIL(B): no switchback to direct within 45s after unblock"
    docker logs pvpn-m4b-e1 2>&1 | grep "path to" | tail -5
    exit 1
fi
docker logs pvpn-m4b-e1 2>&1 | grep "path to" | tail -1
# 切回直连后 ping 仍通，且不再新增中继 DATA
relay_before=$(docker logs pvpn-m4b-sn 2>&1 | grep -c "relay: type=0x10" || true)
docker exec pvpn-m4b-e1 ping -c 3 -W 2 "$LAST_VIP2" || { echo "FAIL(B): ping after switchback"; exit 1; }
relay_after=$(docker logs pvpn-m4b-sn 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_after" != "$relay_before" ]; then
    echo "FAIL(B): DATA still relayed after switchback ($relay_before -> $relay_after)"
    exit 1
fi
echo "ok: switched back to direct, no new relayed DATA"

echo "M4 TEST PASSED"
exit 0
