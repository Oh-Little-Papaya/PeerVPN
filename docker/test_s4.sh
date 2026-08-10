#!/usr/bin/env bash
# S4 端到端测试：真·对称 NAT 下的多 socket 生日悖论喷扫打洞（改进 25）。
# 拓扑：
#   net-home1 ── gw1(NAT+过滤模拟) ── net-public ── gw2(NAT+过滤模拟) ── net-home2
#     edge1                            supernode                         edge2
#
# 对称 NAT 的模拟方法（为什么不用 MASQUERADE --random-fully）：
#   Linux conntrack NAT 的入向过滤是严格端点相关的——入向包必须精确匹配某条出向流的
#   reply 元组（源 IP+源端口）才被 DNAT 回去；--random-fully 只让映射端口随机化，过滤
#   严格性不变，喷扫包照样进不了临时 socket 的映射（生日碰撞要求"任意来源打进已存在的
#   映射端口"）；且映射端口 != 真实端口后，静态 DNAT 也无法把包送到正确的 socket。
#   因此与 m8 同思路，确定性构造对称 NAT 的两个关键行为：
#   - 观察端口打不进（端点相关过滤）：入向到观察端口的非 supernode 包 DROP
#     => 普通 PUNCH 与单 socket 喷扫（跳过 base 端口）确定性失败；
#   - 其余映射端口端点无关过滤：对端公网 IP 来源的入向包按端口静态 DNAT 给 edge
#     （出站 NAT 端口保持 => 映射端口 == 真实端口，DNAT 保持端口即送达对应 socket）
#     => 对端喷扫包目的端口命中本端某个临时 socket 的真实端口即送达——正是生日碰撞
#     N sockets × M spray ports 的机制本身。临时 socket 的真实端口是对端不可知的内核
#     临时端口，等效于真·对称 NAT 下不可预测的映射端口。
# 断言：双方 5s 普通打洞失败后自动升级多 socket 喷扫（"spraying with ... sockets"），
# 任一侧临时 socket 被喷扫命中（"sym spray: hit"），双方锁定 direct，ping 通，
# 直连后 SN 无新增中继 DATA。
# 概率说明：单次对齐窗口命中率约 92%（N=128 × M=640，双向叠加）；未命中 30s 后重试，
# 两次窗口累计约 99.4%——等待预算覆盖约 2 次窗口。
# 用法：docker/test_s4.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-s4
NETPUB=pvpn-s4-pub
NETH1=pvpn-s4-h1
NETH2=pvpn-s4-h2
SN=pvpn-s4-sn
GW1=pvpn-s4-gw1
GW2=pvpn-s4-gw2
E1=pvpn-s4-e1
E2=pvpn-s4-e2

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
# 关掉 docker 网桥自带的出口 masquerade（NAT 由 gw 容器自己负责，同 m4/m8）
NOMASQ="-o com.docker.network.bridge.enable_ip_masquerade=false"
docker network create $NOMASQ --subnet 172.41.0.0/24 --gateway 172.41.0.254 "$NETPUB" >/dev/null || exit 1
docker network create $NOMASQ --subnet 192.168.21.0/24 --gateway 192.168.21.254 "$NETH1" >/dev/null || exit 1
docker network create $NOMASQ --subnet 192.168.22.0/24 --gateway 192.168.22.254 "$NETH2" >/dev/null || exit 1

echo "== create gateways =="
docker run -d --name "$GW1" --network "$NETH1" --ip 192.168.21.1 --cap-add NET_ADMIN \
    --sysctl net.ipv4.ip_forward=1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || exit 1
docker network connect --ip 172.41.0.1 "$NETPUB" "$GW1" || exit 1
docker run -d --name "$GW2" --network "$NETH2" --ip 192.168.22.1 --cap-add NET_ADMIN \
    --sysctl net.ipv4.ip_forward=1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || exit 1
docker network connect --ip 172.41.0.3 "$NETPUB" "$GW2" || exit 1

# 出站：普通 MASQUERADE（端口保持 => 映射端口 == socket 真实端口，静态 DNAT 才能对应）
docker exec "$GW1" sh -c 'iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE' || { echo "FAIL: gw1 iptables"; exit 1; }
docker exec "$GW2" sh -c 'iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE' || { echo "FAIL: gw2 iptables"; exit 1; }

docker run -d --name "$SN" --network "$NETPUB" --ip 172.41.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || exit 1
sleep 1
docker run -d --name "$E1" --network "$NETH1" --ip 192.168.21.11 --cap-add NET_ADMIN --device /dev/net/tun \
    --entrypoint sh "$IMAGE" -c "ip route replace default via 192.168.21.1 &&
        exec /usr/local/bin/peervpn edge --supernode 172.41.0.2:9000 --tun pvpn0 --name e1 --data-dir /data" >/dev/null || exit 1
docker run -d --name "$E2" --network "$NETH2" --ip 192.168.22.11 --cap-add NET_ADMIN --device /dev/net/tun \
    --entrypoint sh "$IMAGE" -c "ip route replace default via 192.168.22.1 &&
        exec /usr/local/bin/peervpn edge --supernode 172.41.0.2:9000 --tun pvpn0 --name e2 --data-dir /data" >/dev/null || exit 1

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

# 从 supernode 的 register 日志发现 edge 的观察端口（注册流的映射端口；端口保持 == 真实端口）。
# 之前解析 gw 的 /proc/net/nf_conntrack——依赖宿主内核 CONFIG_NF_CONNTRACK_PROCFS，
# GH Actions 的 Azure 内核上该文件不存在（run #3 实锤）；SN 日志途径无此依赖。
find_obs_port() {  # $1=edge 的 vip
    docker logs "$SN" 2>&1 | grep "register: node=.* vip=$1 " | tail -1 |
        sed -n 's/.* addr=[0-9.]*:\([0-9]*\) .*/\1/p'
}

echo "== discover observed ports =="
OBS1=""; OBS2=""
for _ in $(seq 1 10); do
    OBS1=$(find_obs_port "$VIP1")
    OBS2=$(find_obs_port "$VIP2")
    [ -n "$OBS1" ] && [ -n "$OBS2" ] && break
    sleep 1
done
echo "edge1 observed at 172.41.0.1:$OBS1  edge2 observed at 172.41.0.3:$OBS2"
if [ -z "$OBS1" ] || [ -z "$OBS2" ]; then
    echo "FAIL: cannot discover observed ports on gateways"
    exit 1
fi

echo "== install symmetric-NAT filtering simulation on gateways =="
# 1) 对端公网 IP 来源的入向 UDP 静态 DNAT 给 edge（端口保持）=> 模拟已存在映射的
#    端点无关过滤：喷扫包目的端口命中某临时 socket 的真实端口即送达（生日碰撞点）
# 2) 观察端口映射仅 supernode 可达（端点相关过滤）：在 filter/FORWARD DROP（nf_tables
#    禁止 nat 表 DROP）。匹配必须用 conntrack 转换前的外部目的端口（--ctorigdstport）——
#    真实 NAT 的过滤作用在外部映射元组上：对端打到观察端口 57945 的包丢弃；而经喷扫流
#    回程的包（外部目的端口是喷扫流映射端口 12541 等）必须放行，即使 DNAT 后落到与
#    观察端口相同的本地真实端口（端口保持 NAT 下两者相等，按本地端口 DROP 会误杀
#    合法回程——这是第一次迭代踩过的坑）
docker exec "$GW1" sh -c "iptables -t nat -A PREROUTING -i eth1 -p udp -s 172.41.0.3 -j DNAT --to 192.168.21.11 &&
    iptables -A FORWARD -i eth1 -p udp -s 172.41.0.3 -m conntrack --ctorigdst 172.41.0.1 --ctorigdstport $OBS1 -j DROP" || { echo "FAIL: gw1 filter rules"; exit 1; }
docker exec "$GW2" sh -c "iptables -t nat -A PREROUTING -i eth1 -p udp -s 172.41.0.1 -j DNAT --to 192.168.22.11 &&
    iptables -A FORWARD -i eth1 -p udp -s 172.41.0.1 -m conntrack --ctorigdst 172.41.0.3 --ctorigdstport $OBS2 -j DROP" || { echo "FAIL: gw2 filter rules"; exit 1; }

dump_debug() {
    echo "--- sn logs ---";     docker logs "$SN" 2>&1 | tail -12
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -30
    echo "--- edge2 logs ---"; docker logs "$E2" 2>&1 | tail -30
    echo "--- gw1 conntrack (peer flows) ---"
    docker exec "$GW1" cat /proc/net/nf_conntrack 2>/dev/null | grep -v '172.41.0.2' | head -20
    echo "--- gw2 conntrack (peer flows) ---"
    docker exec "$GW2" cat /proc/net/nf_conntrack 2>/dev/null | grep -v '172.41.0.2' | head -20
}

echo "== ping $VIP2 from edge1（打通前经中继；打洞由 PEER_INFO 推送同时触发） =="
ok=0
for i in $(seq 1 15); do
    if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping attempt $i failed, retrying..."
    sleep 3
done
if [ "$ok" != 1 ]; then
    echo "FAIL: ping (even via relay)"
    dump_debug
    exit 1
fi

echo "== wait for direct path（多 socket 喷扫命中；单窗口命中率约 92%，未命中 30s 重试） =="
direct_ok=0
for _ in $(seq 1 40); do
    if docker logs "$E1" 2>&1 | grep -q "path to .* direct" &&
       docker logs "$E2" 2>&1 | grep -q "path to .* direct"; then
        direct_ok=1; break
    fi
    sleep 3
done
docker logs "$E1" 2>&1 | grep -E "path to|sym spray" | head -4
docker logs "$E2" 2>&1 | grep -E "path to|sym spray" | head -4
if [ "$direct_ok" != 1 ]; then
    echo "FAIL: no direct path within 120s"
    dump_debug
    exit 1
fi

# 必须真的经过了多 socket 喷扫：至少一侧开启多 socket 阶段且有一侧命中认领专用通道
if ! { docker logs "$E1" 2>&1 | grep -q "sym spray: hit" ||
       docker logs "$E2" 2>&1 | grep -q "sym spray: hit"; }; then
    echo "FAIL: direct established without sym spray hit (normal punch should be blocked)"
    exit 1
fi
{ docker logs "$E1" 2>&1 | grep "sym spray:" | head -2; true; }
{ docker logs "$E2" 2>&1 | grep "sym spray:" | head -2; true; }

echo "== 直连后 ping 不再新增中继 DATA =="
relay_before=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
docker exec "$E1" ping -c 3 -W 2 "$VIP2" || { echo "FAIL: ping after direct"; exit 1; }
relay_after=$(docker logs "$SN" 2>&1 | grep -c "relay: type=0x10" || true)
if [ "$relay_after" != "$relay_before" ]; then
    echo "FAIL: DATA still relayed after direct ($relay_before -> $relay_after)"
    exit 1
fi
echo "ok: direct via multi-socket birthday spray, no new relayed DATA after direct"

echo "S4 TEST PASSED"
exit 0
