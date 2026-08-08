#!/usr/bin/env bash
# M12 端到端测试：supernode 地址绑定持久化（改进 13）。
# 拓扑：单网段 172.61.0.0/24：supernode(.2, --data-dir /data)、E1、E2。
# 验证：1) 分配后 <data-dir>/bindings 记录 node_id -> vip
#       2) 重启 supernode 容器（内存清空、文件保留）后绑定仍在
#       3) 新节点 E2 拿不到 E1 已绑定的 IP（重启前会拿到同一个）
#       4) E1 重启后经 WANT_IP + 持久化绑定拿回同一 IP
# 用法：docker/test_m12.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-m12
NET=pvpn-m12-net
SN=pvpn-m12-sn
E1=pvpn-m12-e1
E2=pvpn-m12-e2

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

echo "== prepare rootfs =="
bash docker/prepare_rootfs.sh

echo "== build image =="
docker build -q -f docker/Dockerfile -t "$IMAGE" . >/dev/null || { echo "FAIL: image build"; exit 1; }

echo "== create network & containers =="
docker network create -o com.docker.network.bridge.enable_ip_masquerade=false \
    --subnet 172.61.0.0/24 --gateway 172.61.0.254 "$NET" >/dev/null || { echo "FAIL: net"; exit 1; }
docker run -d --name "$SN" --network "$NET" --ip 172.61.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1
docker run -d --name "$E1" --network "$NET" --ip 172.61.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.61.0.2:9000 --tun pvpn0 --name e1 --data-dir /data >/dev/null || { echo "FAIL: run e1"; exit 1; }

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

wait_vip() {  # $1=容器，输出 vip
    local v=""
    for _ in $(seq 1 20); do
        v=$(get_vip "$1")
        [ -n "$v" ] && break
        sleep 1
    done
    echo "$v"
}

echo "== wait for e1 vip =="
VIP1=$(wait_vip "$E1")
echo "e1 vip=$VIP1"
[ -n "$VIP1" ] || { echo "FAIL: e1 no vip"; exit 1; }

echo "== 断言：SN 绑定表已持久化 e1 的绑定 =="
sleep 1  # 等一次原子重写落盘
docker exec "$SN" cat /data/bindings
if ! docker exec "$SN" sh -c "grep -q ' $VIP1\$' /data/bindings" 2>/dev/null; then
    echo "FAIL: /data/bindings does not contain $VIP1"
    exit 1
fi
echo "ok: bindings file contains $VIP1"

echo "== 停掉 e1（保留容器与身份），重启 supernode（内存清空、文件保留） =="
docker stop "$E1" >/dev/null
docker restart "$SN" >/dev/null
sleep 2
# 确认重启后绑定从文件加载
if ! docker logs "$SN" 2>&1 | grep -q "loaded .* binding"; then
    echo "FAIL: supernode did not load bindings after restart"
    docker logs "$SN" 2>&1 | tail -8
    exit 1
fi
docker logs "$SN" 2>&1 | grep "loaded .* binding" | head -1

echo "== 新节点 E2 注册：不得拿到 e1 已绑定的 $VIP1 =="
docker run -d --name "$E2" --network "$NET" --ip 172.61.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.61.0.2:9000 --tun pvpn0 --name e2 --data-dir /data >/dev/null || { echo "FAIL: run e2"; exit 1; }
VIP2=$(wait_vip "$E2")
echo "e2 vip=$VIP2"
[ -n "$VIP2" ] || { echo "FAIL: e2 no vip"; exit 1; }
if [ "$VIP2" = "$VIP1" ]; then
    echo "FAIL: e2 got e1's bound ip $VIP1 after SN restart (binding not persisted)"
    exit 1
fi
echo "ok: e2 got $VIP2 (e1's $VIP1 still bound)"

echo "== 重启 e1：WANT_IP + 持久化绑定，拿回同一 IP =="
docker start "$E1" >/dev/null
VIP1B=$(wait_vip "$E1")
echo "e1 vip after restart=$VIP1B"
if [ "$VIP1B" != "$VIP1" ]; then
    echo "FAIL: e1 vip changed after SN restart ($VIP1 -> $VIP1B)"
    exit 1
fi
echo "ok: e1 kept $VIP1"

echo "== 数据面恢复：e1 ping e2 =="
ok=0
for i in $(seq 1 6); do
    if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then ok=1; break; fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
[ "$ok" = 1 ] || { echo "FAIL: ping after restarts"; exit 1; }

echo "M12 TEST PASSED"
exit 0
