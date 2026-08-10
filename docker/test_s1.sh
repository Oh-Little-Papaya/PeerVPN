#!/usr/bin/env bash
# S1 运维三件套（改进 17/18/19）：状态查询 IPC、优雅停机、配置文件。
# 拓扑：1 supernode + 3 edge（同一 bridge 网段）：
#   edge1：--config 配置文件启动（验证配置文件生效 + 命令行覆盖同名项）
#   edge2：--use-exit（验证优雅停机清理 ip rule / 表 100 / status socket 文件）
#   edge3：--exit-node（验证优雅停机清理 iptables MASQUERADE）
# edge2/edge3 以 sh 为 PID1、peervpn 后台运行（pid 记在 /tmp/pvpn.pid）——
# SIGTERM 后容器仍存活，才能断言 netns 里规则无残留。
# 用法：docker/test_s1.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-s1
NET=pvpn-s1-net
SN=pvpn-s1-sn
E1=pvpn-s1-edge1
E2=pvpn-s1-edge2
E3=pvpn-s1-edge3
TMPD=""

cleanup() {
    docker rm -f "$SN" "$E1" "$E2" "$E3" >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
    [ -n "$TMPD" ] && rm -rf "$TMPD"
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

echo "== 改进 19：准备 edge1 的配置文件（含错误 name，验证 CLI 覆盖） =="
# 注意：配置文件要 bind-mount 进容器，源路径必须对 docker daemon 可见。
# CI 里本脚本跑在 bookworm 容器内、daemon 是宿主的，mktemp 默认的 /tmp 是容器内路径，
# 宿主上不存在（daemon 会挂载成空目录，peervpn 读配置失败打印 usage 退出——run #3 实锤）。
# workspace 在 CI 容器内外同路径挂载，放 build/test-tmp 下两侧都有效。
mkdir -p build/test-tmp
TMPD=$(mktemp -d "$PWD/build/test-tmp/s1.XXXXXX")
cat > "$TMPD/peervpn.conf" <<'EOF'
# edge1 节点配置
supernode = ["172.32.0.2:9000"]
tun = "pvpn0"
data_dir = "/data"
name = "cfg-name"
EOF

echo "== create network & containers =="
docker network create --subnet 172.32.0.0/24 "$NET" >/dev/null || { echo "FAIL: network create"; exit 1; }
docker run -d --name "$SN" --network "$NET" --ip 172.32.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1
# edge1：配置文件启动（supernode/tun/data-dir 全来自文件），CLI --name 覆盖文件里的 cfg-name
docker run -d --name "$E1" --network "$NET" --ip 172.32.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$TMPD/peervpn.conf:/etc/peervpn.conf:ro" \
    "$IMAGE" edge --config /etc/peervpn.conf --name edge1 >/dev/null || { echo "FAIL: run edge1"; exit 1; }
# edge2/edge3：sh 为 PID1，peervpn 后台跑（优雅停机后容器还在才能断言规则残留）
docker run -d --name "$E2" --network "$NET" --ip 172.32.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.conf.all.rp_filter=2 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || { echo "FAIL: run edge2"; exit 1; }
docker exec -d "$E2" sh -c 'peervpn edge --supernode 172.32.0.2:9000 --tun pvpn0 --name edge2 \
    --data-dir /data --use-exit >/tmp/pvpn.log 2>&1 & echo $! > /tmp/pvpn.pid'
docker run -d --name "$E3" --network "$NET" --ip 172.32.0.13 --cap-add NET_ADMIN --device /dev/net/tun \
    --sysctl net.ipv4.ip_forward=1 \
    --entrypoint sh "$IMAGE" -c 'sleep infinity' >/dev/null || { echo "FAIL: run edge3"; exit 1; }
docker exec -d "$E3" sh -c 'peervpn edge --supernode 172.32.0.2:9000 --tun pvpn0 --name edge3 \
    --data-dir /data --exit-node >/tmp/pvpn.log 2>&1 & echo $! > /tmp/pvpn.pid'

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

echo "== wait for virtual IPs =="
VIP1=""; VIP2=""; VIP3=""
for _ in $(seq 1 20); do
    VIP1=$(get_vip "$E1")
    VIP2=$(get_vip "$E2")
    VIP3=$(get_vip "$E3")
    [ -n "$VIP1" ] && [ -n "$VIP2" ] && [ -n "$VIP3" ] && break
    sleep 1
done
echo "edge1 vip=$VIP1  edge2 vip=$VIP2  edge3 vip=$VIP3"
if [ -z "$VIP1" ] || [ -z "$VIP2" ] || [ -z "$VIP3" ]; then
    echo "FAIL: virtual IP not assigned"
    echo "--- sn logs ---"; docker logs "$SN" 2>&1 | tail -8
    echo "--- edge1 logs ---"; docker logs "$E1" 2>&1 | tail -8
    echo "--- edge2 logs ---"; docker exec "$E2" cat /tmp/pvpn.log 2>&1 | tail -8
    echo "--- edge3 logs ---"; docker exec "$E3" cat /tmp/pvpn.log 2>&1 | tail -8
    exit 1
fi

echo "== 改进 19：配置文件生效 + CLI 覆盖断言 =="
if docker logs "$E1" 2>&1 | grep -q "edge 'edge1' starting"; then
    echo "ok: CLI --name edge1 覆盖了配置文件里的 cfg-name"
else
    echo "FAIL: edge1 log lacks CLI-overridden name"
    docker logs "$E1" 2>&1 | head -5
    exit 1
fi
if docker logs "$E1" 2>&1 | grep -q "cfg-name"; then
    echo "FAIL: config-file name not overridden by CLI"
    exit 1
fi
docker logs "$E1" 2>&1 | grep "config file loaded" | head -1

echo "== edge1 ping edge2（建立直连 + 会话，供 status 断言） =="
ok=0
for i in $(seq 1 6); do
    if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1; then ok=1; break; fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
[ "$ok" = 1 ] || { echo "FAIL: ping"; exit 1; }

echo "== 改进 17：supernode 状态查询 =="
ST=""
for _ in $(seq 1 15); do
    ST=$(docker exec "$SN" peervpn status --socket /data/peervpn.sock 2>/dev/null)
    echo "$ST" | grep -q "^peers=3" && break
    sleep 1
done
echo "$ST"
echo "$ST" | grep -q "^role=supernode" || { echo "FAIL: sn status role"; exit 1; }
echo "$ST" | grep -q "^peers=3" || { echo "FAIL: sn status peers != 3"; exit 1; }
echo "$ST" | grep -q "^node_id=" || { echo "FAIL: sn status node_id"; exit 1; }
# 三个 edge 的 vip 都应在注册表里
for v in "$VIP1" "$VIP2" "$VIP3"; do
    echo "$ST" | grep -q "vip=$v " || { echo "FAIL: sn status missing peer vip=$v"; exit 1; }
done
echo "$ST" | grep -qE "^counters .*registers=[1-9]" || { echo "FAIL: sn status registers == 0"; exit 1; }
echo "ok: supernode status (peers=3, 注册表含全部 vip)"

echo "== 改进 17：edge 状态查询 =="
ST=$(docker exec "$E1" peervpn status --socket /data/peervpn.sock) || { echo "FAIL: edge status query"; exit 1; }
echo "$ST"
echo "$ST" | grep -q "^role=edge" || { echo "FAIL: edge status role"; exit 1; }
echo "$ST" | grep -q "^vip=$VIP1" || { echo "FAIL: edge status vip"; exit 1; }
echo "$ST" | grep -q "^supernode addr=172.32.0.2:9000 .*active=1" || { echo "FAIL: edge status supernode"; exit 1; }
# edge2 的 peer 行：直连路径 + 已建会话
echo "$ST" | grep -q "vip=$VIP2 path=direct .*session=established" || { echo "FAIL: edge status peer edge2"; exit 1; }
echo "$ST" | grep -qE "^counters udp_rx_pkts=[1-9]" || { echo "FAIL: edge status counters"; exit 1; }
echo "ok: edge status (vip / supernode active / peer direct+established / counters)"

echo "== 改进 17：未运行节点的 status 应报错（非零退出） =="
if docker exec "$SN" peervpn status --socket /data/no-such.sock >/dev/null 2>&1; then
    echo "FAIL: status query on missing socket should fail"
    exit 1
fi
echo "ok: missing socket -> error exit"

echo "== 改进 18：停机前断言 edge2/edge3 的规则已就位 =="
for _ in $(seq 1 10); do
    docker exec "$E2" sh -c 'ip rule | grep -q "fwmark 0x70"' && break
    sleep 1
done
docker exec "$E2" ip rule
docker exec "$E2" sh -c 'ip rule | grep -q "fwmark 0x70"' || { echo "FAIL: edge2 fwmark rule missing"; exit 1; }
docker exec "$E2" sh -c 'ip rule | grep -q "lookup 100"' || { echo "FAIL: edge2 table-100 rule missing"; exit 1; }
docker exec "$E2" sh -c 'ip route show table 100 | grep -q "default dev pvpn0"' || { echo "FAIL: edge2 table 100 default missing"; exit 1; }
docker exec "$E2" sh -c 'test -S /data/peervpn.sock' || { echo "FAIL: edge2 status socket missing"; exit 1; }
docker exec "$E3" sh -c 'iptables -t nat -S POSTROUTING | grep -q MASQUERADE' || { echo "FAIL: edge3 MASQUERADE missing"; docker exec "$E3" cat /tmp/pvpn.log | tail -5; exit 1; }
echo "ok: edge2 ip rule/table 100 + edge3 MASQUERADE ready"

echo "== 改进 18：SIGTERM 优雅停机 =="
docker exec "$E2" sh -c 'kill -TERM "$(cat /tmp/pvpn.pid)"'
docker exec "$E3" sh -c 'kill -TERM "$(cat /tmp/pvpn.pid)"'
gone=0
for _ in $(seq 1 15); do
    e2=0; e3=0
    docker exec "$E2" sh -c 'kill -0 "$(cat /tmp/pvpn.pid)" 2>/dev/null' && e2=1
    docker exec "$E3" sh -c 'kill -0 "$(cat /tmp/pvpn.pid)" 2>/dev/null' && e3=1
    [ "$e2" = 0 ] && [ "$e3" = 0 ] && { gone=1; break; }
    sleep 1
done
if [ "$gone" != 1 ]; then
    echo "FAIL: peervpn did not exit after SIGTERM"
    docker exec "$E2" cat /tmp/pvpn.log | tail -8
    docker exec "$E3" cat /tmp/pvpn.log | tail -8
    exit 1
fi
docker exec "$E2" sh -c 'grep -q "shutting down" /tmp/pvpn.log' || { echo "FAIL: edge2 no shutdown log"; exit 1; }
docker exec "$E3" sh -c 'grep -q "shutting down" /tmp/pvpn.log' || { echo "FAIL: edge3 no shutdown log"; exit 1; }
echo "ok: both exited on SIGTERM"

echo "== 改进 18：断言系统配置无残留 =="
if docker exec "$E2" sh -c 'ip rule | grep -qE "fwmark 0x70|lookup 100"'; then
    echo "FAIL: edge2 ip rule leftover"
    docker exec "$E2" ip rule
    exit 1
fi
if [ -n "$(docker exec "$E2" ip route show table 100)" ]; then
    echo "FAIL: edge2 table 100 leftover"
    docker exec "$E2" ip route show table 100
    exit 1
fi
if docker exec "$E2" sh -c 'test -e /data/peervpn.sock'; then
    echo "FAIL: edge2 status socket file leftover"
    exit 1
fi
if docker exec "$E3" sh -c 'iptables -t nat -S POSTROUTING | grep -q MASQUERADE'; then
    echo "FAIL: edge3 MASQUERADE leftover"
    docker exec "$E3" iptables -t nat -S POSTROUTING
    exit 1
fi
docker exec "$E2" sh -c 'grep "cleanup:" /tmp/pvpn.log' | head -3
docker exec "$E3" sh -c 'grep "cleanup:" /tmp/pvpn.log' | head -2
echo "ok: ip rule / table 100 / status socket / MASQUERADE 全部清理干净"

echo "S1 TEST PASSED"
exit 0
