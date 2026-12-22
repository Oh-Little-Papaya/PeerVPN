#!/usr/bin/env bash
# 批次 8 项 13：端到端 overlay 吞吐基准（测量工具，非回归测试，不接入 run_tests.sh）。
# 拓扑：1 supernode + 2 edge（同网段 docker bridge，打洞走局域网候选直连）。
# 打流：edge1 上 ping -f -s 1200 <edge2 vip>（ICMP flood 经 overlay 加密往返）。
# 测量：overlay 往返包速（ping 统计）、两端 peervpn 进程 CPU 占用（/proc/1/stat），
#       对照组为同拓扑 underlay 直连 ping flood（不经 overlay）。
# 用法：bash docker/bench_e2e.sh [打流时长秒]（需先 cmake --build build）
set -euo pipefail
cd "$(dirname "$0")/.."

DUR=${1:-10}
IMAGE=pvpn-bench
NET=pvpn-bench-net
SN=pvpn-bench-sn
E1=pvpn-bench-e1
E2=pvpn-bench-e2

cleanup() {
    docker rm -f "$SN" "$E1" "$E2" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

if [ ! -x build/peervpn ]; then
    echo "FAIL: build/peervpn not found, run 'cmake -B build && cmake --build build' first"
    exit 1
fi

echo "== prepare rootfs & build image =="
bash docker/prepare_rootfs.sh
docker build -q -f docker/Dockerfile -t "$IMAGE" . >/dev/null || { echo "FAIL: image build"; exit 1; }

echo "== create network & containers =="
docker network create --subnet 172.30.0.0/24 "$NET" >/dev/null || { echo "FAIL: network create"; exit 1; }
docker run -d --name "$SN" --network "$NET" --ip 172.30.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1
docker run -d --name "$E1" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.30.0.2:9000 --tun pvpn0 --name edge1 --data-dir /data >/dev/null || { echo "FAIL: run e1"; exit 1; }
docker run -d --name "$E2" --network "$NET" --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.30.0.2:9000 --tun pvpn0 --name edge2 --data-dir /data >/dev/null || { echo "FAIL: run e2"; exit 1; }

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

echo "== wait for virtual IPs & direct path =="
VIP1=""; VIP2=""
for _ in $(seq 1 20); do
    VIP1=$(get_vip "$E1") || VIP1=; VIP2=$(get_vip "$E2") || VIP2=
    [ -n "$VIP1" ] && [ -n "$VIP2" ] && break
    sleep 1
done
if [ -z "$VIP1" ] || [ -z "$VIP2" ]; then
    echo "FAIL: virtual IP not assigned"; exit 1
fi
# 等打洞 + 会话建立：直到 ping 通且 edge1 日志出现 direct
ok=0
for _ in $(seq 1 10); do
    if docker exec "$E1" ping -c 1 -W 2 "$VIP2" >/dev/null 2>&1 && \
       docker logs "$E1" 2>&1 | grep "path to .* direct" >/dev/null; then
        ok=1; break
    fi
    sleep 3
done
[ "$ok" = 1 ] || { echo "FAIL: direct path not established"; docker logs "$E1" 2>&1 | tail -10; exit 1; }
echo "edge1 vip=$VIP1  edge2 vip=$VIP2  (direct path established)"

# 进程 CPU jiffies（字段 14/15/16：utime/stime/合计，CLK_TCK=100）
cpu_jiffies() { docker exec "$1" sh -c "awk '{printf \"%d %d\", \$14, \$15}' /proc/1/stat"; }

# flood 打流 DUR 秒，PAR 个并发流（ping -f 是"收到回包才发下一包"的往返节奏，单流测的是
# 延迟而非容量；并发 N 流才能压出吞吐上限）。输出各流 ping 汇总的合计。
# 注意：显式记录 pid 再 kill——dash 非交互模式下 jobs -p 不可靠（踩过：ping 永不退出）；
# -q 抑制 flood 的逐包打点（否则 10s 产生上百 MB 输出）。
flood() { # <container> <target> <并行流数>
    docker exec "$1" sh -c "
        rm -f /tmp/flood.*.out
        pids=''
        for i in \$(seq 1 $3); do ping -f -q -s 1200 $2 > /tmp/flood.\$i.out 2>&1 & pids=\"\$pids \$!\"; done
        sleep $DUR
        kill -INT \$pids 2>/dev/null
        wait \$pids 2>/dev/null
        awk '/packets transmitted/ {t+=\$1; r+=\$4; n++} END {printf \"%d transmitted, %d received (aggregated over %d streams)\n\", t, r, n; if (n != $3 || t == 0 || r == 0) exit 1}' /tmp/flood.*.out"
}

E2IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$E2")

echo "== [1/3] underlay 直连 flood（不经 overlay，介质上限参考，1 流） =="
flood "$E1" "$E2IP" 1

echo "== [2/3] overlay flood 单流（$DUR s，测往返延迟节奏） =="
flood "$E1" "$VIP2" 1

PAR=${2:-16}
echo "== [3/3] overlay flood $PAR 并发流（$DUR s，测吞吐容量） =="
J1A=$(cpu_jiffies "$E1"); J2A=$(cpu_jiffies "$E2")
T0=$(date +%s.%N)
flood "$E1" "$VIP2" "$PAR"
T1=$(date +%s.%N)
J1B=$(cpu_jiffies "$E1"); J2B=$(cpu_jiffies "$E2")

WALL=$(echo "$T1 $T0" | awk '{printf "%.2f", $1-$2}')
# cpu_jiffies 输出 "<utime> <stime>"（jiffies，100/s），拆成 user/sys 两行百分比
read U1A S1A <<< "$J1A"; read U1B S1B <<< "$J1B"
read U2A S2A <<< "$J2A"; read U2B S2B <<< "$J2B"
echo "overlay CPU: wall=${WALL}s（单核=100%，user/sys 拆分）"
echo "  edge1 user $(echo "$U1B $U1A $WALL" | awk '{printf "%.0f%%", ($1-$2)/$3}')  sys $(echo "$S1B $S1A $WALL" | awk '{printf "%.0f%%", ($1-$2)/$3}')"
echo "  edge2 user $(echo "$U2B $U2A $WALL" | awk '{printf "%.0f%%", ($1-$2)/$3}')  sys $(echo "$S2B $S2A $WALL" | awk '{printf "%.0f%%", ($1-$2)/$3}')"

echo "== peervpn 计数（edge2 侧，10s 窗口二次采样） =="
C1=$(docker exec "$E2" peervpn status --socket /data/peervpn.sock | grep ^counters)
sleep 10
C2=$(docker exec "$E2" peervpn status --socket /data/peervpn.sock | grep ^counters)
echo "$C1"; echo "$C2"
RX1=$(echo "$C1" | sed 's/.*tun_tx_pkts=\([0-9]*\).*/\1/')
RX2=$(echo "$C2" | sed 's/.*tun_tx_pkts=\([0-9]*\).*/\1/')
echo "edge2 本底（无 flood）tun_tx 速率: $(( (RX2-RX1)/10 )) pps（应接近 0，确认计数口径干净）"
