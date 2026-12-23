#!/usr/bin/env bash
# 同机运行两版二进制，测量真实 TUN 的 TCP 接收吞吐。需 Debian bookworm、iperf3 和 Docker。
# 用法：bash docker/bench_throughput.sh /path/to/old/peervpn [每次秒数] [轮数]
set -euo pipefail
before=$(realpath "${1:?specify the baseline binary}")
cd "$(dirname "$0")/.."
duration=${2:-4}
rounds=${3:-3}
[[ -x $before && -x build/peervpn ]]
image=pvpn-throughput-$$
net=$image-net
sn=$image-sn
a=$image-a
b=$image-b
out=$(mktemp)
stop_nodes() { docker rm -f "$sn" "$a" "$b" >/dev/null 2>&1 || true; }
cleanup() {
    stop_nodes
    docker network rm "$net" >/dev/null 2>&1 || true
    docker image rm "$image" >/dev/null 2>&1 || true
    rm -f "$out"
}
trap cleanup EXIT
PVPN_IPERF=1 bash docker/prepare_rootfs.sh
docker build -q -f docker/Dockerfile -t "$image" . >/dev/null
docker network create "$net" >/dev/null

run_node() {
    local node=$1
    shift
    docker create --name "$node" --network "$net" "$@" >/dev/null
    if [[ $version == before ]]; then
        docker cp "$before" "$node:/usr/local/bin/peervpn"
    fi
    docker start "$node" >/dev/null
}

sample() {
    local mode=$1 version=$2 round=$3 ip vip status streams
    local -a opts=()
    if [[ $mode == relay ]]; then opts+=(--relay-only); fi
    if [[ $version == dual ]]; then opts+=(--workers 2); fi
    run_node "$sn" "$image" supernode
    ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$sn")
    for node in "$a" "$b"; do
        run_node "$node" --cap-add NET_ADMIN --device /dev/net/tun "$image" edge \
            --supernode "$ip:9000" "${opts[@]}"
    done
    for ((i = 0; i < 30; ++i)); do
        vip=$(docker exec "$b" peervpn status 2>/dev/null |
              awk -F= '$1=="vip" && $2 ~ /^10[.]/ {print $2}') || vip=
        if [[ -n $vip ]] && docker exec "$a" ping -I pvpn0 -c 1 -W 1 "$vip" >/dev/null; then
            status=$(docker exec "$a" peervpn status)
            if [[ $mode == relay || $status == *path=direct* ]]; then break; fi
        fi
        sleep 1
    done
    if (( i == 30 )); then
        for node in "$sn" "$a" "$b"; do docker logs "$node"; done
        return 1
    fi
    if [[ $version == dual ]]; then grep -qx 'tun_queues=2' <<< "$status"; fi
    docker exec "$a" ip -o link show dev pvpn0
    docker exec -d "$b" iperf3 -s -B "$vip"
    sleep 1
    for streams in 1 16; do
        docker exec "$a" iperf3 -c "$vip" -P "$streams" -O 1 -t "$duration" -J |
            python3 -c '
import json, sys
r = json.load(sys.stdin)
if "error" in r: sys.exit(r["error"])
bps = r["end"]["sum_received"]["bits_per_second"]
if not bps > 0: sys.exit("no traffic")
print(*sys.argv[1:], round(bps / 1e6, 3), r["end"]["sum_sent"]["retransmits"])
' "$mode" "$version" "$round" "$streams" | tee -a "$out"
    done
    status=$(docker exec "$a" peervpn status)
    if [[ $mode == direct ]]; then
        grep -q 'path=direct' <<< "$status"
    else
        docker exec "$sn" peervpn status | grep -E 'relay_pkts=[1-9]'
    fi
    if [[ $version != before ]]; then
        for node in "$a" "$b"; do
            docker exec "$node" peervpn status | grep -E '^(tun_queues|parallel_batches|gso_packets|gro_packets)='
        done
    fi
    stop_nodes
}

echo "route version round streams receiver_Mbps retransmits"
versions=(before default dual)
for ((r = 1; r <= rounds; ++r)); do
    for mode in direct relay; do
        for ((v = 0; v < 3; ++v)); do
            sample "$mode" "${versions[(v+r-1)%3]}" "$r"
        done
    done
done

python3 - "$out" <<'PY'
from collections import defaultdict
from statistics import median
import sys
samples = defaultdict(list)
for line in open(sys.argv[1]):
    mode, version, _, streams, rate, _ = line.split()
    samples[mode, streams, version].append(float(rate))
for mode in ("direct", "relay"):
    for streams in ("1", "16"):
        a, b, c = (median(samples[mode, streams, v]) for v in ("before", "default", "dual"))
        print(f"TCP {mode} {streams} streams Mbps: before={a:.1f} default={b:.1f} ({b/a-1:+.1%}) dual={c:.1f} ({c/a-1:+.1%})")
PY
