#!/usr/bin/env bash
# README 快速上手。镜像与 install.sh 使用同一个 build/peervpn。
set -euo pipefail
cd "$(dirname "$0")/.."

image=pvpn-quickstart
net=pvpn-quickstart-$$
sn=$net-sn
a=$net-a
b=$net-b

cleanup() {
    docker rm -f "$sn" "$a" "$b" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
}

bash docker/prepare_rootfs.sh
docker build -q -f docker/Dockerfile -t "$image" . >/dev/null
docker network create "$net" >/dev/null
trap cleanup EXIT

docker run -d --name "$sn" --network "$net" -w /tmp --entrypoint sleep "$image" infinity >/dev/null
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$sn")
docker exec "$sn" peervpn init "$ip"
docker exec -d "$sn" peervpn supernode --config peervpn.conf

# 只传配置，各容器在自己的默认目录生成身份。配置不落盘到宿主机。
for edge in "$a" "$b"; do
    options=()
    if [[ $edge == "$a" ]]; then options=(--workers 2); fi
    docker create --name "$edge" --network "$net" --cap-add NET_ADMIN --device /dev/net/tun \
        -w /tmp "$image" edge --config peervpn.conf "${options[@]}" >/dev/null
    docker cp "$sn:/tmp/peervpn.conf" - | docker cp - "$edge:/tmp/"
    docker start "$edge" >/dev/null
done

get_vip() {
    docker exec "$1" peervpn status 2>/dev/null |
        awk -F= '$1 == "vip" && $2 ~ /^10[.]0[.]0[.][0-9]+$/ { print $2 }'
}

# 等待注册、发现对端和首次握手，指定 TUN 接口避免误走容器网桥。
for ((i = 0; i < 30; i++)); do
    va=$(get_vip "$a") || va=
    vb=$(get_vip "$b") || vb=
    if [[ -n $va && -n $vb && $va != "$vb" ]] &&
       docker exec "$a" ping -I pvpn0 -c 1 -W 1 "$vb" &&
       docker exec "$b" ping -I pvpn0 -c 1 -W 1 "$va"; then
        docker exec "$a" peervpn status | grep -x 'tun_queues=2'
        docker exec "$b" peervpn status | grep -x 'tun_queues=1'
        # 外层预留 110 字节。1390 字节内层 IPv4 包在 DF 下也能通过。
        for edge in "$a" "$b"; do
            docker exec "$edge" ip link show dev pvpn0 | grep -E 'mtu 1390( |$)'
        done
        docker exec "$a" ping -I pvpn0 -M do -s 1362 -c 3 -W 2 "$vb"
        echo "QUICKSTART PASSED ($va, $vb)"
        exit 0
    fi
    sleep 1
done
echo "FAIL: 排查注册和双向 ping ($va, $vb)"
for node in "$sn" "$a" "$b"; do docker exec "$node" peervpn status || true; done
exit 1
