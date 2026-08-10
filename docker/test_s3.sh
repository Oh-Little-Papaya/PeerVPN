#!/usr/bin/env bash
# S3 端到端测试：ACL 访问控制（改进 24）。
# 拓扑：net (172.60.0.0/24)：supernode、A、B、C（同一网段，直连互通）。
#   A 配 [acl] allow = ["<B 的 vip> -> *"]（缺省 default deny）；B/C 不配 ACL。
# 验证：B -> A ping 通（规则放行）、A -> B ping 通（B 无 ACL 全放行）；C -> A ping 不通
#       且 A 的日志有 "acl: deny <C vip> -> <A vip>"（身份取解密后外层 src 的绑定 vip，
#       内层源 IP 可伪造不参与判定）；B <-> C ping 通（对照：网络本身无问题）。
# 用法：docker/test_s3.sh   （需先在宿主机 cmake --build build）
set -u
cd "$(dirname "$0")/.."

IMAGE=pvpn-s3
NET=pvpn-s3-net
SN=pvpn-s3-sn
EA=pvpn-s3-a
EB=pvpn-s3-b
EC=pvpn-s3-c
TMPD=""

cleanup() {
    docker rm -f "$SN" "$EA" "$EB" "$EC" >/dev/null 2>&1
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

echo "== create network & supernode =="
docker network create --subnet 172.60.0.0/24 "$NET" >/dev/null || { echo "FAIL: network create"; exit 1; }
docker run -d --name "$SN" --network "$NET" --ip 172.60.0.2 \
    "$IMAGE" supernode --listen 0.0.0.0:9000 --pool 10.0.0.0/24 --data-dir /data >/dev/null || { echo "FAIL: run sn"; exit 1; }
sleep 1

get_vip() {
    docker exec "$1" sh -c "ip -4 -o addr show dev pvpn0 2>/dev/null" | awk '{print $4}' | cut -d/ -f1
}

# B 先启动并拿到 vip——A 的 ACL 规则需要引用它（白名单：只允许 B 访问 A）
docker run -d --name "$EB" --network "$NET" --ip 172.60.0.12 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.60.0.2:9000 --tun pvpn0 --name B --data-dir /data >/dev/null || { echo "FAIL: run B"; exit 1; }

echo "== wait for B virtual IP =="
VIPB=""
for _ in $(seq 1 20); do
    VIPB=$(get_vip "$EB")
    [ -n "$VIPB" ] && break
    sleep 1
done
echo "B vip=$VIPB"
if [ -z "$VIPB" ]; then
    echo "FAIL: B virtual IP not assigned"
    exit 1
fi

echo "== 准备 A 的配置文件（[acl] 白名单：只允许 B；缺省 default deny）=="
# bind-mount 源路径必须对 docker daemon 可见：CI 里脚本在容器内跑、daemon 在宿主，
# /tmp 是容器内路径宿主看不到（详见 test_s1.sh 同位置注释）；workspace 内外同路径。
mkdir -p build/test-tmp
TMPD=$(mktemp -d "$PWD/build/test-tmp/s3.XXXXXX")
cat > "$TMPD/peervpn.conf" <<EOF
supernode = ["172.60.0.2:9000"]
tun = "pvpn0"
data_dir = "/data"
name = "A"

[acl]
allow = ["$VIPB -> *"]
EOF

echo "== run A（带 ACL）与 C（无 ACL）=="
docker run -d --name "$EA" --network "$NET" --ip 172.60.0.11 --cap-add NET_ADMIN --device /dev/net/tun \
    -v "$TMPD/peervpn.conf:/etc/peervpn.conf:ro" \
    "$IMAGE" edge --config /etc/peervpn.conf >/dev/null || { echo "FAIL: run A"; exit 1; }
docker run -d --name "$EC" --network "$NET" --ip 172.60.0.13 --cap-add NET_ADMIN --device /dev/net/tun \
    "$IMAGE" edge --supernode 172.60.0.2:9000 --tun pvpn0 --name C --data-dir /data >/dev/null || { echo "FAIL: run C"; exit 1; }

echo "== wait for A/C virtual IPs =="
VIPA=""; VIPC=""
for _ in $(seq 1 20); do
    VIPA=$(get_vip "$EA")
    VIPC=$(get_vip "$EC")
    [ -n "$VIPA" ] && [ -n "$VIPC" ] && break
    sleep 1
done
echo "A vip=$VIPA  C vip=$VIPC"
if [ -z "$VIPA" ] || [ -z "$VIPC" ]; then
    echo "FAIL: virtual IP not assigned"
    exit 1
fi

echo "== A 侧：ACL 生效日志（1 条 allow 规则，缺省 default deny）=="
if ! docker logs "$EA" 2>&1 | grep -q "acl: 1 allow rule(s), default deny"; then
    echo "FAIL: no acl startup log on A"
    docker logs "$EA" 2>&1 | tail -10
    exit 1
fi
docker logs "$EA" 2>&1 | grep "acl:" | head -1

echo "== B -> A ping 必须通（白名单放行）=="
ok=0
for i in $(seq 1 8); do
    if docker exec "$EB" ping -c 1 -W 2 "$VIPA" >/dev/null 2>&1; then
        ok=1; break
    fi
    echo "  ping attempt $i failed, retrying..."
    sleep 4
done
if [ "$ok" != 1 ]; then
    echo "FAIL: B cannot ping A (should be allowed by acl)"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -30
    echo "--- B logs ---"; docker logs "$EB" 2>&1 | tail -30
    exit 1
fi
docker exec "$EB" ping -c 3 -W 2 "$VIPA" || exit 1

echo "== A -> B ping 必须通（B 无 ACL；ACL 只管入向，A 发出的请求不受限）=="
docker exec "$EA" ping -c 3 -W 2 "$VIPB" || { echo "FAIL: A cannot ping B"; exit 1; }

echo "== B <-> C ping 必须通（对照：两者都无 ACL，网络本身没问题）=="
docker exec "$EB" ping -c 2 -W 2 "$VIPC" || { echo "FAIL: B cannot ping C"; exit 1; }
docker exec "$EC" ping -c 2 -W 2 "$VIPB" || { echo "FAIL: C cannot ping B"; exit 1; }

echo "== C -> A ping 必须失败（不在白名单，default deny）=="
if docker exec "$EC" ping -c 3 -W 2 "$VIPA" >/dev/null 2>&1; then
    echo "FAIL: C reached A despite acl default deny"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -20
    exit 1
fi
echo "ok: C cannot ping A"

echo "== A 侧必须有针对 C 的 ACL 拒绝日志（证明是 ACL 拦截而非连通性问题）=="
deny=0
for _ in $(seq 1 5); do
    if docker logs "$EA" 2>&1 | grep -q "acl: deny $VIPC -> $VIPA"; then
        deny=1; break
    fi
    # 再补几个包触发日志
    docker exec "$EC" ping -c 2 -W 1 "$VIPA" >/dev/null 2>&1
    sleep 1
done
docker logs "$EA" 2>&1 | grep "acl: deny" | head -2
if [ "$deny" != 1 ]; then
    echo "FAIL: no 'acl: deny $VIPC -> $VIPA' log on A"
    echo "--- A logs ---"; docker logs "$EA" 2>&1 | tail -30
    exit 1
fi

echo "S3 TEST PASSED"
exit 0
