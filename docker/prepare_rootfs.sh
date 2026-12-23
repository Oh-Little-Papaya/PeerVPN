#!/usr/bin/env bash
# 把宿主机测试用小工具（ping、ip）及其动态库收集到 docker/rootfs/，供测试镜像离线使用。
# 这样 Dockerfile 无需 apt-get（避免构建时联网，构建秒级完成）。
# 用法：docker/prepare_rootfs.sh
set -euo pipefail
cd "$(dirname "$0")/.."

ROOTFS=docker/rootfs
BINS="ping ip iptables ip6tables"  # ip 供测试脚本查询接口地址；iptables/ip6tables 供 M4/M14 网关与出口容器做 MASQUERADE/NAT66
if [[ ${PVPN_IPERF:-0} == 1 ]]; then BINS+=" iperf3"; fi
LIBONLY="build/peervpn"  # 只收集其动态库（如 libsodium.so.23），二进制由 Dockerfile COPY

rm -rf "$ROOTFS"

# glibc 核心库（libc/libm/ld-linux 等）必须跳过——宿主机 glibc 比镜像旧，
# 覆盖镜像的新 glibc 会导致所有程序崩。这些工具是旧 glibc 链接的，跑在新 glibc 上没问题。
# 注意精确匹配 soname（libm.so / libm-*.so），不能误伤 libmnl 这类 "libm" 开头的第三方库。
SKIP_RE='/(ld-linux[^/]*|lib(c|m|mvec|resolv|pthread|dl|rt|anl|nsl|util))\.so'

for name in $BINS; do
    bin=$(command -v "$name")
    dest="$bin"
    # bookworm 镜像里 /bin、/sbin 是 -> /usr/* 的符号链接，映射到 /usr 下避免 COPY 冲突
    case "$bin" in
        /bin/*)  dest="/usr/bin/${bin#/bin/}" ;;
        /sbin/*) dest="/usr/sbin/${bin#/sbin/}" ;;
    esac
    mkdir -p "$ROOTFS$(dirname "$dest")"
    cp -L "$bin" "$ROOTFS$dest"

    ldd "$bin" | grep -oE '/[^ ]+\.so[^ ]*' | sort -u | grep -vE "$SKIP_RE" | while read -r lib; do
        ldest="$lib"
        # 同理：/lib、/lib64 在镜像里也是符号链接
        case "$lib" in
            /lib64/*) ldest="/usr/lib64/${lib#/lib64/}" ;;
            /lib/*)   ldest="/usr/lib/${lib#/lib/}" ;;
        esac
        mkdir -p "$ROOTFS$(dirname "$ldest")"
        cp -L "$lib" "$ROOTFS$ldest"
    done
done

# peervpn 自身链接的非 glibc 库（libsodium 等）也要进镜像
for bin in $LIBONLY; do
    ldd "$bin" | grep -oE '/[^ ]+\.so[^ ]*' | sort -u | grep -vE "$SKIP_RE" | while read -r lib; do
        ldest="$lib"
        case "$lib" in
            /lib64/*) ldest="/usr/lib64/${lib#/lib64/}" ;;
            /lib/*)   ldest="/usr/lib/${lib#/lib/}" ;;
        esac
        mkdir -p "$ROOTFS$(dirname "$ldest")"
        cp -L "$lib" "$ROOTFS$ldest"
    done
done

# iptables 的 match/target 扩展（libxt_*.so）是 dlopen 加载的，ldd 看不到，整个目录复制
if command -v iptables >/dev/null 2>&1; then
    xt=$(find /usr/lib/x86_64-linux-gnu/xtables -maxdepth 0 -type d 2>/dev/null)
    if [ -n "$xt" ]; then
        mkdir -p "$ROOTFS/usr/lib/x86_64-linux-gnu/xtables"
        cp -L "$xt"/*.so "$ROOTFS/usr/lib/x86_64-linux-gnu/xtables/"
    fi
fi

echo "rootfs prepared: $(find "$ROOTFS" -type f | wc -l) files"
