#!/usr/bin/env bash
# 获取 libsodium 开发头文件到 third_party/libsodium/include（运行库用系统的 libsodium.so.23）。
# 宿主机只装了 libsodium23（运行库），没有 -dev 头文件；这里用 apt-get download 拉对应版本的
# 头文件（不需 root），CMake 优先从这里取头文件、链接系统 .so.23。
# 用法：bash third_party/fetch_libsodium.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

if [ -f /usr/include/sodium.h ]; then
    echo "/usr/include/sodium.h already exists, nothing to do"
    exit 0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
apt-get download libsodium-dev
dpkg-deb -x libsodium-dev_*.deb x
rm -rf "$ROOT/third_party/libsodium/include"
mkdir -p "$ROOT/third_party/libsodium"
cp -r x/usr/include "$ROOT/third_party/libsodium/include"
echo "headers installed to third_party/libsodium/include"
