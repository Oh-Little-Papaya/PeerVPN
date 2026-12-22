#!/usr/bin/env bash
# 在仓库内编译，只在安装系统依赖和复制可执行文件时使用管理员权限。
set -euo pipefail
cd "$(dirname "$0")"
admin=()
if (( EUID != 0 )); then admin=(sudo); fi

if command -v apt-get >/dev/null && command -v dpkg-query >/dev/null; then
    missing=()
    for pkg in g++ cmake make libsodium-dev iproute2 iputils-ping; do
        if [[ $(dpkg-query -W -f='${db:Status-Status}' "$pkg" 2>/dev/null || true) != installed ]]; then
            missing+=("$pkg")
        fi
    done
    if (( ${#missing[@]} )); then
        "${admin[@]}" apt-get update
        "${admin[@]}" apt-get install --no-install-recommends "${missing[@]}"
    fi
fi

cmake -S . -B build
cmake --build build --target peervpn --parallel "${JOBS:-2}"
build/peervpn --help
"${admin[@]}" install -m 0755 build/peervpn /usr/local/bin/peervpn
echo "已安装 /usr/local/bin/peervpn"
