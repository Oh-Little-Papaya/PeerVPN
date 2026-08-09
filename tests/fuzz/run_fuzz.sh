#!/usr/bin/env bash
# fuzz 入口（批次 7 项 12）：构建 sanitizer 版 fuzz 目标并逐个跑变异循环。
# 用法：
#   tests/fuzz/run_fuzz.sh                  # 全部目标，每个 60s
#   tests/fuzz/run_fuzz.sh --seconds 10     # 每个 10s（冒烟）
#   tests/fuzz/run_fuzz.sh tlv acl          # 只跑指定目标
#   tests/fuzz/run_fuzz.sh --replay <file>  # 回放崩溃输入（自动判断属于哪个目标需手动指定：
#                                           #   ./build-fuzz/fuzz_tlv <file>）
# 崩溃输入保存在 build-fuzz/fuzz-crashes/crash-<目标>.bin，用对应目标可执行文件回放复现。
set -uo pipefail
cd "$(dirname "$0")/../.."

SECONDS_PER=60
TARGETS=()
ALL="tlv handshake route ctrl acl config"

while [ $# -gt 0 ]; do
    case "$1" in
        --seconds)
            shift
            [ $# -gt 0 ] || { echo "FAIL: --seconds 需要参数"; exit 2; }
            SECONDS_PER=$1; shift ;;
        -h|--help)
            sed -n '2,12p' "$0"
            exit 0 ;;
        *)
            TARGETS+=("$1"); shift ;;
    esac
done
[ ${#TARGETS[@]} -eq 0 ] && TARGETS=($ALL)
for t in "${TARGETS[@]}"; do
    ok=0
    for v in $ALL; do [ "$t" = "$v" ] && ok=1; done
    [ "$ok" = 1 ] || { echo "FAIL: unknown fuzz target '$t'（可选：$ALL）"; exit 2; }
done

BUILD=build-fuzz
if [ ! -x "$BUILD/fuzz_tlv" ]; then
    echo "== build (cmake -B $BUILD -DPVPN_FUZZ=ON) =="
    cmake -B "$BUILD" -DPVPN_FUZZ=ON >/dev/null || { echo "FAIL: cmake"; exit 1; }
fi
cmake --build "$BUILD" -j"$(nproc)" || { echo "FAIL: build"; exit 1; }

export FUZZ_CRASH_DIR="$BUILD/fuzz-crashes"
mkdir -p "$FUZZ_CRASH_DIR"
# 清掉上一轮的空残留（崩溃文件非空才有意义，但干净跑完文件里也有最后一个无害输入，
# 是否崩溃以退出码为准，不以文件存在为准）
rm -f "$FUZZ_CRASH_DIR"/crash-*.bin

FAILED=0
for t in "${TARGETS[@]}"; do
    echo "----- [fuzz-$t] running (${SECONDS_PER}s) -----"
    # 退出码非 0 = sanitizer 报错/挂死兜底闹钟，崩溃输入在 crash 文件里
    if "./$BUILD/fuzz_$t" --fuzz "$SECONDS_PER"; then
        echo "[fuzz-$t] PASS"
    else
        rc=$?
        echo "[fuzz-$t] FAIL (exit=$rc)，崩溃输入：$FUZZ_CRASH_DIR/crash-$t.bin"
        echo "    复现：./$BUILD/fuzz_$t $FUZZ_CRASH_DIR/crash-$t.bin"
        FAILED=1
    fi
done

if [ "$FAILED" -gt 0 ]; then
    exit 1
fi
echo "ALL FUZZ TARGETS PASSED"
