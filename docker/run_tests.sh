#!/usr/bin/env bash
# PeerVPN 统一回归测试入口。
# 默认全流程：干净构建（cmake + make，-Wall -Wextra）-> ctest 单元测试 -> 全部 docker 场景。
# 用法：
#   docker/run_tests.sh                 # 全流程
#   docker/run_tests.sh --fast          # 跳过干净重建，用现有 build/
#   docker/run_tests.sh m5 m6           # 只跑指定 docker 场景（可多个）
#   docker/run_tests.sh --only m4,m5    # 同上（逗号分隔）
#   docker/run_tests.sh --list          # 列出所有测试名
#   docker/run_tests.sh unit            # 只跑构建 + ctest
# 每个场景完整输出存 build/test-logs/<name>.log；失败时打印末尾日志；exit code 反映整体成败。
set -u
cd "$(dirname "$0")/.."

# 直接从脚本名发现测试，新场景不需要再手动登记。
SCENARIOS=()
for file in docker/test_*.sh; do
    [[ -f $file ]] || { echo "FAIL: no Docker tests found"; exit 1; }
    name=${file#docker/test_}
    SCENARIOS+=("${name%.sh}")
done
ALL=(unit "${SCENARIOS[@]}")
FAST=0
ONLY=()

while [ $# -gt 0 ]; do
    case "$1" in
        --fast)
            FAST=1; shift ;;
        --only)
            shift
            [ $# -gt 0 ] || { echo "FAIL: --only 需要参数"; exit 2; }
            # shellcheck disable=SC2206
            ONLY+=($(echo "$1" | tr ',' ' ')); shift ;;
        --list)
            echo "可用测试："
            echo "  unit          构建 + 全量 ctest"
            for t in "${SCENARIOS[@]}"; do
                printf "  %-13s docker/test_%s.sh\n" "$t" "$t"
            done
            exit 0 ;;
        -h|--help)
            sed -n '2,13p' "$0"
            exit 0 ;;
        *)
            ONLY+=("$1"); shift ;;
    esac
done

# 校验测试名
for t in ${ONLY[@]+"${ONLY[@]}"}; do
    ok=0
    for v in "${ALL[@]}"; do [ "$t" = "$v" ] && ok=1; done
    [ "$ok" = 1 ] || { echo "FAIL: unknown test '$t'（--list 查看可用测试）"; exit 2; }
done

should_run() {  # $1=测试名
    [ ${#ONLY[@]} -eq 0 ] && return 0
    for t in "${ONLY[@]}"; do [ "$t" = "$1" ] && return 0; done
    return 1
}

# 清理可能残留的测试容器/网络（各场景脚本自身也有 cleanup trap，这里再兜底）
echo "== sweep leftover test containers/networks =="
docker ps -a --format '{{.Names}}' | grep '^pvpn-' | xargs -r docker rm -f >/dev/null 2>&1
docker network ls --format '{{.Name}}' | grep '^pvpn-' | xargs -r docker network rm >/dev/null 2>&1

LOGDIR=build/test-logs
mkdir -p "$LOGDIR"

TOTAL=0
PASSED=0
FAILED=0
NAMES=()
STATUS=()
DURS=()

run_one() {  # $1=名字 $2...=命令
    local name=$1; shift
    TOTAL=$((TOTAL + 1))
    local start dur
    start=$(date +%s)
    echo "----- [$name] running -----"
    mkdir -p "$LOGDIR"  # unit 的干净重建会清空 build/，每次确保目录存在
    if "$@" > "$LOGDIR/$name.log" 2>&1; then
        dur=$(( $(date +%s) - start ))
        echo "[$name] PASS (${dur}s)"
        PASSED=$((PASSED + 1))
        STATUS+=("PASS")
    else
        dur=$(( $(date +%s) - start ))
        echo "[$name] FAIL (${dur}s)，日志末尾："
        tail -25 "$LOGDIR/$name.log" | sed 's/^/    /'
        echo "    （完整日志：$LOGDIR/$name.log）"
        FAILED=$((FAILED + 1))
        STATUS+=("FAIL")
    fi
    NAMES+=("$name")
    DURS+=("$dur")
}

if should_run unit; then
    if [ "$FAST" = 1 ]; then
        [ -x build/peervpn ] || { echo "FAIL: --fast 但 build/peervpn 不存在"; exit 1; }
        run_one unit bash -c 'cmake --build build && ctest --test-dir build --output-on-failure'
    else
        # 干净重建：清空 build/ 但保留 test-logs（日志目录在 build/ 下）
        run_one unit bash -c 'mkdir -p build && find build -mindepth 1 -maxdepth 1 ! -name test-logs -exec rm -rf {} + && cmake -B build && cmake --build build && ctest --test-dir build --output-on-failure'
    fi
elif [ ! -x build/peervpn ]; then
    # 不跑 unit 也要保证二进制存在
    echo "== build (scenarios need build/peervpn) =="
    cmake -B build >/dev/null && cmake --build build >/dev/null || { echo "FAIL: build"; exit 1; }
fi

for s in "${SCENARIOS[@]}"; do
    if should_run "$s"; then
        run_one "$s" bash "docker/test_$s.sh"
    fi
done

echo
echo "==================== 汇总 ===================="
printf "%-14s %-6s %s\n" "测试" "结果" "耗时"
for i in "${!NAMES[@]}"; do
    printf "%-14s %-6s %ss\n" "${NAMES[$i]}" "${STATUS[$i]}" "${DURS[$i]}"
done
echo "----------------------------------------------"
echo "总计: $TOTAL  通过: $PASSED  失败: $FAILED"
if [ "$FAILED" -gt 0 ]; then
    exit 1
fi
echo "ALL TESTS PASSED"
exit 0
