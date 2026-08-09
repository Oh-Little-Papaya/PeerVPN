cmake_minimum_required(VERSION 3.16)
project(peervpn CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra)

# 批次 8 项 13：未指定 CMAKE_BUILD_TYPE 时默认 -O2。数据面热点（edge/proto 的逐包处理）
# 全在本仓库代码，-O0 下用户态逐包开销被放大数倍（e2e 基准：overlay 吞吐约 2x 差距）。
# 不直接默认 Release：其附带 -DNDEBUG 会让单测的 assert 全部失效。
if(NOT CMAKE_BUILD_TYPE)
    add_compile_options(-O2)
endif()

# libsodium：头文件优先取 third_party/libsodium（由 third_party/fetch_libsodium.sh 拉取），
# 其次系统路径；链接系统运行库 libsodium.so.23。
find_path(SODIUM_INCLUDE_DIR sodium.h
    HINTS ${CMAKE_SOURCE_DIR}/third_party/libsodium/include
    PATHS /usr/include /usr/local/include)
find_library(SODIUM_LIBRARY
    NAMES libsodium.so.23 sodium
    PATHS /lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu /usr/local/lib)
if(NOT SODIUM_INCLUDE_DIR OR NOT SODIUM_LIBRARY)
    message(FATAL_ERROR
        "libsodium not found; run 'bash third_party/fetch_libsodium.sh' (headers) "
        "or install libsodium-dev")
endif()
message(STATUS "libsodium: include=${SODIUM_INCLUDE_DIR} lib=${SODIUM_LIBRARY}")

add_executable(peervpn
    src/main.cpp
    src/config.cpp
    src/configfile.cpp
    src/acl.cpp
    src/status.cpp
    src/tun.cpp
    src/transport.cpp
    src/proto.cpp
    src/crypto.cpp
    src/supernode.cpp
    src/edge.cpp
    src/peer.cpp
    src/routing.cpp
    src/binding.cpp
)
target_include_directories(peervpn PRIVATE ${SODIUM_INCLUDE_DIR})
target_link_libraries(peervpn PRIVATE ${SODIUM_LIBRARY})

add_executable(test_proto
    tests/test_proto.cpp
    src/proto.cpp
)

add_executable(test_crypto
    tests/test_crypto.cpp
    src/crypto.cpp
    src/proto.cpp
)
target_include_directories(test_crypto PRIVATE ${SODIUM_INCLUDE_DIR})
target_link_libraries(test_crypto PRIVATE ${SODIUM_LIBRARY})

add_executable(test_routing
    tests/test_routing.cpp
    src/routing.cpp
    src/crypto.cpp
    src/proto.cpp
)
target_include_directories(test_routing PRIVATE ${SODIUM_INCLUDE_DIR})
target_link_libraries(test_routing PRIVATE ${SODIUM_LIBRARY})

add_executable(test_ctrlsec
    tests/test_ctrlsec.cpp
    src/crypto.cpp
    src/proto.cpp
    src/peer.cpp
    src/transport.cpp
)
target_include_directories(test_ctrlsec PRIVATE ${SODIUM_INCLUDE_DIR})
target_link_libraries(test_ctrlsec PRIVATE ${SODIUM_LIBRARY})

add_executable(test_peer
    tests/test_peer.cpp
    src/peer.cpp
    src/proto.cpp
    src/transport.cpp
)
target_include_directories(test_peer PRIVATE ${SODIUM_INCLUDE_DIR})

add_executable(test_edge
    tests/test_edge.cpp
    src/peer.cpp
    src/routing.cpp
    src/proto.cpp
    src/transport.cpp
)
target_include_directories(test_edge PRIVATE ${SODIUM_INCLUDE_DIR})

add_executable(test_binding
    tests/test_binding.cpp
    src/binding.cpp
    src/proto.cpp
)
target_include_directories(test_binding PRIVATE ${SODIUM_INCLUDE_DIR})

# 改进 19：配置文件解析器 + --config 集成（log.h 仅头文件，无需额外源文件）
add_executable(test_config
    tests/test_config.cpp
    src/config.cpp
    src/configfile.cpp
    src/acl.cpp
)
target_include_directories(test_config PRIVATE ${SODIUM_INCLUDE_DIR})

# 改进 24：ACL 规则解析与匹配
add_executable(test_acl
    tests/test_acl.cpp
    src/acl.cpp
)

enable_testing()
add_test(NAME proto COMMAND test_proto)
add_test(NAME crypto COMMAND test_crypto)
add_test(NAME routing COMMAND test_routing)
add_test(NAME ctrlsec COMMAND test_ctrlsec)
add_test(NAME peer COMMAND test_peer)
add_test(NAME binding COMMAND test_binding)
add_test(NAME edge COMMAND test_edge)
add_test(NAME config COMMAND test_config)
add_test(NAME acl COMMAND test_acl)

# 改进 15 基准：批量收发 vs 逐包收发吞吐对比（不接入 ctest，手动运行）
add_executable(bench_mmsg
    tests/bench_mmsg.cpp
    src/transport.cpp
)

# 批次 8 项 13 基准：DATA 数据面逐包开销拆解（加解密/分配/拷贝，不接入 ctest，手动运行）
add_executable(bench_data
    tests/bench_data.cpp
    src/crypto.cpp
    src/proto.cpp
    src/transport.cpp
)
target_include_directories(bench_data PRIVATE ${SODIUM_INCLUDE_DIR})
target_link_libraries(bench_data PRIVATE ${SODIUM_LIBRARY})

# 批次 7 项 12：fuzz 目标（默认 OFF，不进默认构建——sanitizer 编译选项只作用于这些目标）。
# 构建：cmake -B build-fuzz -DPVPN_FUZZ=ON && cmake --build build-fuzz
# 运行：tests/fuzz/run_fuzz.sh [--seconds N]（AFL 风格驱动，见 tests/fuzz/fuzz_common.h）
option(PVPN_FUZZ "build fuzz targets (ASan/UBSan + AFL-style drivers)" OFF)
if(PVPN_FUZZ)
    set(FUZZ_SAN -fsanitize=address,undefined -fno-sanitize-recover=all)
    function(add_fuzz_target name)
        add_executable(${name} ${ARGN})
        target_compile_options(${name} PRIVATE ${FUZZ_SAN} -g)
        target_link_options(${name} PRIVATE ${FUZZ_SAN})
        target_include_directories(${name} PRIVATE ${SODIUM_INCLUDE_DIR} src tests/fuzz)
    endfunction()

    add_fuzz_target(fuzz_tlv tests/fuzz/fuzz_tlv.cpp src/proto.cpp)

    add_fuzz_target(fuzz_handshake tests/fuzz/fuzz_handshake.cpp src/crypto.cpp src/proto.cpp)
    target_link_libraries(fuzz_handshake PRIVATE ${SODIUM_LIBRARY})

    add_fuzz_target(fuzz_route
        tests/fuzz/fuzz_route.cpp src/crypto.cpp src/proto.cpp src/routing.cpp)
    target_link_libraries(fuzz_route PRIVATE ${SODIUM_LIBRARY})

    add_fuzz_target(fuzz_ctrl tests/fuzz/fuzz_ctrl.cpp src/crypto.cpp src/proto.cpp)
    target_link_libraries(fuzz_ctrl PRIVATE ${SODIUM_LIBRARY})

    add_fuzz_target(fuzz_acl tests/fuzz/fuzz_acl.cpp src/acl.cpp)

    add_fuzz_target(fuzz_config tests/fuzz/fuzz_config.cpp src/configfile.cpp src/acl.cpp)
endif()
