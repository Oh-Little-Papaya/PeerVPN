cmake_minimum_required(VERSION 3.16)
project(peervpn CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra)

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
