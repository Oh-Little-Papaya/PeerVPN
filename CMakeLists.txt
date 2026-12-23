cmake_minimum_required(VERSION 3.16)
project(peervpn CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_compile_options(-Wall -Wextra)

# 未指定编译模式时，默认优化数据路径。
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

# 各二进制共享同一个核心库，协议、加密和事件循环只编译一次。
find_package(Threads REQUIRED)
add_library(peervpn_core STATIC
    src/acl.cpp src/batch.cpp src/binding.cpp src/config.cpp src/configfile.cpp
    src/crypto.cpp src/network_rules.cpp src/peer.cpp src/proto.cpp src/routing.cpp
    src/status.cpp src/supernode.cpp src/transport.cpp src/tun.cpp
    src/edge.cpp src/edge_data.cpp src/edge_discovery.cpp src/edge_gateway.cpp
    src/edge_probes.cpp src/edge_punch.cpp src/edge_routing.cpp
    src/edge_session.cpp src/edge_status.cpp
)
target_include_directories(peervpn_core PUBLIC ${SODIUM_INCLUDE_DIR})
target_link_libraries(peervpn_core PUBLIC ${SODIUM_LIBRARY} Threads::Threads)

add_executable(peervpn src/main.cpp)
target_link_libraries(peervpn PRIVATE peervpn_core)
install(TARGETS peervpn RUNTIME DESTINATION bin)

include(CTest)
if(BUILD_TESTING)
    foreach(name IN ITEMS acl batch binding config crypto ctrlsec edge ip_packet network_rules peer proto routing transport tunnel)
        add_executable(test_${name} tests/test_${name}.cpp)
        target_link_libraries(test_${name} PRIVATE peervpn_core)
        # Release 构建也要执行测试中的 assert。
        target_compile_options(test_${name} PRIVATE -UNDEBUG)
        add_test(NAME ${name} COMMAND test_${name})
    endforeach()
    set_tests_properties(tunnel PROPERTIES TIMEOUT 45)
    foreach(role IN ITEMS init edge supernode status)
        add_test(NAME help_${role} COMMAND peervpn ${role} --help)
    endforeach()
endif()

foreach(name IN ITEMS batch data mmsg tables)
    add_executable(bench_${name} tests/bench_${name}.cpp)
    target_link_libraries(bench_${name} PRIVATE peervpn_core)
endforeach()

# 单独编译受 sanitizer 检查的源文件，避免把运行时依赖引入生产二进制。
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
