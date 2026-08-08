// 绑定表持久化 + 地址分配策略单元测试（改进 13，覆盖 src/binding.cpp）
#include <cassert>
#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <string>
#include <unistd.h>

#include "../src/binding.h"

using namespace pvpn;

static NodeId make_id(uint8_t b) {
    NodeId id{};
    for (auto& x : id) x = b;
    return id;
}

// 小地址池：10.0.0.0/29（可用 .1-.6，.1 是 supernode 自身）
static constexpr uint32_t kBase = 0x0a000000;
static constexpr uint32_t kLast = 0x0a000006;
static constexpr uint32_t kSelf = 0x0a000001;

static std::string make_tmpdir() {
    char tmpl[] = "/tmp/pvpn-test-binding-XXXXXX";
    const char* dir = mkdtemp(tmpl);
    assert(dir != nullptr);
    return dir;
}

// 保存 -> 加载回环；不存在/畸形行的处理
static void test_save_load_roundtrip() {
    std::string dir = make_tmpdir();
    std::string path = dir + "/bindings";

    std::map<NodeId, uint32_t> b;
    // 文件不存在：load 返回 false 且不是错误
    assert(!bindings_load(path, b));
    assert(b.empty());

    b[make_id(0x11)] = kBase + 2;
    b[make_id(0x22)] = kBase + 3;
    bindings_save(path, b);
    // 原子重写：临时文件不应残留
    assert(access((path + ".tmp").c_str(), F_OK) != 0);

    std::map<NodeId, uint32_t> loaded;
    assert(bindings_load(path, loaded));
    assert(loaded == b);

    // 重复加载不覆盖已有键（模拟启动时内存已有绑定）
    std::map<NodeId, uint32_t> again{{make_id(0x11), kBase + 5}};
    assert(bindings_load(path, again));
    assert(again[make_id(0x11)] == kBase + 5);  // 已存在键保留
    assert(again[make_id(0x22)] == kBase + 3);

    // 畸形行跳过，合法行照常加载
    {
        std::ofstream out(path, std::ios::trunc);
        out << "garbage line without space-but-hex?\n";
        out << "zzzz nothex 10.0.0.4\n";
        out << node_id_hex(make_id(0x33)) << " 999.1.1.1\n";   // 非法 IP
        out << node_id_hex(make_id(0x44)) << " 10.0.0.4\n";    // 合法
    }
    std::map<NodeId, uint32_t> mixed;
    assert(bindings_load(path, mixed));
    assert(mixed.size() == 1);
    assert(mixed[make_id(0x44)] == kBase + 4);
}

// 分配策略：顺序分配、WANT_IP、冲突处理、池满
static void test_allocate() {
    std::map<NodeId, uint32_t> b;
    bool changed = false;

    // 顺序分配跳过 self_vip
    assert(allocate_vip(b, kBase, kLast, kSelf, make_id(0x01), std::nullopt, changed) == kBase + 2);
    assert(changed);
    assert(allocate_vip(b, kBase, kLast, kSelf, make_id(0x02), std::nullopt, changed) == kBase + 3);

    // 已有绑定是权威：同节点带冲突 WANT_IP 重注册，仍返回原绑定（改进 13：持久化绑定为准）
    assert(allocate_vip(b, kBase, kLast, kSelf, make_id(0x01), kBase + 6, changed) == kBase + 2);
    assert(!changed);  // 绑定未变，无需持久化

    // WANT_IP 在池内且空闲 => 满足（edge 重启续用旧 IP）
    assert(allocate_vip(b, kBase, kLast, kSelf, make_id(0x03), kBase + 5, changed) == kBase + 5);

    // WANT_IP 已被别人绑定 => 不顺延该地址，顺序扫描下一个空闲
    assert(allocate_vip(b, kBase, kLast, kSelf, make_id(0x04), kBase + 5, changed) == kBase + 4);

    // WANT_IP 不在本池（多 SN：经其他 SN 分配）=> 只记录不分配
    uint32_t foreign = 0x0a000180;  // 10.0.1.128
    assert(allocate_vip(b, kBase, kLast, kSelf, make_id(0x05), foreign, changed) == foreign);
    assert(changed);
    // 已记录池外绑定的节点再带新的池外 WANT_IP => 纠偏更新记录
    uint32_t foreign2 = 0x0a000181;
    assert(allocate_vip(b, kBase, kLast, kSelf, make_id(0x05), foreign2, changed) == foreign2);
    assert(changed);
    assert(b[make_id(0x05)] == foreign2);

    // 池内最后一个空闲地址 .6
    assert(allocate_vip(b, kBase, kLast, kSelf, make_id(0x06), std::nullopt, changed) == kBase + 6);
    // 池满（.2-.6 已分完；池外绑定不占池地址）抛异常
    bool threw = false;
    try {
        allocate_vip(b, kBase, kLast, kSelf, make_id(0x07), std::nullopt, changed);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    assert(threw);
}

// 持久化绑定参与分配：加载后新节点拿不到已被绑定的 IP（改进 13 重启语义）
static void test_persisted_binding_blocks_reuse() {
    std::string dir = make_tmpdir();
    std::string path = dir + "/bindings";

    std::map<NodeId, uint32_t> b;
    bool changed = false;
    uint32_t vip_a = allocate_vip(b, kBase, kLast, kSelf, make_id(0x0a), std::nullopt, changed);
    bindings_save(path, b);

    // 模拟 supernode 重启：内存清空，只从文件恢复
    std::map<NodeId, uint32_t> b2;
    assert(bindings_load(path, b2));
    uint32_t vip_b = allocate_vip(b2, kBase, kLast, kSelf, make_id(0x0b), std::nullopt, changed);
    assert(vip_b != vip_a);          // 新节点拿不到已绑定的 IP
    assert(vip_b == kBase + 3);
    // 老节点带 WANT_IP 回来，持久化绑定让它拿回同一 IP
    assert(allocate_vip(b2, kBase, kLast, kSelf, make_id(0x0a), vip_a, changed) == vip_a);
}

int main() {
    test_save_load_roundtrip();
    test_allocate();
    test_persisted_binding_blocks_reuse();
    std::printf("all binding tests passed\n");
    return 0;
}
