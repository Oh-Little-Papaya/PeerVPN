#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <string>
#include <unistd.h>

#include "../src/binding.h"

using namespace pvpn;

static NodeId make_id(uint8_t b) {
    NodeId id{};
    id.fill(b);
    return id;
}

// 10.0.0.0/29，可用 .1-.6，.1 由 supernode 保留。
static constexpr uint32_t kBase = 0x0a000000;
static constexpr uint32_t kLast = kBase + 6;
static constexpr uint32_t kSelf = kBase + 1;
static constexpr uint32_t kForeign = kBase + 0x180;

static void expect_full(BindingTable& table) {
    auto size = table.size();
    bool changed = true;
    try {
        table.allocate(make_id(0xff), std::nullopt, changed);
        assert(false && "expected pool exhaustion");
    } catch (const std::runtime_error& e) {
        assert(std::string(e.what()) == "address pool exhausted");
    }
    assert(!changed && table.size() == size);
}

static void test_allocate() {
    BindingTable b(kBase, kLast, kSelf);
    bool changed = false;
    assert(b.allocate(make_id(1), std::nullopt, changed) == kBase + 2 && changed);
    assert(b.allocate(make_id(2), kSelf, changed) == kBase + 3 && changed);

    // 池内冲突时老节点保留原绑定，新节点取最小空闲地址。
    assert(b.allocate(make_id(1), kLast, changed) == kBase + 2 && !changed);
    assert(b.allocate(make_id(3), kBase + 5, changed) == kBase + 5 && changed);
    assert(b.allocate(make_id(4), kBase + 5, changed) == kBase + 4 && changed);

    // 多 SN 允许更新外部分配的地址，池外地址不挤占本池容量。
    assert(b.allocate(make_id(5), kForeign, changed) == kForeign && changed);
    assert(b.allocate(make_id(5), kForeign + 1, changed) == kForeign + 1 && changed);
    assert(b.allocate(make_id(5), kLast, changed) == kForeign + 1 && !changed);
    assert(b.allocate(make_id(6), std::nullopt, changed) == kLast && changed);
    expect_full(b);

    // 满池后两个节点先后迁出。最早的空洞优先，重复更新不应再次释放。
    assert(b.allocate(make_id(4), kForeign, changed) == kForeign && changed);
    assert(b.allocate(make_id(1), kForeign + 2, changed) == kForeign + 2 && changed);
    assert(b.allocate(make_id(1), kForeign + 2, changed) == kForeign + 2 && !changed);
    assert(b.allocate(make_id(7), std::nullopt, changed) == kBase + 2);
    assert(b.allocate(make_id(8), std::nullopt, changed) == kBase + 4);
    expect_full(b);
}

static void test_save_load_roundtrip(const std::string& path) {
    BindingTable b(kBase, kLast, kSelf);
    bool changed = false;
    assert(!b.load(path) && b.size() == 0);
    assert(b.allocate(make_id(0x22), kBase + 3, changed) == kBase + 3);
    assert(b.allocate(make_id(0x11), kBase + 2, changed) == kBase + 2);
    b.save(path);
    assert(access((path + ".tmp").c_str(), F_OK) != 0);
    {
        std::ifstream in(path);
        std::string line;
        assert(std::getline(in, line) && line == node_id_hex(make_id(0x11)) + " 10.0.0.2");
        assert(std::getline(in, line) && line == node_id_hex(make_id(0x22)) + " 10.0.0.3");
        assert(!std::getline(in, line));
    }

    BindingTable loaded(kBase, kLast, kSelf);
    assert(loaded.load(path) && loaded.size() == 2);
    assert(loaded.allocate(make_id(0x33), std::nullopt, changed) == kBase + 4);
    assert(loaded.allocate(make_id(0x11), kBase + 5, changed) == kBase + 2 && !changed);

    // 追加加载时现有记录优先，跳过的行不能产生占用。
    BindingTable again(kBase, kLast, kSelf);
    assert(again.allocate(make_id(0x11), kBase + 5, changed) == kBase + 5);
    assert(again.load(path) && again.load(path) && again.size() == 2);
    assert(again.allocate(make_id(0x11), std::nullopt, changed) == kBase + 5 && !changed);
    assert(again.allocate(make_id(0x22), std::nullopt, changed) == kBase + 3 && !changed);
    assert(again.allocate(make_id(0x33), std::nullopt, changed) == kBase + 2);
}

static void test_duplicate_vips(const std::string& path) {
    {
        std::ofstream out(path);
        out << "garbage\nzzzz nothex 10.0.0.4\n";
        out << node_id_hex(make_id(9)) << " 999.1.1.1\n";
        out << node_id_hex(make_id(1)) << " 10.0.0.2\n";
        out << node_id_hex(make_id(2)) << " 10.0.0.2\n";
        out << node_id_hex(make_id(2)) << " 10.0.0.3\n";
    }
    BindingTable b(kBase, kLast, kSelf);
    assert(b.load(path) && b.load(path) && b.size() == 2);
    bool changed = false;
    // 只有重复地址的最后一个占用者迁出，地址才能被重新分配。
    assert(b.allocate(make_id(1), kForeign, changed) == kForeign);
    assert(b.allocate(make_id(3), kBase + 2, changed) == kBase + 3);
    assert(b.allocate(make_id(2), kForeign, changed) == kForeign);
    assert(b.allocate(make_id(4), std::nullopt, changed) == kBase + 2);
}

static void test_boundaries() {
    bool changed = false;
    BindingTable tiny(kBase, kBase + 2, kSelf);  // /30 只剩一个可分配地址
    assert(tiny.allocate(make_id(1), kSelf, changed) == kBase + 2);
    expect_full(tiny);
    assert(tiny.allocate(make_id(2), kBase, changed) == kBase);  // 按原规则记为池外
    assert(tiny.allocate(make_id(3), kBase + 3, changed) == kBase + 3);
    expect_full(tiny);

    // 上界可达 UINT32_MAX，游标不得回绕。保留地址也可以不在首位。
    BindingTable high(UINT32_MAX - 3, UINT32_MAX, UINT32_MAX - 1);
    assert(high.allocate(make_id(1), std::nullopt, changed) == UINT32_MAX - 2);
    assert(high.allocate(make_id(2), std::nullopt, changed) == UINT32_MAX);
    expect_full(high);
    assert(high.allocate(make_id(2), kForeign, changed) == kForeign);
    assert(high.allocate(make_id(3), std::nullopt, changed) == UINT32_MAX);
    expect_full(high);

    BindingTable sparse(0, UINT32_MAX, 1);
    assert(sparse.allocate(make_id(1), UINT32_MAX, changed) == UINT32_MAX);
    assert(sparse.allocate(make_id(2), std::nullopt, changed) == 2);
}

int main() {
    char dir[] = "/tmp/pvpn-test-binding-XXXXXX";
    assert(mkdtemp(dir));
    std::string path = std::string(dir) + "/bindings";
    test_allocate();
    test_save_load_roundtrip(path);
    test_duplicate_vips(path);
    test_boundaries();
    assert(unlink(path.c_str()) == 0);
    assert(rmdir(dir) == 0);
    std::puts("all binding tests passed");
}
