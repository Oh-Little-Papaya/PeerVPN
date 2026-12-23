#pragma once

// 协议编解码：统一外层头部 + TLV payload。
//
// 外层头部（34B，明文）：
//   1B type | 16B dst node_id | 16B src node_id | 1B ttl
// 控制消息发往 supernode 时 dst 可为全零。
//
// TLV：1B tag | 2B length(网络序) | value
//
// 消息类型：REGISTER / REGISTER_ACK / DATA / HANDSHAKE_INIT / HANDSHAKE_RESP。
// M2 起 DATA 的 payload 为加密格式（见 crypto.h），握手消息为定长二进制（见 crypto.h）。

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace pvpn {

using NodeId = std::array<uint8_t, 16>;

// 密钥类型（协议级定长字段）
using Ed25519Pk = std::array<uint8_t, 32>;
using Ed25519Sk = std::array<uint8_t, 64>;
using X25519Pk = std::array<uint8_t, 32>;
using X25519Sk = std::array<uint8_t, 32>;

// 消息类型
constexpr uint8_t kMsgRegister = 0x01;
constexpr uint8_t kMsgRegisterAck = 0x02;
constexpr uint8_t kMsgPeerQuery = 0x03;  // edge -> supernode：按 node_id 或 vip 查询 peer 地址
constexpr uint8_t kMsgPeerInfo = 0x04;   // supernode -> edge：查询结果（0 条 = 未找到）
constexpr uint8_t kMsgData = 0x10;
constexpr uint8_t kMsgHandshakeInit = 0x11;
constexpr uint8_t kMsgHandshakeResp = 0x12;
constexpr uint8_t kMsgPunch = 0x13;  // NAT 打洞/直连 keepalive（仅外层头部，无 payload）
constexpr uint8_t kMsgRouteUpdate = 0x14;  // 距离矢量路由通告（Ed25519 签名）
constexpr uint8_t kMsgEcho = 0x15;   // 出口候选 RTT 探测（payload = cookie 8B + HMAC 32B，改进 20）
constexpr uint8_t kMsgEchoReply = 0x16;  // ECHO 应答（同样经 E2E 会话密钥 HMAC 认证）

// TLV tags
constexpr uint8_t kTagNodeId = 1;     // 16B
constexpr uint8_t kTagVirtualIp = 2;  // 4B，网络序
constexpr uint8_t kTagAddr = 3;       // 6B：IPv4(4B 网络序) + port(2B 网络序)
constexpr uint8_t kTagWantIp = 4;     // 4B，网络序；edge 希望续用的旧 IP
constexpr uint8_t kTagPeerEntry = 5;  // 58B：node_id(16B) + vip(4B) + ip(4B) + port(2B) + ed25519_pk(32B)，均网络序
constexpr uint8_t kTagPubkey = 6;     // 32B，节点长期 Ed25519 公钥
constexpr uint8_t kTagRouteEntry = 7;  // 17B：node_id(16B) + hops(1B)
constexpr uint8_t kTagTimestamp = 8;   // 控制面签名：4B unix 秒（BE）；ROUTE_UPDATE：8B 墙钟毫秒（BE，改进 9），均签名覆盖防重放
constexpr uint8_t kTagSignature = 9;   // 64B Ed25519 签名
constexpr uint8_t kTagExitEntry = 10;  // 17B：出口节点 node_id(16B) + hops(1B)（宣告 0.0.0.0/0）
constexpr uint8_t kTagAuthMac = 11;    // 32B HMAC-SHA256(psk, ...)，PSK 准入门（改进 3）
constexpr uint8_t kTagPeerAddrs = 12;  // node_id(16B) + addr(6B)*n：peer 的额外候选地址（改进 6）
constexpr uint8_t kTagPoolCidr = 13;   // 5B：地址池网段(4B 网络序) + 前缀长度(1B)，REGISTER_ACK 下发（改进 12）
constexpr uint8_t kTagAddr6 = 14;      // 18B：IPv6(16B 网络序) + port(2B 网络序)，REGISTER 的 v6 候选地址（改进 16）
constexpr uint8_t kTagPeerEntry6 = 15; // 70B：node_id(16B) + vip(4B) + ip6(16B) + port(2B) + ed25519_pk(32B)（改进 16）
constexpr uint8_t kTagPeerAddrs6 = 16; // node_id(16B) + addr6(18B)*n：peer 的 v6 候选地址（改进 16）
constexpr uint8_t kTagPoolCidr6 = 17;  // 17B：v6 地址池前缀(16B) + 前缀长度(1B)，REGISTER_ACK 下发（改进 16）
constexpr uint8_t kTagSubnetEntry = 18;   // 22B：origin node_id(16B) + IPv4 网段(4B 网络序) + 前缀长度(1B) + hops(1B)（子网路由，改进 23）
constexpr uint8_t kTagSubnetEntry6 = 19;  // 34B：origin node_id(16B) + IPv6 网段(16B 网络序) + 前缀长度(1B) + hops(1B)（改进 23）

constexpr size_t kHeaderLen = 1 + 16 + 16 + 1;
constexpr size_t kHeaderTtlOffset = 33;  // ttl 在头部中的偏移（中继可变，AAD 计算时置 0）
constexpr uint8_t kDefaultTtl = 16;

struct Header {
    uint8_t type = 0;
    NodeId dst{};
    NodeId src{};
    uint8_t ttl = kDefaultTtl;
};

// 一个 UDP 候选/观察地址（改进 16 起 IPv4/IPv6 统一）。
// ip 为网络字节序字节串：v4 仅前 4 字节有效；port 为主机字节序。
struct AddrCand {
    bool is_v6 = false;
    std::array<uint8_t, 16> ip{};
    uint16_t port = 0;
    bool operator==(const AddrCand& o) const {
        return is_v6 == o.is_v6 && ip == o.ip && port == o.port;
    }
    bool operator<(const AddrCand& o) const {  // 排序比较（漫游地址集快照用）
        if (is_v6 != o.is_v6) return is_v6 < o.is_v6;
        if (ip != o.ip) return ip < o.ip;
        return port < o.port;
    }
};

// 一个已知 peer 的信息（vip 为主机字节序）
struct PeerInfo {
    NodeId node_id{};
    uint32_t vip = 0;
    AddrCand addr{};  // 主地址（supernode 观察到的映射地址；改进 16 起支持 v6）
    Ed25519Pk pk{};
    // 主地址之外的候选地址，如 edge 注册时上报的局域网地址（改进 6）；
    // 打洞时向全部候选并行发 PUNCH（v4/v6 均可，改进 16）
    std::vector<AddrCand> addrs;
};

// 一条路由通告条目（ROUTE_UPDATE 用）
struct RouteEntry {
    NodeId dest{};
    uint8_t hops = 0;
};

// 一条子网路由通告条目（ROUTE_UPDATE 用，改进 23）：语义为"经 origin 可访问 net/prefix
// 网段"（origin 是宣告该网段的子网路由器节点）。net 为网络序、已按 prefix 掩码；
// v4 网段仅前 4 字节有效（其余字节为 0）
struct SubnetEntry {
    NodeId origin{};
    bool is_v6 = false;
    std::array<uint8_t, 16> net{};
    uint8_t prefix = 0;
    uint8_t hops = 0;
};

// TLV 写入器
class TlvWriter {
public:
    void put(uint8_t tag, const void* data, uint16_t len);
    void put_u32(uint8_t tag, uint32_t v);          // 按网络序存 4B
    // 候选地址：v4 -> kTagAddr（6B），v6 -> kTagAddr6（18B），按 c.is_v6 自动选择
    void put_addr_cand(const AddrCand& c);
    void put_node_id(uint8_t tag, const NodeId& id);
    // peer 条目：主地址 v4 -> kTagPeerEntry（58B），v6 -> kTagPeerEntry6（70B）
    void put_peer_entry(const PeerInfo& p);
    // 候选地址集：v4 组进 kTagPeerAddrs（addr 6B*n）、v6 组进 kTagPeerAddrs6（addr 18B*n），
    // 同 node_id 两个 tag 各至多一个（改进 16；候选已在调用方去重/限量）
    void put_peer_addrs(const NodeId& id, const std::vector<AddrCand>& addrs);
    const std::vector<uint8_t>& buf() const { return buf_; }

private:
    std::vector<uint8_t> buf_;
};

// TLV 只读游标；遇截断/畸形返回 false
class TlvReader {
public:
    TlvReader(const uint8_t* data, size_t len) : data_(data), len_(len) {}
    bool next(uint8_t& tag, const uint8_t*& value, uint16_t& len);

private:
    const uint8_t* data_;
    size_t len_;
    size_t pos_ = 0;
};

// 固定长度外层头部，DATA 构建 AAD 时无需分配临时 vector。
std::array<uint8_t, kHeaderLen> encode_header(const Header& h);
// 外层头部 + payload -> 完整报文
std::vector<uint8_t> encode_packet(const Header& h, const std::vector<uint8_t>& payload);
// 只解外层头部，payload 起点为 data + kHeaderLen
bool decode_header(const uint8_t* data, size_t len, Header& h);

// v6 虚拟地址池（改进 16）：supernode --pool-v6 配置，REGISTER_ACK 经 POOL_CIDR6 TLV 下发；
// 不配则纯 v4 行为不变
struct PoolV6 {
    std::array<uint8_t, 16> prefix{};  // 网络序，已按 len 掩码
    uint8_t len = 0;                   // 前缀长度（8..96，v4 虚拟 IP 嵌入最低 32 位）
};

// REGISTER：payload = NODE_ID + PUBKEY [+ WANT_IP] [+ ADDR * n（本机局域网候选地址，改进 6）
// + ADDR6 * m（v6 候选地址，改进 16）]
std::vector<uint8_t> build_register(const NodeId& self, const Ed25519Pk& pk,
                                    std::optional<uint32_t> want_ip,
                                    const std::vector<AddrCand>& local_addrs);
bool parse_register(const uint8_t* payload, size_t len, NodeId& node_id, Ed25519Pk& pk,
                    std::optional<uint32_t>& want_ip, std::vector<AddrCand>& local_addrs);

// REGISTER_ACK：payload = VIRTUAL_IP + PUBKEY(supernode 长期公钥，TOFU 用)
// + POOL_CIDR（地址池网段，改进 12；edge 据此配 TUN 前缀/策略路由/MASQUERADE）
// [+ POOL_CIDR6（v6 地址池，改进 16；配了 --pool-v6 才下发）]
// + PEER_ENTRY/PEER_ENTRY6 * n [+ PEER_ADDRS/PEER_ADDRS6 * m（各 peer 的额外候选地址）]
// [+ AUTH_MAC + TIMESTAMP + SIGNATURE，由 control_sign 追加]
// pool_net/pool_prefix 为主机序网段地址与前缀长度；parse 时未收到 POOL_CIDR（旧 supernode）
// 则 pool_prefix 置 0，由调用方回退默认 /24；未收到 POOL_CIDR6 则 pool6 为空（纯 v4）
std::vector<uint8_t> build_register_ack(uint32_t vip, const Ed25519Pk& sn_pk, uint32_t pool_net,
                                        uint8_t pool_prefix, const std::optional<PoolV6>& pool6,
                                        const std::vector<PeerInfo>& peers);
bool parse_register_ack(const uint8_t* payload, size_t len, uint32_t& vip, Ed25519Pk& sn_pk,
                        uint32_t& pool_net, uint8_t& pool_prefix, std::optional<PoolV6>& pool6,
                        std::vector<PeerInfo>& peers);

// PEER_QUERY：payload = NODE_ID 或 VIRTUAL_IP（二选一）
std::vector<uint8_t> build_peer_query(const NodeId& id);
std::vector<uint8_t> build_peer_query(uint32_t vip);
bool parse_peer_query(const uint8_t* payload, size_t len, std::optional<NodeId>& id,
                      std::optional<uint32_t>& vip);

// PEER_INFO：payload = PUBKEY(supernode 长期公钥) + PEER_ENTRY * n（n=0 表示未找到/不在线）
// [+ PEER_ADDRS * m（改进 6）] [+ TIMESTAMP + SIGNATURE，由 control_sign 追加]
std::vector<uint8_t> build_peer_info(const Ed25519Pk& sn_pk, const std::vector<PeerInfo>& peers);
bool parse_peer_info(const uint8_t* payload, size_t len, Ed25519Pk& sn_pk,
                     std::vector<PeerInfo>& peers);

// IPv4 字符串 <-> 主机字节序 u32；失败返回 false / 空串由调用方检查
bool ip_from_string(const std::string& s, uint32_t& out_host_order);
std::string ip_to_string(uint32_t ip_host_order);

// IPv6 字符串 <-> 16B 网络序（inet_pton/ntop 封装）
bool ip6_from_string(const std::string& s, std::array<uint8_t, 16>& out);
std::string ip6_to_string(const std::array<uint8_t, 16>& ip);

// 按前缀长度掩码 v6 地址（网络序）
std::array<uint8_t, 16> ip6_mask_prefix(const std::array<uint8_t, 16>& addr, int prefix_len);
// v6 地址是否在指定网段内（addr 与 pool 均网络序，pool 已掩码）
bool ip6_in_pool(const std::array<uint8_t, 16>& addr, const std::array<uint8_t, 16>& pool_masked,
                 int prefix_len);
// v6 虚拟地址派生（改进 16）：池前缀 | v4 虚拟 IP 嵌入最低 32 位。
// 确定性派生——无需额外分配/绑定状态，v4 绑定（bindings）即 v6 绑定；前缀需 <= /96。
std::array<uint8_t, 16> vip6_from_vip4(const std::array<uint8_t, 16>& pool6_masked,
                                       uint32_t vip4_host_order);
uint32_t vip4_from_vip6(const std::array<uint8_t, 16>& vip6);  // 取最低 32 位（主机序）

// CIDR 字符串 <-> 网段（改进 23，子网路由）："192.168.1.0/24" 或 "fd00:50::/64"。
// 解析成功时 net 已按前缀掩码（v4 仅前 4 字节有效）；非法输入返回 false
bool cidr_from_string(const std::string& s, bool& is_v6, std::array<uint8_t, 16>& net_masked,
                      uint8_t& prefix);
std::string cidr_to_string(bool is_v6, const std::array<uint8_t, 16>& net, uint8_t prefix);

std::string node_id_hex(const NodeId& id);
bool node_id_from_hex(const std::string& hex, NodeId& out);

} // namespace pvpn
