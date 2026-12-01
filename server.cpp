#include <muduo/net/TcpServer.h>
#include <muduo/net/EventLoop.h>
#include <muduo/net/Channel.h>
#include <muduo/base/Logging.h>
#include <muduo/base/LogFile.h>
#include <muduo/base/AsyncLogging.h>

#include <set>
#include <string>
#include <unordered_map>
#include <vector>
#include <fstream>
#include <sys/stat.h>
#include <sstream>
#include <cstring>
#include <mutex>
#include <queue>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <unistd.h>
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>

#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>

#include <json/json.h>

#include "jwt_verify.h"

using namespace muduo;
using namespace muduo::net;

const int PORT = 8888;

// ========== 鉴权配置（来自环境变量）==========
// JWT_SECRET 必须与 auth 服务一致，长度 ≥32 字节；AUTH_REQUIRED=false 可临时退回匿名模式。
std::string g_jwt_secret;
bool g_auth_required = true;
const int64_t kAuthTimeoutMs = 5000;  // 建连后必须在此时间内发出 auth

std::set<TcpConnectionPtr> g_ws_clients;
std::mutex g_clients_mutex;

// ========== 连接鉴权状态 ==========
struct ConnAuth {
    bool authenticated = false;
    int64_t userId = 0;
    std::string username;
    std::string displayName;
    int64_t deadlineMs = 0;  // 未认证时的截止时刻（0 = 不设限）

    // 当前所在房间的缓存索引。g_rooms 才是唯一真相，这里只用来把
    // "遍历所有房间找这条连接" 从 O(房间数) 降到 O(1)。
    // 查表后仍会校验成员是否真的在房间里，对不上就退化为遍历并打 WARN，
    // 所以这里写漏了只会变慢，不会出现"人在房间里却找不到"。
    std::string roomId;

    // 每连接令牌桶状态（限流用，见 AllowMessage）
    double rateTokens = 0;
    int64_t rateRefillMs = 0;

    // 这条连接在房间里的身份。多人房间必须能"指名道姓"地转发
    // （offer/answer/ice 只能给某一个人），所以握手时分配一个短 ID。
    // 只在本次连接期间有效，重连会拿到新 ID——客户端本来就重新协商。
    std::string peerId;
};

// 身份表按连接地址分片：每条消息都要读一次身份（GetAuth）和一次令牌桶
// （AllowMessage），单表单锁在 setThreadNum(4) 下会退化成全局串行点——压测里
// 表现为"转发延迟降了但 CPU 没降"。分片后 16 条连接才共用一把锁。
const int kAuthShards = 16;
struct AuthShard {
    std::mutex mutex;
    std::unordered_map<TcpConnectionPtr, ConnAuth> map;
};
AuthShard g_auth_shards[kAuthShards];

// 加锁顺序约定：允许 g_rooms_mutex -> 某个分片锁，
// 禁止反向（持有分片锁时不得再去取 g_rooms_mutex），否则可能死锁。
AuthShard& ShardOf(const TcpConnectionPtr& conn) {
    // 右移 4 位：malloc 返回的地址低位固定，直接取模会严重倾斜
    const size_t h = std::hash<const void*>()(conn.get()) >> 4;
    return g_auth_shards[h % kAuthShards];
}

int64_t NowMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

// 读取连接的身份；未认证返回 false。
bool GetAuth(const TcpConnectionPtr& conn, ConnAuth* out) {
    AuthShard& shard = ShardOf(conn);
    std::lock_guard<std::mutex> lock(shard.mutex);
    auto it = shard.map.find(conn);
    if (it == shard.map.end() || !it->second.authenticated) return false;
    if (out) *out = it->second;
    return true;
}

// 用户身份 -> JSON（用于 joined / start_call）
Json::Value AuthToJson(const ConnAuth& a) {
    Json::Value v;
    v["userId"] = static_cast<Json::Int64>(a.userId);
    v["username"] = a.username;
    v["displayName"] = a.displayName;
    return v;
}

// 匿名模式下也要有可显示的名字
Json::Value GuestJson() {
    Json::Value v;
    v["userId"] = static_cast<Json::Int64>(0);
    v["username"] = "guest";
    v["displayName"] = "游客";
    return v;
}

// ========== 多人房间：人数上限与对端身份 ==========
// 4 人是 Mesh 的实用上限：每人要往其他 3 人各发一路上行，
// 720p 时上行约 4.5 Mbps，再多就要靠 SFU 了（这台 2 核机器带不动）。
// 允许用 MAX_ROOM_PEERS 调整，但硬顶 8——再高客户端就先扛不住了。
size_t g_max_room_peers = 4;

// 对端身份的稳定 ID：本次连接内不变，重连会换新的（客户端本来就要重新协商）。
// 前 4 位来自进程启动时间，后 4 位是自增序号，日志里能一眼看出谁是谁。
std::string MakePeerId() {
    static const uint32_t seed =
        static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count()) &
        0xffffu;
    static std::atomic<uint32_t> seq{0};
    char buf[16];
    snprintf(buf, sizeof(buf), "p%04x%04x", seed, (++seq) & 0xffffu);
    return std::string(buf);
}

// 只取 peerId（定向转发时要在房间成员里比对，单独取比整张名片便宜）
std::string PeerIdOf(const TcpConnectionPtr& conn) {
    AuthShard& shard = ShardOf(conn);
    std::lock_guard<std::mutex> lock(shard.mutex);
    auto it = shard.map.find(conn);
    if (it == shard.map.end()) return std::string();
    return it->second.peerId;
}

// 对端的公开名片（进名单、广播 peer_joined/peer_left 都用它）
Json::Value PeerJson(const TcpConnectionPtr& conn) {
    Json::Value v;
    ConnAuth a;
    if (GetAuth(conn, &a)) {
        v["peerId"] = a.peerId;
        v["userId"] = static_cast<Json::Int64>(a.userId);
        v["username"] = a.username;
        v["displayName"] = a.displayName;
    } else {
        // 理论上不会出现（房间里的人一定已认证），兜底成游客
        v["peerId"] = std::string("?");
        v["userId"] = static_cast<Json::Int64>(0);
        v["username"] = std::string("guest");
        v["displayName"] = std::string("游客");
    }
    return v;
}


// ========== 每连接限流（令牌桶）==========
// 目的：一条连接狂刷消息既能把服务端 CPU 打满，也能靠高频转发占满对端带宽。
// 阈值依据：正常通话的峰值约 10 条/秒（ICE 4/s + 静音状态 0.4/s），
// 这里给 60 条/秒、突发 120，留了 6 倍余量，不会误伤正常客户端。
const double kRatePerSec = 60.0;
const double kRateBurst = 120.0;

// 返回 false 表示超限。令牌桶状态挂在 ConnAuth 上，跟身份表共用同一个分片锁，
// 所以不新增锁——这也是把身份表分片的原因之一。
bool AllowMessage(const TcpConnectionPtr& conn) {
    const int64_t now = NowMs();
    AuthShard& shard = ShardOf(conn);
    std::lock_guard<std::mutex> lock(shard.mutex);
    auto it = shard.map.find(conn);
    if (it == shard.map.end()) return true;  // 握手刚完成、还没登记，放行
    ConnAuth& a = it->second;
    if (a.rateRefillMs == 0) {  // 第一次：装满令牌
        a.rateRefillMs = now;
        a.rateTokens = kRateBurst;
    }
    const double elapsedSec = static_cast<double>(now - a.rateRefillMs) / 1000.0;
    if (elapsedSec > 0) {
        a.rateTokens += elapsedSec * kRatePerSec;
        if (a.rateTokens > kRateBurst) a.rateTokens = kRateBurst;
        a.rateRefillMs = now;
    }
    if (a.rateTokens < 1.0) return false;
    a.rateTokens -= 1.0;
    return true;
}

// 房间管理：roomId -> 该房间内的连接列表（最多2人）
// 注意：这里只有"运行时状态"（谁现在连着）。房间是否存在、标题、密码
// 全部在 PostgreSQL 里，由 auth 服务负责；信令服务只认 roomToken。
std::unordered_map<std::string, std::vector<TcpConnectionPtr>> g_rooms;
std::mutex g_rooms_mutex;

// 单条连接最多允许积压多少"还没发出去"的字节。超过就判定为读得太慢的客户端，
// 直接断开——否则对方不读、我们还在往里塞，内存会随慢客户端无限增长。
const size_t kSlowClientBytes = 256 * 1024;

// 在持 g_rooms_mutex 的前提下，找到 conn 所在房间的成员列表。
// 走 ConnAuth.roomId 缓存（O(1)）；缓存缺失或与实际不一致时退化为遍历并告警。
// 索引只是加速手段，g_rooms 始终是唯一真相。
std::vector<TcpConnectionPtr>* RoomMembersLocked(const TcpConnectionPtr& conn,
                                                 std::string* outRoomId) {
    std::string cached;
    {
        AuthShard& shard = ShardOf(conn);
        std::lock_guard<std::mutex> lock(shard.mutex);  // 锁序：rooms -> 分片，允许
        auto it = shard.map.find(conn);
        if (it != shard.map.end()) cached = it->second.roomId;
    }
    if (!cached.empty()) {
        auto it = g_rooms.find(cached);
        if (it != g_rooms.end() &&
            std::find(it->second.begin(), it->second.end(), conn) != it->second.end()) {
            if (outRoomId) *outRoomId = cached;
            return &it->second;
        }
    }
    for (auto& kv : g_rooms) {
        if (std::find(kv.second.begin(), kv.second.end(), conn) != kv.second.end()) {
            if (!cached.empty()) {
                LOG_WARN << "房间索引与实际不一致（缓存=" << cached << "，实际=" << kv.first
                         << "），本次退化为遍历";
            }
            if (outRoomId) *outRoomId = kv.first;
            return &kv.second;
        }
    }
    return nullptr;
}

// 更新"连接当前在哪个房间"的缓存。调用方必须已持 g_rooms_mutex（锁序 rooms -> 分片）。
// 只更新已存在的条目，不新建：新建会让已断开的连接在身份表里复活。
void SetConnRoomLocked(const TcpConnectionPtr& conn, const std::string& roomId) {
    AuthShard& shard = ShardOf(conn);
    std::lock_guard<std::mutex> lock(shard.mutex);
    auto it = shard.map.find(conn);
    if (it != shard.map.end()) it->second.roomId = roomId;
}

// WebSocket 帧分片缓冲：单连接内累积跨帧分片
struct WsFrameState {
    std::string buffer;       // 已累积的 payload 数据
    uint8_t opcode = 0;       // 首帧的 opcode（0x1=text, 0x2=binary）
    bool fragmenting = false; // 是否正在接收分片
};

// 连接级上下文：通过 muduo TcpConnection::setContext 挂到每条连接上。
// 取代原 g_raw_buffer / g_frame_buffers / g_bye_processed / g_pong_pending
// 四张全局表与四把全局互斥锁：
//   - rawBuffer / frameState / byeProcessed 仅在所属 IO 线程访问，完全无锁；
//   - pongPending / slowClosed 用 atomic 支持主循环定时器或对端线程并发访问；
//   - 连接析构时随 TcpConnection 自动回收，杜绝断连漏清理。
struct ConnContext {
    std::string rawBuffer;
    WsFrameState frameState;
    bool byeProcessed = false;
    std::atomic<bool> pongPending{false};
    std::atomic<bool> slowClosed{false};
};

std::shared_ptr<ConnContext> GetConnContext(const TcpConnectionPtr& conn) {
    if (!conn) return nullptr;
    const boost::any& ctx = conn->getContext();
    if (ctx.empty()) return nullptr;
    return boost::any_cast<std::shared_ptr<ConnContext>>(ctx);
}

// ICE 服务器配置（从 turn_config.json 加载）
Json::Value g_turn_config;

// 文件后缀 -> Content-Type
const std::unordered_map<std::string, std::string> CONTENT_TYPE = {
    {".html", "text/html; charset=utf-8"},
    {".js",  "application/javascript; charset=utf-8"},
    {".css", "text/css; charset=utf-8"},
    {".png", "image/png"},
    {".jpg", "image/jpeg"},
    {".jpeg","image/jpeg"},
    {".gif", "image/gif"},
    {".ico", "image/x-icon"}
};

// ========== Base64 编码 ==========
std::string base64Encode(const unsigned char* buffer, size_t length) {
    BIO *bio = BIO_new(BIO_s_mem());
    BIO *b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_push(b64, bio);
    BIO_write(b64, buffer, length);
    BIO_flush(b64);
    BUF_MEM *bufferPtr;
    BIO_get_mem_ptr(bio, &bufferPtr);
    BIO_set_close(bio, BIO_NOCLOSE);
    BIO_free_all(b64);
    return std::string(bufferPtr->data, bufferPtr->length);
}

// ========== WebSocket 握手密钥计算 ==========
std::string calcWsAcceptKey(const std::string& key) {
    const std::string magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    std::string combined = key + magic;
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1((const unsigned char*)combined.c_str(), combined.size(), hash);
    return base64Encode(hash, SHA_DIGEST_LENGTH);
}

// ========== HMAC-SHA1 + Base64（coturn 的 TURN REST API 凭据格式）==========
// coturn 配 use-auth-secret + static-auth-secret 后，校验规则是：
//   username   = "<过期时间戳(秒)>:<任意标识>"
//   credential = base64( HMAC-SHA1( static-auth-secret, username ) )
// 所以这里只需要共享密钥，不用把长期账号发给浏览器。
std::string hmacSha1Base64(const std::string& key, const std::string& data) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digestLen = 0;
    HMAC(EVP_sha1(),
         key.data(), static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char*>(data.data()), data.size(),
         digest, &digestLen);
    return base64Encode(digest, digestLen);
}

// ========== 文件操作 ==========
bool fileExists(const std::string& path) {
    struct stat buffer;
    return (stat(path.c_str(), &buffer) == 0);
}

std::string readFile(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) return "";
    std::ostringstream oss;
    oss << file.rdbuf();
    return oss.str();
}

std::string parseHttpPath(const std::string& req) {
    size_t path_start = req.find("GET ");
    if (path_start == std::string::npos) return "/";
    path_start += 4;
    size_t path_end = req.find(" HTTP/", path_start);
    if (path_end == std::string::npos) return "/";
    return req.substr(path_start, path_end - path_start);
}

// 文字聊天一条消息的最大字符数（不是字节）。前端输入框也是 500。
// 服务端必须自己再截一次：前端限制可以被绕过，一条几十 MB 的 chat 会把对端页面卡死。
const size_t kMaxChatChars = 500;

// 按 UTF-8 码点截断。不能按字节切——从半个汉字/emoji 中间切开，对端会拿到乱码。
std::string TruncateUtf8(const std::string& s, size_t maxChars) {
    size_t i = 0;
    size_t chars = 0;
    while (i < s.size() && chars < maxChars) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        size_t len = 1;
        if (c >= 0xF0) len = 4;
        else if (c >= 0xE0) len = 3;
        else if (c >= 0xC0) len = 2;
        if (i + len > s.size()) break;   // 末尾是残缺的多字节序列，直接丢掉
        i += len;
        ++chars;
    }
    return s.substr(0, i);
}

// ========== 运行指标（/stats）==========
// 设计原则：热路径只做原子自增 + 一次取时间戳，不加锁、不拼字符串。
// 采样接口（GET /stats）才去读 map 的大小、读 /proc，这些都不在消息路径上。
// STATS_TOKEN 未配置时只允许 loopback 访问；配置后必须带 ?token= 才返回数据。
std::string g_stats_token;
// 是否把消息原文（SDP / ICE 候选 / 状态）打进日志。
// 默认关：一是热路径上每条消息都拼一次 payload 日志很贵，二是 SDP 里带着
// 内网 IP 和候选地址，没必要长期留在磁盘上。排查时用 LOG_PAYLOAD=1 重启打开。
bool g_log_payload = false;
const int64_t g_startedAtSec = static_cast<int64_t>(::time(nullptr));

enum MsgKind {
    kMsgAuth = 0, kMsgJoinRoom, kMsgOffer, kMsgAnswer, kMsgIce,
    kMsgBye, kMsgLeaveRoom, kMsgVideoMute, kMsgMicMute, kMsgListRooms,
    kMsgChat, kMsgOther, kMsgKindCount
};

// 静态存储期对象在 main() 之前被零初始化，因此不需要显式构造。
std::atomic<uint64_t> g_msg_count[kMsgKindCount];

enum ErrKind {
    kErrAuthFail = 0, kErrAuthTimeout, kErrRoomFull, kErrInvalidRoomToken,
    kErrBadJson, kErrRateLimited, kErrSlowClient, kErrKindCount
};
std::atomic<uint64_t> g_err_count[kErrKindCount];

// 指标名只写一份：/stats 的 JSON 键与 /metrics 的 label 值都用这里，
// 否则两处各写一套字符串，加一个消息类型时很容易只改一处。
const char* const kMsgNames[kMsgKindCount] = {
    "auth", "join_room", "offer", "answer", "ice",
    "bye", "leave_room", "video_mute", "mic_mute", "list_rooms",
    "chat", "other"};
const char* const kErrNames[kErrKindCount] = {
    "auth_fail", "auth_timeout", "room_full", "invalid_room_token", "bad_json",
    "rate_limited", "slow_client"};

// 延迟直方图：固定分桶，分位数按桶上界估算（误差不超过桶宽）。
// 为什么不用记录所有样本：压测时每秒上万条消息，存样本会把内存吃光。
const uint64_t kLatBucketUs[] = {100, 250, 500, 1000, 2500, 5000, 10000, 25000, 50000};
const int kLatBucketCount = 10;  // 前 9 个是上界，最后一个是 "> 50ms"

struct LatencyHist {
    std::atomic<uint64_t> buckets[kLatBucketCount];
    std::atomic<uint64_t> count;
    std::atomic<uint64_t> maxUs;

    LatencyHist() : count(0), maxUs(0) {
        for (int i = 0; i < kLatBucketCount; ++i) buckets[i].store(0);
    }

    void add(uint64_t us) {
        int i = 0;
        while (i < kLatBucketCount - 1 && us > kLatBucketUs[i]) ++i;
        buckets[i].fetch_add(1, std::memory_order_relaxed);
        count.fetch_add(1, std::memory_order_relaxed);
        uint64_t cur = maxUs.load(std::memory_order_relaxed);
        while (us > cur && !maxUs.compare_exchange_weak(cur, us, std::memory_order_relaxed)) {
        }
    }

    // p 为 0~100 的百分位；没有样本时返回 0。
    uint64_t percentile(double p) const {
        const uint64_t total = count.load(std::memory_order_relaxed);
        if (total == 0) return 0;
        uint64_t target = static_cast<uint64_t>(total * p / 100.0);
        if (target == 0) target = 1;
        uint64_t cum = 0;
        for (int i = 0; i < kLatBucketCount; ++i) {
            cum += buckets[i].load(std::memory_order_relaxed);
            if (cum >= target) {
                // 最后一桶没有上界，用已观测到的最大值代替
                if (i == kLatBucketCount - 1) return maxUs.load(std::memory_order_relaxed);
                return kLatBucketUs[i];
            }
        }
        return maxUs.load(std::memory_order_relaxed);
    }
};

// 只测两条关键路径：入房处理、消息转发。给每条消息都取时间戳的话，
// 测出来的就是测量本身的开销了。
LatencyHist g_lat_join_room;
LatencyHist g_lat_forward;

uint64_t NowUs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

// RAII：离开作用域（包括 continue / return）时自动记一条耗时，
// 这样入房分支里多个提前 return 的地方不用逐个补。
class LatencyTimer {
public:
    explicit LatencyTimer(LatencyHist& h) : hist_(h), startUs_(NowUs()) {}
    ~LatencyTimer() { hist_.add(NowUs() - startUs_); }
    LatencyTimer(const LatencyTimer&) = delete;
    LatencyTimer& operator=(const LatencyTimer&) = delete;

private:
    LatencyHist& hist_;
    uint64_t startUs_;
};

MsgKind MsgKindOf(const std::string& type) {
    if (type == "auth") return kMsgAuth;
    if (type == "join_room") return kMsgJoinRoom;
    if (type == "offer") return kMsgOffer;
    if (type == "answer") return kMsgAnswer;
    if (type == "ice") return kMsgIce;
    if (type == "bye") return kMsgBye;
    if (type == "leave_room") return kMsgLeaveRoom;
    if (type == "video_mute") return kMsgVideoMute;
    if (type == "mic_mute") return kMsgMicMute;
    if (type == "list_rooms") return kMsgListRooms;
    if (type == "chat") return kMsgChat;
    return kMsgOther;
}

// 从 "/stats?a=1&token=xyz" 里取 query 参数（值不做 URL 解码：token 用 base64 字母表）
std::string queryParam(const std::string& path, const std::string& key) {
    const size_t q = path.find('?');
    if (q == std::string::npos) return "";
    size_t pos = q + 1;
    while (pos < path.size()) {
        size_t amp = path.find('&', pos);
        const std::string pair =
            path.substr(pos, amp == std::string::npos ? std::string::npos : amp - pos);
        const size_t eq = pair.find('=');
        if (eq != std::string::npos && pair.compare(0, eq, key) == 0) {
            return pair.substr(eq + 1);
        }
        if (amp == std::string::npos) break;
        pos = amp + 1;
    }
    return "";
}

double readRssMb() {
    std::ifstream f("/proc/self/statm");
    long totalPages = 0, residentPages = 0;
    if (!(f >> totalPages >> residentPages)) return 0.0;
    const long pageKb = ::sysconf(_SC_PAGESIZE) / 1024;
    return static_cast<double>(residentPages) * static_cast<double>(pageKb) / 1024.0;
}

int countOpenFds() {
    DIR* d = ::opendir("/proc/self/fd");
    if (!d) return -1;
    int n = 0;
    while (struct dirent* e = ::readdir(d)) {
        if (e->d_name[0] != '.') ++n;
    }
    ::closedir(d);
    return n - 1;  // 减去 opendir 自己占的那个 fd
}

Json::Value histJson(const LatencyHist& h) {
    Json::Value v;
    v["p50"] = static_cast<Json::UInt64>(h.percentile(50));
    v["p95"] = static_cast<Json::UInt64>(h.percentile(95));
    v["p99"] = static_cast<Json::UInt64>(h.percentile(99));
    v["max"] = static_cast<Json::UInt64>(h.maxUs.load(std::memory_order_relaxed));
    v["samples"] = static_cast<Json::UInt64>(h.count.load(std::memory_order_relaxed));
    return v;
}

// 把计数与直方图清零，用于压测时"只看这一轮"。
// 只在 /stats?reset=1 且鉴权通过时调用；计数器是原子变量，并发下个别消息可能记到
// 清零前的桶里，这个精度对压测足够，所以不额外加锁。
void resetStats() {
    for (int i = 0; i < kMsgKindCount; ++i) g_msg_count[i].store(0, std::memory_order_relaxed);
    for (int i = 0; i < kErrKindCount; ++i) g_err_count[i].store(0, std::memory_order_relaxed);
    for (int i = 0; i < kLatBucketCount; ++i) {
        g_lat_join_room.buckets[i].store(0, std::memory_order_relaxed);
        g_lat_forward.buckets[i].store(0, std::memory_order_relaxed);
    }
    g_lat_join_room.count.store(0, std::memory_order_relaxed);
    g_lat_join_room.maxUs.store(0, std::memory_order_relaxed);
    g_lat_forward.count.store(0, std::memory_order_relaxed);
    g_lat_forward.maxUs.store(0, std::memory_order_relaxed);
}

// 汇总当前运行状态。会短暂持锁读 map 大小——这条路径每秒最多被调用几次，
// 与消息热路径无关，所以直接加锁是可接受的。
Json::Value statsJson() {
    Json::Value root;
    root["uptimeSeconds"] = static_cast<Json::Int64>(::time(nullptr) - g_startedAtSec);
    root["pid"] = static_cast<Json::Int>(::getpid());

    size_t wsCount = 0;
    {
        std::lock_guard<std::mutex> lock(g_clients_mutex);
        wsCount = g_ws_clients.size();
    }
    size_t authedCount = 0;
    for (int i = 0; i < kAuthShards; ++i) {
        std::lock_guard<std::mutex> lock(g_auth_shards[i].mutex);
        for (const auto& kv : g_auth_shards[i].map) {
            if (kv.second.authenticated) ++authedCount;
        }
    }
    root["connections"]["ws"] = static_cast<Json::UInt>(wsCount);
    root["connections"]["authed"] = static_cast<Json::UInt>(authedCount);
    root["connections"]["unauthenticated"] =
        static_cast<Json::UInt>(wsCount > authedCount ? wsCount - authedCount : 0);

    size_t roomTotal = 0, roomFull = 0, roomMembers = 0;
    {
        std::lock_guard<std::mutex> lock(g_rooms_mutex);
        roomTotal = g_rooms.size();
        for (const auto& kv : g_rooms) {
            roomMembers += kv.second.size();
            if (kv.second.size() >= 2) ++roomFull;
        }
    }
    root["rooms"]["total"] = static_cast<Json::UInt>(roomTotal);
    root["rooms"]["full"] = static_cast<Json::UInt>(roomFull);
    root["rooms"]["members"] = static_cast<Json::UInt>(roomMembers);

    for (int i = 0; i < kMsgKindCount; ++i) {
        root["messages"][kMsgNames[i]] = static_cast<Json::UInt64>(
            g_msg_count[i].load(std::memory_order_relaxed));
    }

    for (int i = 0; i < kErrKindCount; ++i) {
        root["errors"][kErrNames[i]] = static_cast<Json::UInt64>(
            g_err_count[i].load(std::memory_order_relaxed));
    }

    root["latencyUs"]["join_room"] = histJson(g_lat_join_room);
    root["latencyUs"]["forward"] = histJson(g_lat_forward);

    root["resources"]["rssMb"] = readRssMb();
    root["resources"]["fds"] = static_cast<Json::Int>(countOpenFds());
    return root;
}

// ========== Prometheus 指标输出 ==========
// 与 /stats 同源，只是换成了 exposition 文本格式（text/plain; version=0.0.4）。
// 为什么不直接把 JSON 转过去：JSON 里分位数是嵌套结构（"p95": 250），
// 而 Prometheus 要求每个分位是独立的一条时序、用 quantile label 区分，
// 所以这里单独拼一份文本，顺便把每个指标的 HELP/TYPE 写清楚。
//
// 刻意不提供 reset：counter 一旦被清零就违反单调性，采集端的 rate()/increase()
// 会算出负数。压测要"只看这一轮"请用 /stats?reset=1 —— 那是给人看的，不是给采集器看的。
std::string fmtMetricValue(double v, int precision) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.*f", precision, v);
    return std::string(buf);
}

std::string metricsText() {
    // 先把数字取成快照，保证同一个响应里各条时序是同一时刻的读数。
    // 这里会短暂持几把锁：采集间隔通常是 15s，与消息热路径无关，可以接受。
    size_t wsCount = 0;
    {
        std::lock_guard<std::mutex> lock(g_clients_mutex);
        wsCount = g_ws_clients.size();
    }
    size_t authedCount = 0;
    for (int i = 0; i < kAuthShards; ++i) {
        std::lock_guard<std::mutex> lock(g_auth_shards[i].mutex);
        for (const auto& kv : g_auth_shards[i].map) {
            if (kv.second.authenticated) ++authedCount;
        }
    }
    size_t roomTotal = 0, roomFull = 0, roomMembers = 0;
    {
        std::lock_guard<std::mutex> lock(g_rooms_mutex);
        roomTotal = g_rooms.size();
        for (const auto& kv : g_rooms) {
            roomMembers += kv.second.size();
            if (kv.second.size() >= 2) ++roomFull;
        }
    }
    const int64_t uptime = static_cast<int64_t>(::time(nullptr)) - g_startedAtSec;

    std::ostringstream out;
    out << "# HELP webrtc_uptime_seconds 服务启动至今的秒数\n"
           "# TYPE webrtc_uptime_seconds gauge\n"
           "webrtc_uptime_seconds " << uptime << "\n";

    out << "# HELP webrtc_connections 当前连接数（按鉴权状态区分）\n"
           "# TYPE webrtc_connections gauge\n"
           "webrtc_connections{state=\"ws\"} " << wsCount << "\n"
           "webrtc_connections{state=\"authed\"} " << authedCount << "\n"
           "webrtc_connections{state=\"unauthenticated\"} "
        << (wsCount > authedCount ? wsCount - authedCount : 0) << "\n";

    out << "# HELP webrtc_rooms 当前房间数\n"
           "# TYPE webrtc_rooms gauge\n"
           "webrtc_rooms{state=\"total\"} " << roomTotal << "\n"
           "webrtc_rooms{state=\"full\"} " << roomFull << "\n";

    out << "# HELP webrtc_room_members 所有房间里的成员总数（一个人只算一次）\n"
           "# TYPE webrtc_room_members gauge\n"
           "webrtc_room_members " << roomMembers << "\n";

    out << "# HELP webrtc_messages_total 收到的信令消息数（按类型）\n"
           "# TYPE webrtc_messages_total counter\n";
    for (int i = 0; i < kMsgKindCount; ++i) {
        out << "webrtc_messages_total{type=\"" << kMsgNames[i] << "\"} "
            << g_msg_count[i].load(std::memory_order_relaxed) << "\n";
    }

    out << "# HELP webrtc_errors_total 错误计数（按错误码）\n"
           "# TYPE webrtc_errors_total counter\n";
    for (int i = 0; i < kErrKindCount; ++i) {
        out << "webrtc_errors_total{code=\"" << kErrNames[i] << "\"} "
            << g_err_count[i].load(std::memory_order_relaxed) << "\n";
    }

    const std::pair<const char*, const LatencyHist*> paths[] = {
        {"join_room", &g_lat_join_room},
        {"forward", &g_lat_forward}
    };

    // 命名遵循 Prometheus 的约定：单位用基本单位（秒/字节），不用 us、mb 这种缩写，
    // 也不把 quantile 当普通 label 用（那是 summary/histogram 专用，promtool 会报错）。
    out << "# HELP webrtc_latency_seconds 处理延迟分位（秒，按直方图桶上界估算）\n"
           "# TYPE webrtc_latency_seconds gauge\n";
    for (const auto& p : paths) {
        out << "webrtc_latency_seconds{path=\"" << p.first << "\",stat=\"p50\"} "
            << fmtMetricValue(p.second->percentile(50) / 1e6, 6) << "\n"
            << "webrtc_latency_seconds{path=\"" << p.first << "\",stat=\"p95\"} "
            << fmtMetricValue(p.second->percentile(95) / 1e6, 6) << "\n"
            << "webrtc_latency_seconds{path=\"" << p.first << "\",stat=\"p99\"} "
            << fmtMetricValue(p.second->percentile(99) / 1e6, 6) << "\n";
    }

    out << "# HELP webrtc_latency_seconds_max 处理延迟的最大值（秒）\n"
           "# TYPE webrtc_latency_seconds_max gauge\n";
    for (const auto& p : paths) {
        out << "webrtc_latency_seconds_max{path=\"" << p.first << "\"} "
            << fmtMetricValue(
                   p.second->maxUs.load(std::memory_order_relaxed) / 1e6, 6) << "\n";
    }

    out << "# HELP webrtc_latency_samples 延迟统计的样本数\n"
           "# TYPE webrtc_latency_samples gauge\n";
    for (const auto& p : paths) {
        out << "webrtc_latency_samples{path=\"" << p.first << "\"} "
            << p.second->count.load(std::memory_order_relaxed) << "\n";
    }

    out << "# HELP webrtc_resident_memory_bytes 进程常驻内存（字节）\n"
           "# TYPE webrtc_resident_memory_bytes gauge\n"
           "webrtc_resident_memory_bytes "
        << static_cast<uint64_t>(readRssMb() * 1024.0 * 1024.0) << "\n";

    out << "# HELP webrtc_open_fds 当前打开的文件描述符数\n"
           "# TYPE webrtc_open_fds gauge\n"
           "webrtc_open_fds " << countOpenFds() << "\n";

    return out.str();
}

// /stats 的访问控制：
//   配了 STATS_TOKEN -> 必须带 ?token=（用定长比较，避免逐字节时序泄漏）
//   没配            -> 只允许本机访问
bool statsAllowed(const TcpConnectionPtr& conn, const std::string& path) {
    if (!g_stats_token.empty()) {
        const std::string given = queryParam(path, "token");
        if (given.size() != g_stats_token.size()) return false;
        return CRYPTO_memcmp(given.data(), g_stats_token.data(), given.size()) == 0;
    }
    const std::string ip = conn->peerAddress().toIp();
    return ip == "127.0.0.1" || ip == "::1";
}

void sendHttp(const TcpConnectionPtr& conn, int status, const std::string& statusText,
              const std::string& contentType, const std::string& body) {
    std::string resp =
        "HTTP/1.1 " + std::to_string(status) + " " + statusText + "\r\n"
        "Content-Type: " + contentType + "\r\n"
        "Content-Length: " + std::to_string(body.size()) + "\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n" + body;
    conn->send(resp);
    conn->shutdown();
}

// ========== 加载 TURN 配置文件 ==========
bool loadTurnConfig(const std::string& path) {
    std::string content = readFile(path);
    if (content.empty()) {
        LOG_ERROR << "无法读取 TURN 配置文件: " << path;
        return false;
    }
    Json::Reader reader;
    if (!reader.parse(content, g_turn_config)) {
        LOG_ERROR << "解析 TURN 配置文件失败";
        return false;
    }
    LOG_INFO << "已加载 TURN 配置，包含 " << g_turn_config["iceServers"].size() << " 个 ICE 服务器";
    if (!g_turn_config.get("secret", "").asString().empty()) {
        LOG_INFO << "TURN 凭据模式：动态（每次通话签发临时凭据，TTL "
                 << g_turn_config.get("ttlSeconds", 7200).asInt64() << " 秒）";
    } else {
        LOG_WARN << "TURN 凭据模式：静态（turn_config.json 里写死了账号密码）";
    }
    return true;
}

// ========== 生成下发给浏览器的 iceServers ==========
// 两种模式：
//   1) 静态：iceServers 条目里直接写 username/credential（turn_config.json 里带账号密码）
//   2) 动态（推荐）：配置里有非空 secret，且条目带 "dynamic": true 时，
//      按本次通话生成 "<过期时间戳>:<userId>" + HMAC 凭据，随 start_call 一起下发。
// 动态模式的好处：长期密钥只存在服务器上，浏览器拿到的最多存活 ttlSeconds。
// 没有任何可用配置时返回 null（调用方据此不下发 iceServers）。
Json::Value buildIceServers(const ConnAuth& auth) {
    if (g_turn_config.isNull() || !g_turn_config.isMember("iceServers")) {
        return Json::Value();  // null
    }
    const Json::Value& servers = g_turn_config["iceServers"];
    if (!servers.isArray() || servers.empty()) {
        return Json::Value();
    }

    const std::string secret = g_turn_config.get("secret", "").asString();
    const bool dynamic = !secret.empty();
    int64_t ttl = g_turn_config.get("ttlSeconds", 7200).asInt64();
    if (ttl <= 0) ttl = 7200;

    std::string username;
    std::string credential;
    if (dynamic) {
        const int64_t expireAt = static_cast<int64_t>(::time(nullptr)) + ttl;
        username = std::to_string(expireAt) + ":" + std::to_string(auth.userId);
        credential = hmacSha1Base64(secret, username);
    }

    Json::Value out(Json::arrayValue);
    for (const auto& s : servers) {
        Json::Value entry = s;
        const bool wantDynamic = s.get("dynamic", false).asBool();
        // dynamic 是给服务端看的开关，不要漏给浏览器
        entry.removeMember("dynamic");
        if (dynamic && wantDynamic) {
            entry["username"] = username;
            entry["credential"] = credential;
        }
        out.append(entry);
    }
    return out;
}

// ========== WebSocket 帧解析（支持分片） ==========
struct ParsedFrame {
    std::string payload;
    uint8_t opcode = 0;
    bool fin = true;
    bool valid = false;
    bool tooLarge = false;
    size_t consumed = 0;  // 该帧消耗的原始字节数（含头部和mask）
};

// 单帧、分片重组总长与单连接原始字节缓冲统一限制在 1 MiB（正常 SDP/ICE 仅几 KB），
// 防止恶意客户端发送声明超大长度的畸形帧或无限续传帧打爆内存。
constexpr uint64_t kMaxWsMessageBytes = 1024 * 1024;

ParsedFrame parseWsFrame(const std::string& msg) {
    ParsedFrame result;
    const uint8_t* data = (const uint8_t*)msg.data();
    size_t len = msg.size();
    if (len < 2) return result;

    uint8_t first_byte = data[0];
    result.fin = (first_byte & 0x80) != 0;
    result.opcode = first_byte & 0x0F;

    uint64_t payload_len = data[1] & 0x7F;
    bool masked = (data[1] & 0x80) != 0;
    size_t offset = 2;

    if (payload_len == 126) {
        if (len < 4) return result;
        payload_len = (static_cast<uint64_t>(data[2]) << 8) | data[3];
        offset = 4;
    } else if (payload_len == 127) {
        if (len < 10) return result;
        payload_len = 0;
        for (int i = 0; i < 8; ++i) {
            payload_len = (payload_len << 8) | data[2 + i];
        }
        offset = 10;
    }

    // 拒绝超大的 payload（防止溢出和内存耗尽）；由调用方直接断连，不放回缓冲
    if (payload_len > kMaxWsMessageBytes) {
        LOG_WARN << "WebSocket payload " << payload_len << " exceeds max " << kMaxWsMessageBytes;
        result.tooLarge = true;
        return result;
    }

    uint8_t mask[4] = {0};
    if (masked) {
        if (len < offset + 4) return result;
        memcpy(mask, data + offset, 4);
        offset += 4;
    }

    if (static_cast<uint64_t>(len) < static_cast<uint64_t>(offset) + payload_len) {
        LOG_DEBUG << "WebSocket 帧不完整: 需要 " << (offset + payload_len)
                  << " 字节, 实际 " << len;
        return result;
    }

    result.payload.reserve(static_cast<size_t>(payload_len));
    for (uint64_t i = 0; i < payload_len; ++i) {
        result.payload += data[offset + i] ^ mask[i % 4];
    }
    result.consumed = static_cast<size_t>(offset) + static_cast<size_t>(payload_len);
    result.valid = true;
    return result;
}

// ========== 处理 WebSocket 帧（含分片重组） ==========
// 返回完整的消息内容；如果还在等待更多分片或已触发超限断连，返回空字符串
// 对于控制帧（ping/pong/close），直接在函数内处理并返回空字符串
std::string handleWsFrame(const TcpConnectionPtr& conn, const ParsedFrame& frame, bool* fatalError) {
    if (fatalError) *fatalError = false;
    if (!frame.valid) return "";

    // 控制帧处理
    if (frame.opcode == 0x8) {
        // Close frame — 回复 close 并关闭
        LOG_INFO << "收到 close 帧，关闭连接: " << conn->peerAddress().toIpPort();
        std::string closeFrame;
        closeFrame += (char)0x88;  // FIN=1, opcode=8
        closeFrame += (char)0x00;  // no payload
        conn->send(closeFrame);
        conn->shutdown();
        return "";
    }

    if (frame.opcode == 0x9) {
        // Ping — 回复 pong（浏览器 WebSocket API 自动处理 ping，此路径为自定义客户端准备）
        std::string pong;
        pong += (char)0x8A;  // FIN=1, opcode=10 (pong)
        size_t plen = frame.payload.size();
        if (plen <= 125) {
            pong += (char)plen;
        } else {
            pong += (char)126;
            pong += (char)((plen >> 8) & 0xFF);
            pong += (char)(plen & 0xFF);
        }
        pong += frame.payload;
        conn->send(pong);
        return "";
    }

    if (frame.opcode == 0xA) {
        // Pong — 心跳响应：销掉该连接欠下的 pong（原子无锁）
        if (auto ctx = GetConnContext(conn)) {
            ctx->pongPending.store(false, std::memory_order_relaxed);
        }
        return "";
    }

    // 数据帧处理（text=0x1, binary=0x2, continuation=0x0），全部在连接所属 IO 线程无锁访问
    auto ctx = GetConnContext(conn);
    if (!ctx) return "";

    if (frame.opcode == 0x0) {
        // 延续帧
        WsFrameState& st = ctx->frameState;
        if (!st.fragmenting) {
            LOG_WARN << "收到意外的延续帧，丢弃";
            return "";
        }
        if (st.buffer.size() + frame.payload.size() > kMaxWsMessageBytes) {
            LOG_WARN << "WebSocket 分片重组总长度超过上限 " << kMaxWsMessageBytes
                     << " 字节，断开连接: " << conn->peerAddress().toIpPort();
            st = WsFrameState();
            if (fatalError) *fatalError = true;
            return "";
        }
        st.buffer += frame.payload;
        if (frame.fin) {
            // 最后一个分片 — 重组完成
            std::string complete = std::move(st.buffer);
            st = WsFrameState();
            return complete;
        }
        return "";  // 还有更多分片
    }

    if (frame.opcode == 0x1 || frame.opcode == 0x2) {
        if (frame.fin) {
            // 未分片的普通消息
            return frame.payload;
        }
        // 分片消息的首帧 — 开始缓冲
        ctx->frameState.opcode = frame.opcode;
        ctx->frameState.buffer = frame.payload;
        ctx->frameState.fragmenting = true;
        return "";  // 等待后续分片
    }

    LOG_WARN << "未知 opcode: " << (int)frame.opcode;
    return "";
}

std::string wrapWsFrame(const std::string& data) {
    std::string frame;
    frame += (char)0x81;          // FIN=1, opcode=text frame
    size_t len = data.size();

    if (len <= 125) {
        frame += (char)len;
    } else if (len <= 65535) {
        frame += (char)126;
        frame += (char)((len >> 8) & 0xFF);
        frame += (char)(len & 0xFF);
    } else {
        // 支持超大 payload（>65535 字节）
        frame += (char)127;
        for (int i = 7; i >= 0; --i) {
            frame += (char)((len >> (i * 8)) & 0xFF);
        }
    }

    frame += data;
    return frame;
}

// ========== 发送 ping 帧 ==========
void sendPing(const TcpConnectionPtr& conn) {
    // Muduo 的 send() 内部有状态检查，此处不必重复检查 connected()
    if (!conn) return;
    std::string ping;
    ping += (char)0x89;  // FIN=1, opcode=9 (ping)
    ping += (char)0x00;  // no payload
    conn->send(ping);
}

// ========== 辅助函数：从房间中移除连接 ==========
// 返回"还留在房间里的人"（可能为空）。调用方在锁外给这些人广播 peer_left——
// 多人房间里必须逐个通知，而不是像以前那样只告诉"另一个人"。
std::vector<TcpConnectionPtr> removeFromRoom(const TcpConnectionPtr& conn) {
    std::vector<TcpConnectionPtr> rest;
    std::string roomId;
    {
        std::lock_guard<std::mutex> lock(g_rooms_mutex);
        std::vector<TcpConnectionPtr>* clients = RoomMembersLocked(conn, &roomId);
        if (!clients) return rest;

        clients->erase(std::find(clients->begin(), clients->end(), conn));
        SetConnRoomLocked(conn, "");  // 清掉索引缓存

        if (clients->empty()) {
            // 房间"是否存在"由数据库负责，内存里这个空壳可以立刻回收
            g_rooms.erase(roomId);
            LOG_INFO << "房间 " << roomId << " 已空，回收运行时状态";
        } else {
            rest = *clients;
            LOG_INFO << "客户端离开房间 " << roomId << "，房间仍有 "
                     << rest.size() << " 人";
        }
    }
    return rest;
}

// 背压断开慢客户端：必须用 forceClose() 而非 shutdown()。
// muduo 的 shutdown() 会等 outputBuffer 发完才真正关闭写端，对端不读数据时永远关不掉；
// forceClose() 立刻关 fd 并回收积压的发送缓冲。用 slowClosed 保证每条连接只记账一次。
void DisconnectSlowClient(const TcpConnectionPtr& target, const char* scene) {
    if (!target) return;
    auto tctx = GetConnContext(target);
    if (tctx && tctx->slowClosed.exchange(true, std::memory_order_relaxed)) {
        return;
    }
    LOG_WARN << scene << "发现慢客户端（发送缓冲积压 "
             << target->outputBuffer()->readableBytes() << " 字节，阈值 "
             << kSlowClientBytes << "），强制断开：" << target->peerAddress().toIpPort();
    g_err_count[kErrSlowClient].fetch_add(1, std::memory_order_relaxed);
    target->forceClose();
}

// 把一条消息发给一组连接（调用方保证已在锁外）。
// 慢客户端直接断开：继续往里塞只会让服务端内存跟着涨。
void BroadcastTo(const std::vector<TcpConnectionPtr>& targets,
                 const Json::Value& msg) {
    if (targets.empty()) return;
    const std::string frame = wrapWsFrame(msg.toStyledString());
    if (frame.empty()) return;
    for (const auto& t : targets) {
        if (!t || !t->connected()) continue;
        if (t->outputBuffer()->readableBytes() > kSlowClientBytes) {
            DisconnectSlowClient(t, "广播时");
            continue;
        }
        t->send(frame);
    }
}

// 有人离开（挂断 / 关页面 / 换房间）时通知房里剩下的人
void NotifyPeerLeft(const std::vector<TcpConnectionPtr>& rest,
                    const Json::Value& who, const std::string& reason) {
    if (rest.empty()) return;
    Json::Value msg;
    msg["type"] = "peer_left";
    msg["peer"] = who;
    msg["reason"] = reason;
    BroadcastTo(rest, msg);
    LOG_INFO << "已通知 " << rest.size() << " 人：对端 " << who["peerId"].asString()
             << " 离开（" << reason << "）";
}

// ========== 连接回调 ==========
void onConnection(const TcpConnectionPtr& conn) {
    if (conn->connected()) {
        // 关掉 Nagle：信令消息都是几十~几百字节的小包，且一问一答。
        // 不关的话，服务端"刚写完上一条、紧接着写转发消息"会被 Nagle 压住，
        // 等对端延迟 ACK（典型 40ms），实测 offer 转发多出 43ms。
        conn->setTcpNoDelay(true);
        conn->setContext(std::make_shared<ConnContext>());
        LOG_INFO << "新客户端连接：" << conn->peerAddress().toIpPort();
    } else {
        LOG_INFO << "客户端断开：" << conn->peerAddress().toIpPort();
        {
            std::lock_guard<std::mutex> lock(g_clients_mutex);
            g_ws_clients.erase(conn);
        }
        // 先从房间移除，并通知房里剩下的人。
        // 必须放在清理身份表之前：房间索引（ConnAuth.roomId）就存在身份表里，
        // 先擦掉它就只能退化回"遍历所有房间"；PeerJson 也要读身份。
        const Json::Value me = PeerJson(conn);
        std::vector<TcpConnectionPtr> rest = removeFromRoom(conn);
        // 清理鉴权状态
        {
            AuthShard& shard = ShardOf(conn);
            std::lock_guard<std::mutex> lock(shard.mutex);
            shard.map.erase(conn);
        }
        // rawBuffer / frameState / byeProcessed / pongPending 挂在 ConnContext 上，
        // 随 TcpConnection 析构自动释放，无需手工清理或加锁。
        // 断线不一定发过 bye，所以这里无条件通知（多人房间里是"通知所有人"）
        NotifyPeerLeft(rest, me, "disconnect");
    }
}

// ========== 辅助函数：把连接从"除 keepRoomId 之外"的房间里摘掉 ==========
// 一条连接同一时刻只能属于一个房间。keepRoomId 必须排除在外，
// 否则同房间的重复 join_room 会把正在进行的通话打断。
// 返回原房间里剩下的人（若有），调用方负责通知他们。
std::vector<TcpConnectionPtr> removeFromOtherRooms(const TcpConnectionPtr& conn,
                                                   const std::string& keepRoomId) {
    std::vector<TcpConnectionPtr> rest;
    {
        std::lock_guard<std::mutex> lock(g_rooms_mutex);
        std::string roomId;
        std::vector<TcpConnectionPtr>* clients = RoomMembersLocked(conn, &roomId);
        if (!clients || roomId == keepRoomId) return rest;

        clients->erase(std::find(clients->begin(), clients->end(), conn));
        SetConnRoomLocked(conn, "");

        LOG_INFO << "连接离开房间 " << roomId << "（切换到房间 " << keepRoomId << "）";
        if (clients->empty()) {
            g_rooms.erase(roomId);
        } else {
            rest = *clients;
        }
    }
    return rest;
}

// ========== 下行消息辅助 ==========
void sendJson(const TcpConnectionPtr& conn, const Json::Value& msg) {
    if (conn && conn->connected()) {
        conn->send(wrapWsFrame(msg.toStyledString()));
    }
}

// 入房应答。客户端只有收到 joined 才会把房间标记为"已确认"，
// 避免乐观更新导致的"界面上已进房、服务端其实没进"。
//
// 多人房间的关键变化：joined 里直接带"已经在场的人"的名单（peers 数组）。
// 新进来的人据此为每个人建一条 RTCPeerConnection 并主动发 offer，
// 老成员什么都不用做——这样建连方向始终是"新人 -> 老人"，天然没有 glare。
// ICE 配置也从 start_call 挪到这里：每人一次、按自己的身份签发。
//
// 注意：调用点在 g_rooms_mutex 之下，这里会再取身份分片锁（符合约定的加锁顺序）。
void sendJoined(const TcpConnectionPtr& conn, const std::string& roomId,
                const std::vector<TcpConnectionPtr>& members, size_t maxPeers) {
    Json::Value ack;
    ack["type"] = "joined";
    ack["roomId"] = roomId;
    ack["self"] = PeerJson(conn);
    ack["maxPeers"] = static_cast<Json::UInt>(maxPeers);

    Json::Value roster(Json::arrayValue);
    size_t others = 0;
    for (const auto& m : members) {
        if (m == conn) continue;
        roster.append(PeerJson(m));
        ++others;
    }
    ack["peers"] = roster;          // 名单（数组），不再是人数
    // peerCount 是"房里总人数"（含自己），和 maxPeers 同一口径；
    // 名单长度 = peerCount - 1。前端用 peers.length 遍历即可。
    ack["peerCount"] = static_cast<Json::UInt>(members.size());
    ack["inCall"] = (others > 0);   // 房间里已经有人 = 通话已在进行

    ConnAuth me;
    if (GetAuth(conn, &me)) {
        const Json::Value ice = buildIceServers(me);
        if (!ice.isNull()) ack["iceServers"] = ice;
    }

    sendJson(conn, ack);
}

void sendError(const TcpConnectionPtr& conn, const std::string& code,
               const std::string& message) {
    Json::Value err;
    err["type"] = "error";
    err["code"] = code;
    err["message"] = message;
    sendJson(conn, err);
}

// ========== 消息回调 ==========
void onMessage(const TcpConnectionPtr& conn, Buffer* buf, Timestamp) {
    std::string msg = buf->retrieveAllAsString();

    // 1. WebSocket 握手
    if (msg.find("GET ") != std::string::npos &&
        msg.find("Upgrade: websocket") != std::string::npos) {
        size_t key_pos = msg.find("Sec-WebSocket-Key: ");
        std::string key;
        if (key_pos != std::string::npos) {
            key_pos += 19;
            size_t key_end = msg.find("\r\n", key_pos);
            if (key_end != std::string::npos) {
                key = msg.substr(key_pos, key_end - key_pos);
                size_t start = key.find_first_not_of(" \t");
                size_t end = key.find_last_not_of(" \t");
                if (start != std::string::npos) {
                    key = key.substr(start, end - start + 1);
                }
            }
        }
        if (!key.empty()) {
            std::string accept = calcWsAcceptKey(key);
            std::string resp =
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Accept: " + accept + "\r\n\r\n";
            conn->send(resp);
            {
                std::lock_guard<std::mutex> lock(g_clients_mutex);
                g_ws_clients.insert(conn);
                LOG_INFO << "WebSocket 握手成功！当前在线：" << g_ws_clients.size();
            }
            // 分配对端 ID；需要鉴权时同时开启 5 秒倒计时（超时被定时器回收）。
            // peerId 与鉴权无关：即使 AUTH_REQUIRED=false，多人房间也要靠它指名转发。
            {
                AuthShard& shard = ShardOf(conn);
                std::lock_guard<std::mutex> lock(shard.mutex);
                ConnAuth& st = shard.map[conn];
                st.peerId = MakePeerId();
                if (g_auth_required) st.deadlineMs = NowMs() + kAuthTimeoutMs;
            }
        } else {
            conn->shutdown();
        }
        return;
    }

    // 2. 判断是否是 WebSocket 客户端
    bool is_ws_client = false;
    {
        std::lock_guard<std::mutex> lock(g_clients_mutex);
        is_ws_client = (g_ws_clients.find(conn) != g_ws_clients.end());
    }
    if (!is_ws_client) {
        // 普通 HTTP 请求
        std::string file_path = parseHttpPath(msg);

        // 运行指标接口：不走 nginx（站点配置里没有这条 location），
        // 只给本机或持有 STATS_TOKEN 的采样端用。
        if (file_path == "/stats" || file_path.compare(0, 7, "/stats?") == 0) {
            if (!statsAllowed(conn, file_path)) {
                sendHttp(conn, 403, "Forbidden", "application/json; charset=utf-8",
                         "{\"error\":\"forbidden\"}");
                return;
            }
            // reset=1：压测前清一次窗口，这样读到的就是"这一轮"的数字。
            // 鉴权通过才会走到这里，所以不会变成随便谁都能清的接口。
            if (queryParam(file_path, "reset") == "1") {
                resetStats();
                LOG_INFO << "指标窗口已重置（/stats?reset=1）";
            }
            sendHttp(conn, 200, "OK", "application/json; charset=utf-8",
                     statsJson().toStyledString());
            return;
        }

        // /metrics：给 Prometheus 抓的文本格式。鉴权规则与 /stats 完全一致，
        // 同样只监听信令端口、不经 nginx，所以外网拿不到。
        if (file_path == "/metrics" || file_path.compare(0, 9, "/metrics?") == 0) {
            if (!statsAllowed(conn, file_path)) {
                sendHttp(conn, 403, "Forbidden", "text/plain; charset=utf-8",
                         "# forbidden: 需要 ?token= 或从本机访问\n");
                return;
            }
            sendHttp(conn, 200, "OK", "text/plain; version=0.0.4; charset=utf-8",
                     metricsText());
            return;
        }

        if (file_path.find("..") != std::string::npos) {
            conn->send("HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\nConnection: close\r\n\r\nForbidden");
            conn->shutdown();
            return;
        }
        if (file_path == "/") file_path = "/index.html";
        file_path = "./static" + file_path;
        if (!fileExists(file_path)) {
            std::string content = "404 Not Found";
            std::string resp =
                "HTTP/1.1 404 Not Found\r\n"
                "Content-Type: text/plain\r\n"
                "Content-Length: " + std::to_string(content.size()) + "\r\n"
                "Connection: close\r\n\r\n" + content;
            conn->send(resp);
            conn->shutdown();
            return;
        }
        std::string content_type = "text/plain; charset=utf-8";
        size_t dot_pos = file_path.find_last_of(".");
        if (dot_pos != std::string::npos) {
            std::string ext = file_path.substr(dot_pos);
            auto it = CONTENT_TYPE.find(ext);
            if (it != CONTENT_TYPE.end()) content_type = it->second;
        }
        std::string content = readFile(file_path);
        std::string resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: " + content_type + "\r\n"
            "Content-Length: " + std::to_string(content.size()) + "\r\n"
            "Connection: close\r\n\r\n" + content;
        conn->send(resp);
        conn->shutdown();
        return;
    }

    // 3. 处理 WebSocket 消息（使用支持分片重组的处理器，完全在连接所属 IO 线程无锁运行）
    auto ctx = GetConnContext(conn);
    if (!ctx) return;
    // 先合并之前缓冲的不完整数据（TCP 分片场景）
    if (!ctx->rawBuffer.empty()) {
        msg = std::move(ctx->rawBuffer) + msg;
        ctx->rawBuffer.clear();
    }

    // 循环解析所有完整帧（处理 TCP 合并帧的场景）
    while (!msg.empty()) {
        ParsedFrame frame = parseWsFrame(msg);
        if (frame.tooLarge) {
            LOG_WARN << "收到超长 WebSocket 帧，断开连接: " << conn->peerAddress().toIpPort();
            sendError(conn, "message_too_large", "消息超过单条上限（1 MiB）");
            conn->shutdown();
            return;
        }
        if (!frame.valid) {
            // 不完整帧 → 缓冲起来等下次数据（仍限制上限，防畸形长包拖爆内存）
            if (msg.size() > kMaxWsMessageBytes + 16) {
                LOG_WARN << "原始帧缓冲超过上限，断开连接: " << conn->peerAddress().toIpPort();
                sendError(conn, "message_too_large", "消息超过单条上限（1 MiB）");
                conn->shutdown();
                return;
            }
            if (!msg.empty()) {
                ctx->rawBuffer = std::move(msg);
            }
            return;
        }

        bool frameFatal = false;
        std::string decoded = handleWsFrame(conn, frame, &frameFatal);
        msg.erase(0, frame.consumed);
        if (frameFatal) {
            sendError(conn, "message_too_large", "分片消息总长度超过上限（1 MiB）");
            conn->shutdown();
            return;
        }

        if (decoded.empty()) continue;  // 控制帧或分片等待中

        if (g_log_payload) {
            LOG_INFO << "收到消息：" << decoded;
        } else {
            LOG_DEBUG << "收到 ws 消息，长度=" << decoded.size();
        }

        Json::Value root;
        Json::Reader reader;
        if (!reader.parse(decoded, root)) {
            LOG_ERROR << "JSON 解析失败";
            g_err_count[kErrBadJson].fetch_add(1, std::memory_order_relaxed);
            continue;
        }
        std::string type = root.get("type", "").asString();
        g_msg_count[MsgKindOf(type)].fetch_add(1, std::memory_order_relaxed);

        // 限流：超过令牌桶就断开。放在解析出 type 之后，这样 /stats 的 messages
        // 计数仍能如实反映"对方在刷什么"，便于事后判断是客户端 bug 还是攻击。
        if (!AllowMessage(conn)) {
            LOG_WARN << "连接 " << conn->peerAddress().toIpPort()
                     << " 消息频率超限（" << type << "），断开";
            g_err_count[kErrRateLimited].fetch_add(1, std::memory_order_relaxed);
            sendError(conn, "rate_limited", "消息发送过于频繁");
            conn->shutdown();
            continue;
        }

        // ---------- 鉴权 ----------
        if (type == "auth") {
            if (g_jwt_secret.empty()) {
                LOG_ERROR << "收到 auth 但服务端未配置 JWT_SECRET";
                sendError(conn, "auth_unavailable", "服务端未启用鉴权");
                continue;
            }

            const std::string token = root.get("token", "").asString();
            jwt::Claims claims;
            const std::string reason = jwt::Verify(
                token, g_jwt_secret, jwt::kTypAccess,
                static_cast<int64_t>(::time(nullptr)), &claims);

            if (reason != jwt::kOk) {
                LOG_WARN << "鉴权失败 [" << reason << "] 来源 "
                         << conn->peerAddress().toIpPort();
                g_err_count[kErrAuthFail].fetch_add(1, std::memory_order_relaxed);
                sendError(conn, "invalid_token", "凭证无效或已过期");
                continue;
            }

            {
                AuthShard& shard = ShardOf(conn);
                std::lock_guard<std::mutex> lock(shard.mutex);
                ConnAuth& st = shard.map[conn];
                if (st.peerId.empty()) st.peerId = MakePeerId();  // 兜底：握手时没写上
                st.authenticated = true;
                st.userId = claims.sub;
                st.username = claims.username;
                st.displayName = claims.displayName;
                st.deadlineMs = 0;  // 已认证，取消倒计时
            }
            const std::string myPeerId = PeerIdOf(conn);

            Json::Value ok;
            ok["type"] = "auth_ok";
            ok["userId"] = static_cast<Json::Int64>(claims.sub);
            ok["username"] = claims.username;
            ok["displayName"] = claims.displayName;
            ok["peerId"] = myPeerId;  // 客户端要用它填 offer/answer/ice 的 from
            sendJson(conn, ok);

            LOG_INFO << "鉴权成功: " << claims.username
                     << " (id=" << claims.sub << ") 来源 "
                     << conn->peerAddress().toIpPort();
            continue;
        }

        // ---------- 实时房间列表 ----------
        // 只回答"现在哪个房间有几个人"。房间标题、是否加密、历史人数在 auth 服务，
        // 客户端按 roomId 合并两份数据即可。
        if (type == "list_rooms") {
            if (g_auth_required && !GetAuth(conn, nullptr)) {
                sendError(conn, "unauthorized", "请先登录");
                continue;
            }
            Json::Value arr(Json::arrayValue);
            {
                std::lock_guard<std::mutex> lock(g_rooms_mutex);
                for (auto& kv : g_rooms) {
                    if (kv.second.empty()) continue;
                    Json::Value r;
                    r["roomId"] = kv.first;
                    r["peers"] = static_cast<Json::UInt>(kv.second.size());
                    arr.append(r);
                }
            }
            Json::Value resp;
            resp["type"] = "live_rooms";
            resp["rooms"] = arr;
            sendJson(conn, resp);
            continue;
        }

        if (type == "join_room") {
            // 记录整个入房处理耗时（验签 + 找房间 + 发 joined/start_call）。
            // 这是压测里最关心的一条：房间数变多时它会因为线性扫描而变慢。
            LatencyTimer joinTimer(g_lat_join_room);
            if (g_auth_required && !GetAuth(conn, nullptr)) {
                sendError(conn, "unauthorized", "请先登录");
                continue;
            }

            // 房间的权威数据在 PostgreSQL：房间是否存在、密码对不对，
            // 都已由 auth 服务在签发 roomToken 之前校验完了。
            // 信令服务这里只做一件事：验签，取出 roomId。
            // 这样 C++ 侧不需要连数据库，也不需要知道密码。
            const std::string roomToken = root.get("roomToken", "").asString();
            jwt::Claims roomClaims;
            const std::string roomReason = jwt::Verify(
                roomToken, g_jwt_secret, jwt::kTypRoom,
                static_cast<int64_t>(::time(nullptr)), &roomClaims);
            if (roomReason != jwt::kOk) {
                LOG_WARN << "进房凭证校验失败 [" << roomReason << "] 来源 "
                         << conn->peerAddress().toIpPort();
                g_err_count[kErrInvalidRoomToken].fetch_add(1, std::memory_order_relaxed);
                sendError(conn, "invalid_room_token", "进房凭证无效或已过期，请重新加入房间");
                continue;
            }
            const std::string roomId = roomClaims.room;

            // 1) 重新加入房间 = 新一次通话的开始，必须清除这条连接的历史挂断标记。
            // 否则连接复用（挂断后再次加入同一房间）时，第二次 bye 会被当成
            // "重复请求"丢弃，连接永久留在房间里，之后该房间一直报"房间已满"。
            ctx->byeProcessed = false;

            // 2) 一条连接只能属于一个房间：先从其它房间摘掉，并通知那边剩下的人
            const Json::Value meJson = PeerJson(conn);
            std::vector<TcpConnectionPtr> oldRest = removeFromOtherRooms(conn, roomId);
            NotifyPeerLeft(oldRest, meJson, "switch");

            std::lock_guard<std::mutex> lock(g_rooms_mutex);

            // 运行时房间：auth 服务已经授权过，第一次有人进来时创建即可。
            // 空房间在最后一个人离开时立即回收——房间"是否存在"由数据库负责，
            // 内存里不需要保留空壳（也就不再需要宽限期）。
            auto& clients = g_rooms[roomId];

            // 同一连接重复 join 同一房间时保持幂等：否则 clients 里会出现两个相同连接，
            // 房间人数会虚高、最后一个人可能永远等不到 peer_left。
            if (std::find(clients.begin(), clients.end(), conn) != clients.end()) {
                LOG_INFO << "连接已在房间 " << roomId << " 中，忽略重复 join_room";
                sendJoined(conn, roomId, clients, g_max_room_peers);
                continue;
            }

            if (clients.size() >= g_max_room_peers) {
                LOG_INFO << "房间 " << roomId << " 已满（" << clients.size() << "/"
                         << g_max_room_peers << "），拒绝加入";
                g_err_count[kErrRoomFull].fetch_add(1, std::memory_order_relaxed);
                sendError(conn, "room_full", "房间已满");
                continue;
            }

            clients.push_back(conn);
            SetConnRoomLocked(conn, roomId);  // 记进索引，转发/离开就不用再遍历所有房间
            LOG_INFO << "客户端 " << conn->peerAddress().toIpPort()
                     << " 加入房间 " << roomId << "，当前人数 " << clients.size()
                     << "/" << g_max_room_peers;

            // 给新人的 joined：里面带"已经在场的人"的名单，
            // 新人据此为每个人建一条 PeerConnection 并主动发 offer。
            // 不再有 start_call——建连方向永远是"后进来的 -> 先进来的"。
            sendJoined(conn, roomId, clients, g_max_room_peers);

            // 已经在场的人收到 peer_joined 后只需要等着收 offer（被动方）
            if (clients.size() > 1) {
                Json::Value joinedMsg;
                joinedMsg["type"] = "peer_joined";
                joinedMsg["peer"] = meJson;
                const std::string frame = wrapWsFrame(joinedMsg.toStyledString());
                for (const auto& c : clients) {
                    if (c != conn && c->connected()) c->send(frame);
                }
                LOG_INFO << "已向 " << (clients.size() - 1) << " 人广播 peer_joined（"
                         << meJson["displayName"].asString() << "）";
            }
            continue;
        }

        // 文字聊天：服务端只做两件事——限长 + 转发。服务端不存历史，
        // 客户端只保留本次通话的最近 100 条（刷新即清）。
        // fwd 是"转发用的消息体"：定向消息直接原样转发字节，扇出消息才有必要重拼。
        Json::Value fwd = root;
        if (type == "chat") {
            if (!root["text"].isString() || root["text"].asString().empty()) {
                sendError(conn, "bad_request", "chat 消息缺少 text");
                continue;
            }
            const std::string rawText = root["text"].asString();
            const std::string text = TruncateUtf8(rawText, kMaxChatChars);
            if (text.size() != rawText.size()) {
                LOG_INFO << "chat 文本超长被截断：" << rawText.size()
                         << " 字节 -> " << text.size() << " 字节";
            }
            // 重新组包再转发：只透传 type 与 text，避免客户端塞别的字段进来
            fwd = Json::Value();
            fwd["type"] = "chat";
            fwd["text"] = text;
        }

        // ===== 转发 =====
        // 两种模式：
        //   1) 定向（offer/answer/ice）：必须带 to=<对端 peerId>，只投递给那一个人；
        //      客户端同时带 from=<自己的 peerId>，服务端核对后**原样转发字节**。
        //      ICE 是高频消息（每个连接 4 条/秒），不重新解析/拼装 JSON 能省一笔。
        //   2) 扇出（chat/video_mute/mic_mute）：发给房里除自己以外的所有人，
        //      from 由服务端补上（客户端填了也不采信）。
        const bool addressed = (type == "offer" || type == "answer" || type == "ice");
        const bool fanout = (type == "chat" || type == "video_mute" || type == "mic_mute");
        if (addressed || fanout) {
            // 转发耗时：找目标（走房间索引，O(最终人数≤8)）+ 组帧 + 投递。
            LatencyTimer forwardTimer(g_lat_forward);

            const std::string myPeerId = PeerIdOf(conn);
            if (myPeerId.empty()) {
                LOG_WARN << "未认证连接试图转发 " << type << "，丢弃";
                continue;
            }

            if (addressed) {
                const std::string to = root.get("to", "").asString();
                const std::string from = root.get("from", "").asString();
                if (to.empty() || from != myPeerId) {
                    sendError(conn, "bad_request",
                              "转发消息必须带 to，且 from 必须等于自己的 peerId");
                    continue;
                }
                TcpConnectionPtr target = nullptr;
                {
                    std::lock_guard<std::mutex> lock(g_rooms_mutex);
                    std::string roomId;
                    std::vector<TcpConnectionPtr>* clients =
                        RoomMembersLocked(conn, &roomId);
                    if (clients) {
                        for (auto& c : *clients) {
                            if (c == conn) continue;
                            if (PeerIdOf(c) == to) {
                                target = c;
                                break;
                            }
                        }
                    }
                }
                if (!target || !target->connected()) {
                    LOG_INFO << "定向转发的目标 " << to << " 已不在房间里，通知发送方";
                    sendError(conn, "peer_not_found", "对端已离开");
                    continue;
                }
                // 背压：对端积压太多说明它读得太慢（或者连接已经半死不活）。
                // 继续往里塞只会让服务端内存跟着涨，所以直接强制断开它。
                const size_t backlog = target->outputBuffer()->readableBytes();
                if (backlog > kSlowClientBytes) {
                    DisconnectSlowClient(target, "定向转发时");
                    continue;
                }
                if (g_log_payload) {
                    LOG_INFO << "转发 " << type << " -> " << to << " 长度=" << decoded.size();
                } else {
                    LOG_DEBUG << "转发 " << type << " 长度=" << decoded.size();
                }
                const std::string frameData = wrapWsFrame(decoded);
                if (frameData.empty()) {
                    LOG_ERROR << "wrapWsFrame 生成空帧，丢弃消息，原始数据长度=" << decoded.size();
                } else {
                    target->send(frameData);
                }
            } else {
                fwd["from"] = myPeerId;
                std::vector<TcpConnectionPtr> targets;
                {
                    std::lock_guard<std::mutex> lock(g_rooms_mutex);
                    std::string roomId;
                    std::vector<TcpConnectionPtr>* clients =
                        RoomMembersLocked(conn, &roomId);
                    if (clients) {
                        for (auto& c : *clients) {
                            if (c != conn) targets.push_back(c);
                        }
                    }
                }
                LOG_DEBUG << "扇出 " << type << " 给 " << targets.size() << " 人";
                BroadcastTo(targets, fwd);
            }
            continue;
        }

        if (type == "bye" || type == "leave_room") {
            // 多人房间里"挂断"就是"离开房间"：拆掉自己和所有人的连接，
            // 通知剩下的人，然后回到侧边栏。房间本身留在数据库里，随时能再进。
            // bye 保留为别名——老页面/老脚本还在发它。
            LOG_INFO << "客户端 " << conn->peerAddress().toIpPort() << " 请求离开房间（"
                     << type << "）";
            if (ctx->byeProcessed) {
                LOG_WARN << "连接 " << conn->peerAddress().toIpPort()
                         << " 的 bye/leave_room 已处理过，忽略重复请求";
                continue;
            }
            ctx->byeProcessed = true;
            const Json::Value meJson = PeerJson(conn);
            std::vector<TcpConnectionPtr> rest = removeFromRoom(conn);
            if (conn && conn->connected()) {
                Json::Value ackMsg;
                ackMsg["type"] = "bye_ack";
                conn->send(wrapWsFrame(ackMsg.toStyledString()));
                LOG_INFO << "发送 bye_ack 给 " << conn->peerAddress().toIpPort();
            }
            NotifyPeerLeft(rest, meJson, type == "leave_room" ? "left" : "bye");
            continue;
        }
    }
}

// ========== 日志输出 ==========
AsyncLogging* g_asyncLog = nullptr;

void logOutput(const char* msg, int len) {
    // 同时输出到 stdout 和日志文件
    fwrite(msg, 1, len, stdout);
    fflush(stdout);
    if (g_asyncLog) {
        g_asyncLog->append(msg, len);
    }
}

// ========== 优雅下线（SIGTERM / SIGINT）==========
// systemctl restart / stop 发的是 SIGTERM。不接管的话进程立刻消失，
// 客户端只看到 TCP 断开、界面上什么都没变，用户会以为是自己网断了。
// 做法：信号处理器里只往自管道写一个字节（handler 里只能调异步信号安全的函数），
// 真正的收尾交给 EventLoop 线程。
int g_signalPipe[2] = {-1, -1};

void OnSignal(int sig) {
    const char c = static_cast<char>(sig);
    const ssize_t n = ::write(g_signalPipe[1], &c, 1);
    (void)n;  // 管道满/被中断都无所谓，收到一次就够
}

void StartGracefulShutdown(EventLoop* loop) {
    static std::atomic<bool> started(false);
    bool expected = false;
    if (!started.compare_exchange_strong(expected, true)) return;

    LOG_INFO << "收到退出信号，开始优雅下线（广播 server_shutdown 后退出）";

    std::vector<TcpConnectionPtr> clients;
    {
        std::lock_guard<std::mutex> lock(g_clients_mutex);
        clients.assign(g_ws_clients.begin(), g_ws_clients.end());
    }

    Json::Value msg;
    msg["type"] = "server_shutdown";
    msg["reason"] = "restart";
    msg["retryAfterMs"] = 3000;
    const std::string frame = wrapWsFrame(msg.toStyledString());
    size_t sent = 0;
    for (auto& conn : clients) {
        if (!conn || !conn->connected()) continue;
        conn->send(frame);
        ++sent;
    }
    LOG_INFO << "已通知 " << sent << " 个连接，200ms 后关闭";

    // 先等 200ms 让 send 出去的字节真正刷到网卡，再断开、再退出。
    loop->runAfter(0.2, [loop, clients]() {
        for (auto& conn : clients) {
            if (conn && conn->connected()) conn->shutdown();
        }
        loop->runAfter(0.2, [loop]() { loop->quit(); });
    });
}

// ========== 主函数 ==========
int main() {
    // 文件日志
    AsyncLogging asyncLog("webrtc_server", 100 * 1024 * 1024);  // 100MB 滚动
    asyncLog.start();
    g_asyncLog = &asyncLog;
    Logger::setOutput(logOutput);
    Logger::setLogLevel(Logger::INFO);

    // 加载 TURN 配置
    if (!loadTurnConfig("turn_config.json")) {
        LOG_WARN << "未找到 turn_config.json（请从 turn_config.example.json 复制）";
        LOG_WARN << "将不下发 ICE 配置，前端会退回内置的 STUN，无 TURN 中继";
    }

    // 加载鉴权配置（环境变量）
    //   JWT_SECRET     与 auth 服务共享的 HS256 密钥，长度 ≥32 字节
    //   AUTH_REQUIRED  默认 true；设为 false 可临时退回"匿名入房"（回滚阀门）
    if (const char* secret = ::getenv("JWT_SECRET")) {
        g_jwt_secret = secret;
    }
    if (const char* v = ::getenv("AUTH_REQUIRED")) {
        const std::string flag(v);
        g_auth_required = !(flag == "false" || flag == "0" || flag == "no");
    }
    // 指标接口的访问令牌：配了就只认 token，没配就只允许本机访问。
    if (const char* t = ::getenv("STATS_TOKEN")) {
        g_stats_token = t;
    }
    // 是否把消息原文打进日志（默认关，见 g_log_payload 的注释）
    if (const char* p = ::getenv("LOG_PAYLOAD")) {
        const std::string flag(p);
        g_log_payload = (flag == "1" || flag == "true" || flag == "yes");
    }
    // 房间人数上限：Mesh 下每多一个人，各端上行就要多一路，4~6 是实用区间。
    // 默认 4；允许调到 2~8，超出范围直接夹紧（不报错，避免部署时配错起不来）。
    if (const char* n = ::getenv("MAX_ROOM_PEERS")) {
        const int v = ::atoi(n);
        if (v >= 2 && v <= 8) {
            g_max_room_peers = static_cast<size_t>(v);
        } else {
            LOG_WARN << "MAX_ROOM_PEERS=" << n << " 不在 2~8 内，仍用默认值 "
                     << g_max_room_peers;
        }
    }
    if (g_auth_required) {
        if (g_jwt_secret.size() < 32) {
            LOG_ERROR << "JWT_SECRET 未设置或过短（需 ≥32 字节），且 AUTH_REQUIRED 未关闭";
            LOG_ERROR << "请设置环境变量后重启；调试时可临时设 AUTH_REQUIRED=false";
            return 1;
        }
        LOG_INFO << "鉴权已开启：WebSocket 建连后 5 秒内必须发送 auth";
    } else {
        LOG_WARN << "鉴权已关闭（AUTH_REQUIRED=false），任何人可直接 join_room，仅用于调试";
    }

    // 监听地址：支持 SIGNALING_LISTEN（格式 ip:port 或 :port，默认 0.0.0.0:8888）。
    // 生产环境经 nginx 反代时推荐设为 127.0.0.1:8888 收口暴露面；跨机压测或局域网调试可用 0.0.0.0:8888。
    std::string listenIp = "0.0.0.0";
    uint16_t listenPort = static_cast<uint16_t>(PORT);
    if (const char* listenEnv = ::getenv("SIGNALING_LISTEN")) {
        const std::string spec(listenEnv);
        if (!spec.empty()) {
            const size_t colon = spec.rfind(':');
            if (colon == std::string::npos || colon + 1 >= spec.size()) {
                LOG_ERROR << "SIGNALING_LISTEN 格式非法（期望 ip:port，例如 127.0.0.1:8888）：" << spec;
                return 1;
            }
            const std::string host = spec.substr(0, colon);
            const int port = ::atoi(spec.substr(colon + 1).c_str());
            if (port <= 0 || port > 65535) {
                LOG_ERROR << "SIGNALING_LISTEN 端口非法：" << spec;
                return 1;
            }
            listenIp = host.empty() ? "0.0.0.0" : host;
            listenPort = static_cast<uint16_t>(port);
        }
    }

    EventLoop loop;
    InetAddress addr = (listenIp == "0.0.0.0")
        ? InetAddress(listenPort)
        : InetAddress(listenIp, listenPort);
    TcpServer server(&loop, addr, "VideoCallServer");
    server.setConnectionCallback(onConnection);
    server.setMessageCallback(onMessage);
    server.setThreadNum(4);
    server.start();

    // 接管 SIGTERM / SIGINT：systemd 的 stop/restart 走这条路。
    if (::pipe(g_signalPipe) == 0) {
        ::fcntl(g_signalPipe[0], F_SETFL, O_NONBLOCK);
        ::fcntl(g_signalPipe[1], F_SETFL, O_NONBLOCK);
        // 故意用 new 并一直持有：这个 Channel 要活到进程结束，
        // 用栈对象会在 main 返回后先析构、晚于 EventLoop，反而危险。
        auto* sigChannel = new Channel(&loop, g_signalPipe[0]);
        sigChannel->setReadCallback([&loop](Timestamp) {
            char c;
            while (::read(g_signalPipe[0], &c, 1) > 0) {
            }
            StartGracefulShutdown(&loop);
        });
        sigChannel->enableReading();
        ::signal(SIGTERM, OnSignal);
        ::signal(SIGINT, OnSignal);
    } else {
        LOG_WARN << "建立信号自管道失败，SIGTERM 将按默认行为直接退出";
    }

    // 鉴权超时回收：每秒扫一次，把"建连后 5 秒内没发 auth"的连接关掉。
    // 目的是防止有人只挂连接不认证、白占服务端资源。
    loop.runEvery(1.0, []() {
        std::vector<TcpConnectionPtr> expired;
        const int64_t now = NowMs();
        for (int i = 0; i < kAuthShards; ++i) {
            std::lock_guard<std::mutex> lock(g_auth_shards[i].mutex);
            for (auto& kv : g_auth_shards[i].map) {
                if (!kv.second.authenticated && kv.second.deadlineMs > 0 &&
                    now > kv.second.deadlineMs) {
                    expired.push_back(kv.first);
                }
            }
        }
        // 注意：必须在释放分片锁之后再关闭连接，
        // 否则 onConnection 里再去取分片锁会自死锁。
        for (auto& conn : expired) {
            if (!conn || !conn->connected()) continue;
            LOG_INFO << "鉴权超时，关闭连接: " << conn->peerAddress().toIpPort();
            g_err_count[kErrAuthTimeout].fetch_add(1, std::memory_order_relaxed);
            sendError(conn, "auth_timeout", "建连后 5 秒内未发送 auth");
            conn->shutdown();
        }
    });

    // 定时心跳：每 30 秒向所有 WebSocket 客户端发送 ping，并回收半开连接。
    // 策略（两轮判定，最坏 60 秒回收）：
    //   第 N 轮  ping，并记账"欠一个 pong"
    //   第 N+1 轮  若仍欠着 pong => 客户端已失联，forceClose 回收
    //   收到 pong 则销账
    // 先拷贝连接列表再释放锁，避免在持有锁时调用 conn->send() 导致竞态。
    loop.runEvery(30.0, []() {
        std::vector<TcpConnectionPtr> clients;
        {
            std::lock_guard<std::mutex> lock(g_clients_mutex);
            clients.assign(g_ws_clients.begin(), g_ws_clients.end());
        }

        std::vector<TcpConnectionPtr> alive;
        std::vector<TcpConnectionPtr> timeout;
        for (auto& conn : clients) {
            auto ctx = GetConnContext(conn);
            if (!ctx) continue;
            // exchange(true)：若原本已欠一个 pong，说明连续两轮无响应 → 回收半开连接
            if (ctx->pongPending.exchange(true, std::memory_order_relaxed)) {
                timeout.push_back(conn);
            } else {
                alive.push_back(conn);
            }
        }

        for (auto& conn : alive) {
            sendPing(conn);
        }
        for (auto& conn : timeout) {
            LOG_WARN << "心跳超时（30 秒未回 pong），回收半开连接："
                     << conn->peerAddress().toIpPort();
            conn->forceClose();
        }
    });

    LOG_INFO << "=====================================";
    LOG_INFO << "Muduo 视频通话服务器已启动！";
    LOG_INFO << "监听地址：" << listenIp << ":" << listenPort;
    LOG_INFO << "静态文件目录：./static/";
    if (!g_turn_config.isNull()) {
        LOG_INFO << "ICE 配置：从 turn_config.json 动态下发"
                 << (g_turn_config.get("secret", "").asString().empty() ? "（静态凭据）"
                                                                        : "（临时凭据）");
    }
    LOG_INFO << "房间人数上限：" << g_max_room_peers << " 人（MAX_ROOM_PEERS 可调，2~8）";
    LOG_INFO << "WebSocket 心跳：每 30 秒 ping，连续两次无 pong 回收连接";
    LOG_INFO << "鉴权：" << (g_auth_required ? "开启（需在 5 秒内 auth）" : "关闭（匿名模式）");
    LOG_INFO << "指标接口：/stats（JSON）、/metrics（Prometheus 文本）"
             << (g_stats_token.empty() ? "，仅本机可访问" : "，需要 STATS_TOKEN");
    LOG_INFO << "消息日志：" << (g_log_payload ? "含消息原文（LOG_PAYLOAD=1）"
                                               : "只记类型与长度（LOG_PAYLOAD=1 可打开）");
    LOG_INFO << "优雅下线：收到 SIGTERM/SIGINT 会先通知客户端再退出";
    LOG_INFO << "=====================================";

    loop.loop();
    return 0;
}
