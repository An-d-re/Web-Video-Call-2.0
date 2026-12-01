#include "metrics.h"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <dirent.h>
#include <fstream>
#include <sstream>
#include <unistd.h>
#include <utility>

namespace {

const char* const kMsgNames[kMsgKindCount] = {
    "auth", "join_room", "offer", "answer", "ice",
    "bye", "leave_room", "video_mute", "mic_mute", "list_rooms",
    "chat", "other"
};

const char* const kErrNames[kErrKindCount] = {
    "auth_fail", "auth_timeout", "room_full", "invalid_room_token", "bad_json",
    "rate_limited", "slow_client"
};

// 延迟直方图桶边界（微秒）
const uint64_t kLatBucketUs[kLatBucketCount - 1] = {
    100, 250, 500, 1000, 2500, 5000, 10000, 25000, 50000
};

Json::Value histJson(const LatencyHist& h) {
    Json::Value v;
    v["p50"] = static_cast<Json::UInt64>(h.percentile(50));
    v["p95"] = static_cast<Json::UInt64>(h.percentile(95));
    v["p99"] = static_cast<Json::UInt64>(h.percentile(99));
    v["max"] = static_cast<Json::UInt64>(h.maxUs.load(std::memory_order_relaxed));
    v["samples"] = static_cast<Json::UInt64>(h.count.load(std::memory_order_relaxed));
    return v;
}

std::string fmtMetricValue(double v, int precision) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%.*f", precision, v);
    return std::string(buf);
}

}  // namespace

const int64_t g_startedAtSec = static_cast<int64_t>(::time(nullptr));
std::atomic<uint64_t> g_msg_count[kMsgKindCount];
std::atomic<uint64_t> g_err_count[kErrKindCount];
LatencyHist g_lat_join_room;
LatencyHist g_lat_forward;

LatencyHist::LatencyHist() : count(0), maxUs(0) {
    for (int i = 0; i < kLatBucketCount; ++i) buckets[i].store(0);
}

void LatencyHist::add(uint64_t us) {
    int i = 0;
    while (i < kLatBucketCount - 1 && us > kLatBucketUs[i]) ++i;
    buckets[i].fetch_add(1, std::memory_order_relaxed);
    count.fetch_add(1, std::memory_order_relaxed);
    uint64_t cur = maxUs.load(std::memory_order_relaxed);
    while (us > cur && !maxUs.compare_exchange_weak(cur, us, std::memory_order_relaxed)) {
    }
}

uint64_t LatencyHist::percentile(double p) const {
    const uint64_t total = count.load(std::memory_order_relaxed);
    if (total == 0) return 0;
    uint64_t target = static_cast<uint64_t>(total * p / 100.0);
    if (target == 0) target = 1;
    uint64_t cum = 0;
    for (int i = 0; i < kLatBucketCount; ++i) {
        cum += buckets[i].load(std::memory_order_relaxed);
        if (cum >= target) {
            if (i == kLatBucketCount - 1) return maxUs.load(std::memory_order_relaxed);
            return kLatBucketUs[i];
        }
    }
    return maxUs.load(std::memory_order_relaxed);
}

uint64_t NowUs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<microseconds>(steady_clock::now().time_since_epoch()).count());
}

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

Json::Value buildStatsJson(const MetricsSnapshot& snap) {
    Json::Value root;
    root["uptimeSeconds"] = static_cast<Json::Int64>(::time(nullptr) - g_startedAtSec);
    root["pid"] = static_cast<Json::Int>(::getpid());

    root["connections"]["ws"] = static_cast<Json::UInt>(snap.wsCount);
    root["connections"]["authed"] = static_cast<Json::UInt>(snap.authedCount);
    root["connections"]["unauthenticated"] = static_cast<Json::UInt>(
        snap.wsCount > snap.authedCount ? snap.wsCount - snap.authedCount : 0);

    root["rooms"]["total"] = static_cast<Json::UInt>(snap.roomTotal);
    root["rooms"]["full"] = static_cast<Json::UInt>(snap.roomFull);
    root["rooms"]["members"] = static_cast<Json::UInt>(snap.roomMembers);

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

std::string buildMetricsText(const MetricsSnapshot& snap) {
    const int64_t uptime = static_cast<int64_t>(::time(nullptr)) - g_startedAtSec;

    std::ostringstream out;
    out << "# HELP webrtc_uptime_seconds 服务启动至今的秒数\n"
           "# TYPE webrtc_uptime_seconds gauge\n"
           "webrtc_uptime_seconds " << uptime << "\n";

    out << "# HELP webrtc_connections 当前连接数（按鉴权状态区分）\n"
           "# TYPE webrtc_connections gauge\n"
           "webrtc_connections{state=\"ws\"} " << snap.wsCount << "\n"
           "webrtc_connections{state=\"authed\"} " << snap.authedCount << "\n"
           "webrtc_connections{state=\"unauthenticated\"} "
        << (snap.wsCount > snap.authedCount ? snap.wsCount - snap.authedCount : 0) << "\n";

    out << "# HELP webrtc_rooms 当前房间数\n"
           "# TYPE webrtc_rooms gauge\n"
           "webrtc_rooms{state=\"total\"} " << snap.roomTotal << "\n"
           "webrtc_rooms{state=\"full\"} " << snap.roomFull << "\n";

    out << "# HELP webrtc_room_members 所有房间里的成员总数（一个人只算一次）\n"
           "# TYPE webrtc_room_members gauge\n"
           "webrtc_room_members " << snap.roomMembers << "\n";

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
