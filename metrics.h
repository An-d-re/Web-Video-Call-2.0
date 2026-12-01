#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

#include <json/json.h>

// 运行指标模块（/stats JSON 与 /metrics Prometheus 文本）：
//   - 热路径仅做原子计数与固定分桶直方图记录，无锁无内存分配
//   - 采样时由调用方传入瞬时连接/房间快照，解耦 muduo 与房间数据结构

enum MsgKind {
    kMsgAuth = 0, kMsgJoinRoom, kMsgOffer, kMsgAnswer, kMsgIce,
    kMsgBye, kMsgLeaveRoom, kMsgVideoMute, kMsgMicMute, kMsgListRooms,
    kMsgChat, kMsgOther, kMsgKindCount
};

enum ErrKind {
    kErrAuthFail = 0, kErrAuthTimeout, kErrRoomFull, kErrInvalidRoomToken,
    kErrBadJson, kErrRateLimited, kErrSlowClient, kErrKindCount
};

constexpr int kLatBucketCount = 10;  // 前 9 个是上界，最后一个是 "> 50ms"

struct LatencyHist {
    std::atomic<uint64_t> buckets[kLatBucketCount];
    std::atomic<uint64_t> count;
    std::atomic<uint64_t> maxUs;

    LatencyHist();
    void add(uint64_t us);
    uint64_t percentile(double p) const;
};

uint64_t NowUs();

// RAII：离开作用域（包括 continue / return）时自动记一条耗时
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

// 采样时刻的连接与房间瞬时状态快照
struct MetricsSnapshot {
    size_t wsCount = 0;
    size_t authedCount = 0;
    size_t roomTotal = 0;
    size_t roomFull = 0;
    size_t roomMembers = 0;
};

extern const int64_t g_startedAtSec;
extern std::atomic<uint64_t> g_msg_count[kMsgKindCount];
extern std::atomic<uint64_t> g_err_count[kErrKindCount];
extern LatencyHist g_lat_join_room;
extern LatencyHist g_lat_forward;

MsgKind MsgKindOf(const std::string& type);
double readRssMb();
int countOpenFds();
void resetStats();

Json::Value buildStatsJson(const MetricsSnapshot& snap);
std::string buildMetricsText(const MetricsSnapshot& snap);
