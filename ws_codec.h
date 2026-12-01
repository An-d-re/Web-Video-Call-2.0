#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

// WebSocket（RFC 6455）编解码与加密辅助：
//   - Base64 / WebSocket 握手 Sec-WebSocket-Accept 计算 / TURN REST API HMAC-SHA1
//   - 单帧解析（含 1 MiB 长度上限防 DoS）、文本帧封装、控制帧封装
//   - 分片重组状态结构（挂在连接级 ConnContext 上）

// 单帧、分片重组总长与单连接原始字节缓冲统一限制在 1 MiB（正常 SDP/ICE 仅几 KB），
// 防止恶意客户端发送声明超大长度的畸形帧或无限续传帧打爆内存。
constexpr uint64_t kMaxWsMessageBytes = 1024 * 1024;

struct WsFrameState {
    std::string buffer;        // 已累积的 payload 数据
    uint8_t opcode = 0;        // 首帧的 opcode（0x1=text, 0x2=binary）
    bool fragmenting = false;  // 是否正在接收分片
};

struct ParsedFrame {
    std::string payload;
    uint8_t opcode = 0;
    bool fin = true;
    bool valid = false;
    bool tooLarge = false;
    size_t consumed = 0;       // 该帧消耗的原始字节数（含头部和 mask）
};

std::string base64Encode(const unsigned char* buffer, size_t length);
std::string calcWsAcceptKey(const std::string& key);
std::string hmacSha1Base64(const std::string& key, const std::string& data);

ParsedFrame parseWsFrame(const std::string& msg);
std::string wrapWsFrame(const std::string& data);
std::string buildWsCloseFrame();
std::string buildWsPingFrame();
std::string buildWsPongFrame(const std::string& payload);
