#include "ws_codec.h"

#include <cstring>

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include <muduo/base/Logging.h>

std::string base64Encode(const unsigned char* buffer, size_t length) {
    BIO* bio = BIO_new(BIO_s_mem());
    BIO* b64 = BIO_new(BIO_f_base64());
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_push(b64, bio);
    BIO_write(b64, buffer, static_cast<int>(length));
    BIO_flush(b64);
    BUF_MEM* bufferPtr = nullptr;
    BIO_get_mem_ptr(bio, &bufferPtr);
    BIO_set_close(bio, BIO_NOCLOSE);
    BIO_free_all(b64);
    return std::string(bufferPtr->data, bufferPtr->length);
}

std::string calcWsAcceptKey(const std::string& key) {
    const std::string magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const std::string combined = key + magic;
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1(reinterpret_cast<const unsigned char*>(combined.c_str()), combined.size(), hash);
    return base64Encode(hash, SHA_DIGEST_LENGTH);
}

// coturn 配 use-auth-secret + static-auth-secret 后的 TURN REST API 凭据格式：
//   username   = "<过期时间戳(秒)>:<任意标识>"
//   credential = base64( HMAC-SHA1( static-auth-secret, username ) )
std::string hmacSha1Base64(const std::string& key, const std::string& data) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digestLen = 0;
    HMAC(EVP_sha1(),
         key.data(), static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char*>(data.data()), data.size(),
         digest, &digestLen);
    return base64Encode(digest, digestLen);
}

ParsedFrame parseWsFrame(const std::string& msg) {
    ParsedFrame result;
    const uint8_t* data = reinterpret_cast<const uint8_t*>(msg.data());
    const size_t len = msg.size();
    if (len < 2) return result;

    const uint8_t first_byte = data[0];
    result.fin = (first_byte & 0x80) != 0;
    result.opcode = first_byte & 0x0F;

    uint64_t payload_len = data[1] & 0x7F;
    const bool masked = (data[1] & 0x80) != 0;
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
        std::memcpy(mask, data + offset, 4);
        offset += 4;
    }

    if (static_cast<uint64_t>(len) < static_cast<uint64_t>(offset) + payload_len) {
        LOG_DEBUG << "WebSocket 帧不完整: 需要 " << (offset + payload_len)
                  << " 字节, 实际 " << len;
        return result;
    }

    result.payload.reserve(static_cast<size_t>(payload_len));
    for (uint64_t i = 0; i < payload_len; ++i) {
        result.payload += static_cast<char>(data[offset + i] ^ mask[i % 4]);
    }
    result.consumed = static_cast<size_t>(offset) + static_cast<size_t>(payload_len);
    result.valid = true;
    return result;
}

std::string wrapWsFrame(const std::string& data) {
    std::string frame;
    frame += static_cast<char>(0x81);  // FIN=1, opcode=text frame
    const size_t len = data.size();

    if (len <= 125) {
        frame += static_cast<char>(len);
    } else if (len <= 65535) {
        frame += static_cast<char>(126);
        frame += static_cast<char>((len >> 8) & 0xFF);
        frame += static_cast<char>(len & 0xFF);
    } else {
        frame += static_cast<char>(127);
        for (int i = 7; i >= 0; --i) {
            frame += static_cast<char>((len >> (i * 8)) & 0xFF);
        }
    }

    frame += data;
    return frame;
}

std::string buildWsCloseFrame() {
    std::string f;
    f += static_cast<char>(0x88);  // FIN=1, opcode=8 (close)
    f += static_cast<char>(0x00);
    return f;
}

std::string buildWsPingFrame() {
    std::string f;
    f += static_cast<char>(0x89);  // FIN=1, opcode=9 (ping)
    f += static_cast<char>(0x00);
    return f;
}

std::string buildWsPongFrame(const std::string& payload) {
    std::string pong;
    pong += static_cast<char>(0x8A);  // FIN=1, opcode=10 (pong)
    const size_t plen = payload.size();
    if (plen <= 125) {
        pong += static_cast<char>(plen);
    } else {
        pong += static_cast<char>(126);
        pong += static_cast<char>((plen >> 8) & 0xFF);
        pong += static_cast<char>(plen & 0xFF);
    }
    pong += payload;
    return pong;
}
