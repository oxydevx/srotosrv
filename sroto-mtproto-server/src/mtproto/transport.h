#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>
#include <functional>
#include <openssl/evp.h>

namespace smt::mtproto {

enum class TransportKind { Unknown, Abridged, Intermediate };

struct TransportState {
    TransportKind kind = TransportKind::Unknown;
    std::vector<uint8_t> inbuf;
    bool obfuscated = false;
    EVP_CIPHER_CTX* dec_ctx = nullptr;
    EVP_CIPHER_CTX* enc_ctx = nullptr;
};

class Transport {
public:
    TransportState st;
    ~Transport();
    void feed(const uint8_t* data, size_t len, const std::function<void(const uint8_t*, size_t)>& on_frame);
    std::vector<uint8_t> encode(const uint8_t* payload, size_t len);
private:
    void process_frames(const std::function<void(const uint8_t*, size_t)>& on_frame);
};

} // namespace smt::mtproto
