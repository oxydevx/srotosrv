#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>
#include <functional>

namespace smt::mtproto {

// Supports MTProto TCP transports: abridged, intermediate.
// Detect by first bytes.

enum class TransportKind { Unknown, Abridged, Intermediate };

struct TransportState {
    TransportKind kind = TransportKind::Unknown;
    std::vector<uint8_t> inbuf;
};

class Transport {
public:
    TransportState st;
    // Feed raw TCP bytes. Emits complete MTProto payload frames.
    void feed(const uint8_t* data, size_t len, const std::function<void(const uint8_t*, size_t)>& on_frame);
    // Encode payload for sending.
    std::vector<uint8_t> encode(const uint8_t* payload, size_t len) const;
};

} // namespace smt::mtproto
