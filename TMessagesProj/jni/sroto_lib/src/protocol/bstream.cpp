#include "srts/protocol/bstream.h"

#include <algorithm>

namespace srts::proto {

bool write_u8(MutableBytes& buf, uint8_t v) noexcept {
    if (buf.empty()) return false;
    buf[0] = static_cast<Byte>(v);
    buf = buf.subspan(1);
    return true;
}

bool write_u16(MutableBytes& buf, uint16_t v) noexcept {
    if (buf.size() < 2) return false;
    buf[0] = static_cast<Byte>((v >> 8) & 0xFF);
    buf[1] = static_cast<Byte>(v & 0xFF);
    buf = buf.subspan(2);
    return true;
}

bool write_u64(MutableBytes& buf, uint64_t v) noexcept {
    if (buf.size() < 8) return false;
    for (int i = 7; i >= 0; --i) {
        buf[7 - i] = static_cast<Byte>((v >> (i * 8)) & 0xFF);
    }
    buf = buf.subspan(8);
    return true;
}

bool read_u8(Bytes& buf, uint8_t& v) noexcept {
    if (buf.empty()) return false;
    v = static_cast<uint8_t>(buf[0]);
    buf = buf.subspan(1);
    return true;
}

bool read_u16(Bytes& buf, uint16_t& v) noexcept {
    if (buf.size() < 2) return false;
    v = (static_cast<uint16_t>(buf[0]) << 8) | static_cast<uint16_t>(buf[1]);
    buf = buf.subspan(2);
    return true;
}

bool read_u64(Bytes& buf, uint64_t& v) noexcept {
    if (buf.size() < 8) return false;
    v = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        v = (v << 8) | static_cast<uint64_t>(buf[i]);
    }
    buf = buf.subspan(8);
    return true;
}

bool skip(MutableBytes& buf, std::size_t n) noexcept {
    if (buf.size() < n) return false;
    std::fill(buf.begin(), buf.begin() + n, Byte{0});
    buf = buf.subspan(n);
    return true;
}

bool skip(Bytes& buf, std::size_t n) noexcept {
    if (buf.size() < n) return false;
    buf = buf.subspan(n);
    return true;
}

Bytes slice(Bytes buf, std::size_t offset, std::size_t len) noexcept {
    if (offset + len > buf.size()) return {};
    return buf.subspan(offset, len);
}

MutableBytes slice(MutableBytes buf, std::size_t offset, std::size_t len) noexcept {
    if (offset + len > buf.size()) return {};
    return buf.subspan(offset, len);
}

} // namespace srts::proto