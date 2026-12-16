#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace srts {

using Byte = std::byte;
using Bytes = std::span<const Byte>;
using MutableBytes = std::span<Byte>;

template <std::size_t N>
using BytesN = std::span<const Byte, N>;

template <std::size_t N>
using MutableBytesN = std::span<Byte, N>;

using Secret = std::array<Byte, 32>;
using Secret4 = std::array<Byte, 4>;
using Key32 = BytesN<32>;

template <std::size_t N>
[[nodiscard]] constexpr BytesN<N> fixed_bytes(const std::array<Byte, N>& a) noexcept {
    return BytesN<N>(a.data(), N);
}

template <std::size_t N>
[[nodiscard]] constexpr MutableBytesN<N> mutable_bytes(std::array<Byte, N>& a) noexcept {
    return MutableBytesN<N>(a.data(), N);
}

[[nodiscard]] inline constexpr Key32 key32(const Secret& s) noexcept {
    return fixed_bytes<32>(s);
}

// ---------------------------------------------------------------------------
// Стык с OpenSSL: std::byte* <-> unsigned char* (reinterpret_cast).
// ---------------------------------------------------------------------------
[[nodiscard]] inline const unsigned char* ubyte(const Byte* p) noexcept {
    return reinterpret_cast<const unsigned char*>(p);
}

[[nodiscard]] inline unsigned char* ubyte(Byte* p) noexcept {
    return reinterpret_cast<unsigned char*>(p);
}

} // namespace srts
