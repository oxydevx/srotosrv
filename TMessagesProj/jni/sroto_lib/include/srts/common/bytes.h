#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#if defined(__has_include)
#  if __has_include(<span>)
#    include <span>
#  endif
#endif
#if defined(__cpp_lib_span)
#define SRTS_HAS_STD_SPAN 1
#else
#define SRTS_HAS_STD_SPAN 0
#endif

namespace srts {

using Byte = std::byte;

#if SRTS_HAS_STD_SPAN
using Bytes = std::span<const Byte>;
using MutableBytes = std::span<Byte>;
template <std::size_t N>
using BytesN = std::span<const Byte, N>;
template <std::size_t N>
using MutableBytesN = std::span<Byte, N>;
#else
template <typename T, std::size_t Extent = static_cast<std::size_t>(-1)>
class basic_span {
public:
    using element_type = T;
    using pointer = T*;
    using size_type = std::size_t;
    basic_span() : data_(nullptr), size_(0) {}
    basic_span(T* d, size_type n) : data_(d), size_(n) {}
    template <std::size_t N>
    basic_span(std::array<std::remove_const_t<T>, N>& a) : data_(a.data()), size_(N) {}
    template <std::size_t N>
    basic_span(const std::array<std::remove_const_t<T>, N>& a) : data_(a.data()), size_(N) {}
    template <typename U, std::size_t N>
    basic_span(const std::array<U, N>& a) : data_(reinterpret_cast<pointer>(a.data())), size_(N) {}
    template <typename U>
    basic_span(const basic_span<U, Extent>& o) : data_(o.data()), size_(o.size()) {}
    pointer data() const { return data_; }
    size_type size() const { return size_; }
    bool empty() const { return size_ == 0; }
    T& operator[](size_type i) const { return data_[i]; }
    pointer begin() const { return data_; }
    pointer end() const { return data_ + size_; }
    basic_span subspan(size_type off, size_type count) const { return basic_span(data_ + off, count); }
    basic_span subspan(size_type off) const { return basic_span(data_ + off, size_ - off); }
    basic_span first(size_type n) const { return basic_span(data_, n); }
private:
    pointer data_;
    size_type size_;
};
// Fixed-extent specialization-like alias (simplified as dynamic for compat)
template <typename T, std::size_t N>
class fixed_span {
public:
    using element_type = T;
    using pointer = T*;
    using size_type = std::size_t;
    fixed_span() : data_(nullptr) {}
    fixed_span(T* d, size_type /*n*/) : data_(d) {}
    fixed_span(T* d) : data_(d) {}
    template <std::size_t M>
    fixed_span(std::array<std::remove_const_t<T>, M>& a) : data_(a.data()) { static_assert(M == N, "size"); }
    template <std::size_t M>
    fixed_span(const std::array<std::remove_const_t<T>, M>& a) : data_(const_cast<T*>(reinterpret_cast<const T*>(a.data()))) { static_assert(M == N, "size"); }
    pointer data() const { return data_; }
    constexpr size_type size() const { return N; }
    bool empty() const { return N == 0; }
    T& operator[](size_type i) const { return data_[i]; }
    pointer begin() const { return data_; }
    pointer end() const { return data_ + N; }
private:
    pointer data_;
};
using Bytes = basic_span<const Byte>;
using MutableBytes = basic_span<Byte>;
template <std::size_t N>
using BytesN = fixed_span<const Byte, N>;
template <std::size_t N>
using MutableBytesN = fixed_span<Byte, N>;
#endif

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