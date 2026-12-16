#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/errors.h"

#include <array>

namespace srts::crypto {

// HKDF-SHA256 (RFC 5869), через OpenSSL 3 EVP_KDF (провайдер default).

// prk_out должен быть ровно 32 байта.
[[nodiscard]] Result<void, CryptoError> hkdf_extract(Bytes ikm, Bytes salt, MutableBytes prk_out) noexcept;

// out.size() ∈ (0, 255*32].
[[nodiscard]] Result<void, CryptoError> hkdf_expand(Bytes prk, Bytes info, MutableBytes out) noexcept;

template <std::size_t N>
[[nodiscard]] Result<std::array<Byte, N>, CryptoError> hkdf_expand_fixed(Bytes prk, Bytes info) noexcept {
    std::array<Byte, N> out{};
    if (auto r = hkdf_expand(prk, info, mutable_bytes(out)); !r) {
        return r.error();
    }
    return out;
}

} // namespace srts::crypto