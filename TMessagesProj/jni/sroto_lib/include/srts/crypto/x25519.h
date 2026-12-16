#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/errors.h"

#include <array>

namespace srts::crypto {

// X25519 (RFC 7748), через OpenSSL 3 EVP_PKEY_derive.

using X25519Public = std::array<Byte, 32>;
using X25519Private = std::array<Byte, 32>;

struct X25519Keypair {
    X25519Public pub{};
    X25519Private priv{};
};

[[nodiscard]] Result<X25519Keypair, CryptoError> x25519_generate() noexcept;

// Публичный ключ, соответствующий приватному (для RATCHET-ячеек).
[[nodiscard]] Result<X25519Public, CryptoError> x25519_pub_from_priv(Bytes priv32) noexcept;

// Общий секрет; priv32 и pub32 — ровно 32 байта. Возвращает 32-байтный аккумулятор.
[[nodiscard]] Result<X25519Public, CryptoError> x25519_shared(Bytes priv32, Bytes pub32) noexcept;

} // namespace srts::crypto