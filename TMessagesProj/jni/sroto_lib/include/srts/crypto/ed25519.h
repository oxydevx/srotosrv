#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/errors.h"

#include <array>

namespace srts::crypto {

// Ed25519 (RFC 8032), через OpenSSL 3 EVP_DigestSign/Verify.
// priv_seed — 32-байтные raw private (у ED25519 в OpenSSL это seed).

struct Ed25519Keypair {
    std::array<Byte, 32> pub{};
    std::array<Byte, 32> priv_seed{};
};

using Ed25519Signature = std::array<Byte, 64>;

[[nodiscard]] Result<Ed25519Keypair, CryptoError> ed25519_generate() noexcept;

[[nodiscard]] Result<Ed25519Signature, CryptoError> ed25519_sign(Bytes priv_seed32, Bytes msg) noexcept;

// true — подпись валидна; false — невалидна; CryptoError — внутренняя ошибка.
[[nodiscard]] Result<bool, CryptoError> ed25519_verify(Bytes pub32, Bytes msg, Bytes sig64) noexcept;

// Извлечь публичный ключ из 32-байтного seed (нужен для загрузки ключей).
[[nodiscard]] Result<std::array<Byte, 32>, CryptoError> ed25519_pub_from_seed(Bytes priv_seed32) noexcept;

} // namespace srts::crypto