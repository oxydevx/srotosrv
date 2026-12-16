#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/errors.h"

#include <array>

namespace srts::session {

using crypto::CryptoError;

// Долговременные ключи сервера (identity).
// fingerprint = SHA256(ed_pub || x_pub)[0..16] — передаётся клиенту по OOB.
struct ServerKeypair {
    std::array<Byte, 32> ed_pub{};
    std::array<Byte, 32> ed_priv_seed{};
    std::array<Byte, 32> x_pub{};
    std::array<Byte, 32> x_priv{};
    std::array<Byte, 16> fingerprint{};

    [[nodiscard]] static Result<ServerKeypair, CryptoError> generate() noexcept;

    [[nodiscard]] static Result<ServerKeypair, CryptoError> load(
        std::span<const Byte, 32> ed_seed32,
        std::span<const Byte, 32> x_priv32) noexcept;
};

} // namespace srts::session