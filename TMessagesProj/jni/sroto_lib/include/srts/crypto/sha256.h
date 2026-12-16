#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/errors.h"

#include <array>

namespace srts::crypto {

using Sha256Digest = std::array<Byte, 32>;

// One-shot SHA-256. Не может не выполниться при валидных параметрах;
// Result — для единообразия контракта crypto-слоя.
[[nodiscard]] Result<Sha256Digest, CryptoError> sha256(Bytes data) noexcept;

// Буферная версия; возвращает true в случае успеха.
[[nodiscard]] bool sha256_into(Bytes data, MutableBytesN<32> out) noexcept;

} // namespace srts::crypto