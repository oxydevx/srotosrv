#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/errors.h"

#include <array>

namespace srts::crypto {

// CSPRNG: RAND_bytes (OpenSSL 3, за /dev/urandom/BCryptGenRandom).
// При OOM процесс завершается (секьюрити-тул, аллокации крошечные).

[[nodiscard]] Result<void, CryptoError> fill_random(MutableBytes out) noexcept;

template <std::size_t N>
[[nodiscard]] Result<std::array<Byte, N>, CryptoError> random_array() noexcept {
    std::array<Byte, N> a{};
    if (auto r = fill_random(mutable_bytes(a)); !r) {
        return r.error();
    }
    return a;
}

} // namespace srts::crypto