#pragma once

#include <string_view>

namespace srts::crypto {

enum class CryptoError {
    RandomFailure,
    DeriveFailure,
    DecodeFailure,
    InvalidKey,
    BadSignature,
    Internal,
};

[[nodiscard]] constexpr std::string_view crypto_error_name(CryptoError e) noexcept {
    switch (e) {
        case CryptoError::RandomFailure: return "RandomFailure";
        case CryptoError::DeriveFailure: return "DeriveFailure";
        case CryptoError::DecodeFailure: return "DecodeFailure";
        case CryptoError::InvalidKey: return "InvalidKey";
        case CryptoError::BadSignature: return "BadSignature";
        case CryptoError::Internal: return "Internal";
    }
    return "?";
}

} // namespace srts::crypto