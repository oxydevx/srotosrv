#include "srts/crypto/random.h"

#include <openssl/rand.h>

#include <limits>

namespace srts::crypto {

Result<void, CryptoError> fill_random(MutableBytes out) noexcept {
    if (out.empty()) {
        return {};
    }
    if (out.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        return CryptoError::Internal;
    }
    if (RAND_bytes(reinterpret_cast<unsigned char*>(out.data()), static_cast<int>(out.size())) != 1) {
        return CryptoError::RandomFailure;
    }
    return {};
}

} // namespace srts::crypto