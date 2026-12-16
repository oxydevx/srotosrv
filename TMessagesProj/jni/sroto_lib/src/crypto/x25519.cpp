#include "srts/crypto/x25519.h"

#include <openssl/evp.h>

#include <memory>

namespace srts::crypto {
namespace {

using EvpKeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using EvpCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

} // namespace

Result<X25519Keypair, CryptoError> x25519_generate() noexcept {
#if defined(OPENSSL_IS_BORINGSSL) || OPENSSL_VERSION_NUMBER < 0x30000000L
    EvpCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), EVP_PKEY_CTX_free);
    if (!ctx) return CryptoError::DeriveFailure;
    if (EVP_PKEY_keygen_init(ctx.get()) != 1) return CryptoError::DeriveFailure;
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw) != 1) return CryptoError::DeriveFailure;
    EvpKeyPtr key(raw, EVP_PKEY_free);
#else
    EvpKeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), EVP_PKEY_free);
#endif
    if (!key) {
        return CryptoError::DeriveFailure;
    }
    X25519Keypair kp{};
    size_t pub_len = 32;
    size_t priv_len = 32;
    if (EVP_PKEY_get_raw_public_key(key.get(), ubyte(kp.pub.data()), &pub_len) != 1 ||
        EVP_PKEY_get_raw_private_key(key.get(), ubyte(kp.priv.data()), &priv_len) != 1) {
        return CryptoError::DeriveFailure;
    }
    return kp;
}

Result<X25519Public, CryptoError> x25519_pub_from_priv(Bytes priv32) noexcept {
    if (priv32.size() != 32) {
        return CryptoError::InvalidKey;
    }
    EvpKeyPtr key(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                               ubyte(priv32.data()), 32),
                  EVP_PKEY_free);
    if (!key) {
        return CryptoError::Internal;
    }
    X25519Public out{};
    size_t out_len = 32;
    if (EVP_PKEY_get_raw_public_key(key.get(), ubyte(out.data()), &out_len) != 1) {
        return CryptoError::DeriveFailure;
    }
    return out;
}

Result<X25519Public, CryptoError> x25519_shared(Bytes priv32, Bytes pub32) noexcept {
    if (priv32.size() != 32 || pub32.size() != 32) {
        return CryptoError::InvalidKey;
    }
    EvpKeyPtr priv(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr,
                                                ubyte(priv32.data()), 32),
                   EVP_PKEY_free);
    if (!priv) {
        return CryptoError::Internal;
    }
    EvpKeyPtr pub(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr,
                                              ubyte(pub32.data()), 32),
                  EVP_PKEY_free);
    if (!pub) {
        return CryptoError::InvalidKey;
    }
    EvpCtxPtr ctx(EVP_PKEY_CTX_new(priv.get(), nullptr), EVP_PKEY_CTX_free);
    if (!ctx) {
        return CryptoError::Internal;
    }
    if (EVP_PKEY_derive_init(ctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(ctx.get(), pub.get()) != 1) {
        return CryptoError::DeriveFailure;
    }
    X25519Public out{};
    size_t out_len = 32;
    if (EVP_PKEY_derive(ctx.get(), ubyte(out.data()), &out_len) != 1) {
        return CryptoError::DeriveFailure;
    }
    return out;
}

} // namespace srts::crypto