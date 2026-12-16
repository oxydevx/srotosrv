#include "srts/crypto/ed25519.h"

#include <openssl/evp.h>

#include <memory>

namespace srts::crypto {
namespace {

using EvpKeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using EvpCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

} // namespace

Result<Ed25519Keypair, CryptoError> ed25519_generate() noexcept {
#if defined(OPENSSL_IS_BORINGSSL) || OPENSSL_VERSION_NUMBER < 0x30000000L
    EvpCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr), EVP_PKEY_CTX_free);
    if (!ctx) return CryptoError::DeriveFailure;
    if (EVP_PKEY_keygen_init(ctx.get()) != 1) return CryptoError::DeriveFailure;
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &raw) != 1) return CryptoError::DeriveFailure;
    EvpKeyPtr key(raw, EVP_PKEY_free);
#else
    EvpKeyPtr key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), EVP_PKEY_free);
#endif
    if (!key) {
        return CryptoError::DeriveFailure;
    }
    Ed25519Keypair kp{};
    size_t pub_len = 32;
    size_t priv_len = 32;
    if (EVP_PKEY_get_raw_public_key(key.get(), ubyte(kp.pub.data()), &pub_len) != 1 ||
        EVP_PKEY_get_raw_private_key(key.get(), ubyte(kp.priv_seed.data()), &priv_len) != 1) {
        return CryptoError::DeriveFailure;
    }
    return kp;
}

Result<Ed25519Signature, CryptoError> ed25519_sign(Bytes priv_seed32, Bytes msg) noexcept {
    if (priv_seed32.size() != 32) {
        return CryptoError::InvalidKey;
    }
    EvpKeyPtr key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                               ubyte(priv_seed32.data()), 32),
                  EVP_PKEY_free);
    if (!key) {
        return CryptoError::Internal;
    }
    MdCtxPtr ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx) {
        return CryptoError::Internal;
    }
    if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        return CryptoError::Internal;
    }
    Ed25519Signature sig{};
    size_t sig_len = 64;
    if (EVP_DigestSign(ctx.get(), ubyte(sig.data()), &sig_len,
                       ubyte(msg.data()), msg.size()) != 1) {
        return CryptoError::DeriveFailure;
    }
    return sig;
}

Result<bool, CryptoError> ed25519_verify(Bytes pub32, Bytes msg, Bytes sig64) noexcept {
    if (pub32.size() != 32 || sig64.size() != 64) {
        return CryptoError::InvalidKey;
    }
    EvpKeyPtr key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                              ubyte(pub32.data()), 32),
                  EVP_PKEY_free);
    if (!key) {
        return CryptoError::Internal;
    }
    MdCtxPtr ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx) {
        return CryptoError::Internal;
    }
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        return CryptoError::Internal;
    }
    const int rv = EVP_DigestVerify(ctx.get(), ubyte(sig64.data()), sig64.size(),
                                    ubyte(msg.data()), msg.size());
    if (rv == 1) {
        return true;
    }
    if (rv == 0) {
        return false;
    }
    return CryptoError::Internal;
}

Result<std::array<Byte, 32>, CryptoError> ed25519_pub_from_seed(Bytes priv_seed32) noexcept {
    if (priv_seed32.size() != 32) {
        return CryptoError::InvalidKey;
    }
    EvpKeyPtr key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                               ubyte(priv_seed32.data()), 32),
                  EVP_PKEY_free);
    if (!key) {
        return CryptoError::Internal;
    }
    std::array<Byte, 32> pub{};
    size_t pub_len = 32;
    if (EVP_PKEY_get_raw_public_key(key.get(), ubyte(pub.data()), &pub_len) != 1) {
        return CryptoError::DeriveFailure;
    }
    return pub;
}

} // namespace srts::crypto