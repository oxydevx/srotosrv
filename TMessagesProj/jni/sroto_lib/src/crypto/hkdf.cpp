#include "srts/crypto/hkdf.h"

#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#include <memory>

namespace srts::crypto {
namespace {

using KdfPtr = std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)>;
using KdfCtxPtr = std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)>;

} // namespace

Result<void, CryptoError> hkdf_extract(Bytes ikm, Bytes salt, MutableBytes prk_out) noexcept {
    if (prk_out.size() != 32) {
        return CryptoError::InvalidKey;
    }
    KdfPtr kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
    if (!kdf) {
        return CryptoError::Internal;
    }
    KdfCtxPtr ctx(EVP_KDF_CTX_new(kdf.get()), EVP_KDF_CTX_free);
    if (!ctx) {
        return CryptoError::Internal;
    }

    const int mode = EVP_KDF_HKDF_MODE_EXTRACT_ONLY;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, const_cast<char*>("SHA256"), 0),
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, const_cast<int*>(&mode)),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                          const_cast<Byte*>(ikm.data()), ikm.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                          const_cast<Byte*>(salt.data()), salt.size()),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_KDF_derive(ctx.get(), ubyte(prk_out.data()), prk_out.size(), params) != 1) {
        return CryptoError::DeriveFailure;
    }
    return {};
}

Result<void, CryptoError> hkdf_expand(Bytes prk, Bytes info, MutableBytes out) noexcept {
    if (out.empty() || out.size() > 255u * 32u) {
        return CryptoError::InvalidKey;
    }
    KdfPtr kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr), EVP_KDF_free);
    if (!kdf) {
        return CryptoError::Internal;
    }
    KdfCtxPtr ctx(EVP_KDF_CTX_new(kdf.get()), EVP_KDF_CTX_free);
    if (!ctx) {
        return CryptoError::Internal;
    }

    const int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, const_cast<char*>("SHA256"), 0),
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, const_cast<int*>(&mode)),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                          const_cast<Byte*>(prk.data()), prk.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                          const_cast<Byte*>(info.data()), info.size()),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_KDF_derive(ctx.get(), ubyte(out.data()), out.size(), params) != 1) {
        return CryptoError::DeriveFailure;
    }
    return {};
}

} // namespace srts::crypto