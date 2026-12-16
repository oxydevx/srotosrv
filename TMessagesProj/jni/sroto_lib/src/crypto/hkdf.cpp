#include "srts/crypto/hkdf.h"

#include <openssl/evp.h>

#if defined(OPENSSL_IS_BORINGSSL)
#include <openssl/digest.h>
#include <openssl/hkdf.h>
#else
#include <openssl/kdf.h>
#endif

#include <vector>

namespace srts::crypto {

#if defined(OPENSSL_IS_BORINGSSL)

Result<void, CryptoError> hkdf_extract(Bytes ikm, Bytes salt, MutableBytes prk_out) noexcept {
    if (prk_out.size() != 32) return CryptoError::InvalidKey;
    size_t out_len = 0;
    if (!HKDF_extract(reinterpret_cast<uint8_t*>(prk_out.data()), &out_len, EVP_sha256(),
                      reinterpret_cast<const uint8_t*>(ikm.data()), ikm.size(),
                      reinterpret_cast<const uint8_t*>(salt.data()), salt.size())) {
        return CryptoError::Internal;
    }
    if (out_len != prk_out.size()) return CryptoError::Internal;
    return {};
}

Result<void, CryptoError> hkdf_expand(Bytes prk, Bytes info, MutableBytes out) noexcept {
    if (prk.size() != 32) return CryptoError::InvalidKey;
    if (out.empty() || out.size() > 255 * 32) return CryptoError::InvalidKey;
    if (!HKDF_expand(reinterpret_cast<uint8_t*>(out.data()), out.size(), EVP_sha256(),
                     reinterpret_cast<const uint8_t*>(prk.data()), prk.size(),
                     reinterpret_cast<const uint8_t*>(info.data()), info.size())) {
        return CryptoError::Internal;
    }
    return {};
}

Result<void, CryptoError> hkdf(Bytes ikm, Bytes salt, Bytes info, MutableBytes out) noexcept {
    if (out.empty() || out.size() > 255 * 32) return CryptoError::InvalidKey;
    if (!HKDF(reinterpret_cast<uint8_t*>(out.data()), out.size(), EVP_sha256(),
              reinterpret_cast<const uint8_t*>(ikm.data()), ikm.size(),
              reinterpret_cast<const uint8_t*>(salt.data()), salt.size(),
              reinterpret_cast<const uint8_t*>(info.data()), info.size())) {
        return CryptoError::Internal;
    }
    return {};
}

#else

Result<void, CryptoError> hkdf_extract(Bytes ikm, Bytes salt, MutableBytes prk_out) noexcept {
    if (prk_out.size() != 32) return CryptoError::InvalidKey;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!pctx) return CryptoError::Internal;
    int ok = EVP_PKEY_derive_init(pctx) > 0;
    ok = ok && EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) > 0;
    ok = ok && EVP_PKEY_CTX_set1_hkdf_salt(pctx, reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size())) > 0;
    ok = ok && EVP_PKEY_CTX_set1_hkdf_key(pctx, reinterpret_cast<const unsigned char*>(ikm.data()), static_cast<int>(ikm.size())) > 0;
    ok = ok && EVP_PKEY_CTX_set_hkdf_mode(pctx, EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY) > 0;
    size_t outlen = prk_out.size();
    ok = ok && EVP_PKEY_derive(pctx, reinterpret_cast<unsigned char*>(prk_out.data()), &outlen) > 0;
    EVP_PKEY_CTX_free(pctx);
    if (!ok || outlen != prk_out.size()) return CryptoError::Internal;
    return {};
}

Result<void, CryptoError> hkdf_expand(Bytes prk, Bytes info, MutableBytes out) noexcept {
    if (prk.size() != 32) return CryptoError::InvalidKey;
    if (out.empty() || out.size() > 255 * 32) return CryptoError::InvalidKey;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!pctx) return CryptoError::Internal;
    int ok = EVP_PKEY_derive_init(pctx) > 0;
    ok = ok && EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) > 0;
    ok = ok && EVP_PKEY_CTX_set_hkdf_mode(pctx, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) > 0;
    ok = ok && EVP_PKEY_CTX_set1_hkdf_key(pctx, reinterpret_cast<const unsigned char*>(prk.data()), static_cast<int>(prk.size())) > 0;
    ok = ok && EVP_PKEY_CTX_add1_hkdf_info(pctx, reinterpret_cast<const unsigned char*>(info.data()), static_cast<int>(info.size())) > 0;
    size_t outlen = out.size();
    ok = ok && EVP_PKEY_derive(pctx, reinterpret_cast<unsigned char*>(out.data()), &outlen) > 0;
    EVP_PKEY_CTX_free(pctx);
    if (!ok || outlen != out.size()) return CryptoError::Internal;
    return {};
}

Result<void, CryptoError> hkdf(Bytes ikm, Bytes salt, Bytes info, MutableBytes out) noexcept {
    if (out.empty() || out.size() > 255 * 32) return CryptoError::InvalidKey;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
    if (!pctx) return CryptoError::Internal;
    int ok = EVP_PKEY_derive_init(pctx) > 0;
    ok = ok && EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) > 0;
    ok = ok && EVP_PKEY_CTX_set1_hkdf_salt(pctx, reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size())) > 0;
    ok = ok && EVP_PKEY_CTX_set1_hkdf_key(pctx, reinterpret_cast<const unsigned char*>(ikm.data()), static_cast<int>(ikm.size())) > 0;
    ok = ok && EVP_PKEY_CTX_add1_hkdf_info(pctx, reinterpret_cast<const unsigned char*>(info.data()), static_cast<int>(info.size())) > 0;
    size_t outlen = out.size();
    ok = ok && EVP_PKEY_derive(pctx, reinterpret_cast<unsigned char*>(out.data()), &outlen) > 0;
    EVP_PKEY_CTX_free(pctx);
    if (!ok || outlen != out.size()) return CryptoError::Internal;
    return {};
}

#endif

} // namespace srts::crypto
