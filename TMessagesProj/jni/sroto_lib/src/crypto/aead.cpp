#include "srts/crypto/aead.h"

#include <openssl/evp.h>

#include <limits>
#include <memory>

namespace srts::crypto {
namespace {

using CtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using CipherPtr = std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>;

const char* cipher_name() noexcept {
#ifdef SRTS_GCM
    return "AES-256-GCM";
#else
    return "CHACHA20-POLY1305";
#endif
}

[[nodiscard]] bool too_big_for_evp(std::size_t n) noexcept {
    return n > static_cast<std::size_t>(std::numeric_limits<int>::max());
}

} // namespace

Result<std::size_t, AeadError> Aead::encrypt(
    Key32 key, const Nonce12& n, Bytes aad,
    Bytes plaintext, MutableBytes out) noexcept
{
    const std::size_t need = plaintext.size() + tag_len;
    if (out.size() < need) {
        return AeadError::BadParam;
    }
    if (too_big_for_evp(plaintext.size()) || too_big_for_evp(aad.size())) {
        return AeadError::BadParam;
    }

    CipherPtr cipher(EVP_CIPHER_fetch(nullptr, cipher_name(), nullptr), EVP_CIPHER_free);
    if (!cipher) {
        return AeadError::Internal;
    }
    CtxPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) {
        return AeadError::Internal;
    }

    if (EVP_EncryptInit_ex2(ctx.get(), cipher.get(),
                            ubyte(key.data()), ubyte(n.b.data()), nullptr) != 1) {
        return AeadError::Internal;
    }

    int olen = 0;
    if (aad.size() > 0 &&
        EVP_EncryptUpdate(ctx.get(), nullptr, &olen, ubyte(aad.data()),
                          static_cast<int>(aad.size())) != 1) {
        return AeadError::Internal;
    }

    if (EVP_EncryptUpdate(ctx.get(), ubyte(out.data()), &olen, ubyte(plaintext.data()),
                          static_cast<int>(plaintext.size())) != 1) {
        return AeadError::Internal;
    }
    const std::size_t ct_len = static_cast<std::size_t>(olen);

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), ubyte(out.data() + ct_len), &final_len) != 1) {
        return AeadError::Internal;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG,
                            static_cast<int>(tag_len),
                            out.data() + ct_len) != 1) {
        return AeadError::Internal;
    }

    return ct_len + tag_len;
}

Result<std::size_t, AeadError> Aead::decrypt(
    Key32 key, const Nonce12& n, Bytes aad,
    Bytes in, MutableBytes out) noexcept
{
    if (in.size() < tag_len) {
        return AeadError::BadParam;
    }
    const std::size_t ct_len = in.size() - tag_len;
    if (out.size() < ct_len) {
        return AeadError::BadParam;
    }
    if (too_big_for_evp(ct_len) || too_big_for_evp(aad.size())) {
        return AeadError::BadParam;
    }

    CipherPtr cipher(EVP_CIPHER_fetch(nullptr, cipher_name(), nullptr), EVP_CIPHER_free);
    if (!cipher) {
        return AeadError::Internal;
    }
    CtxPtr ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) {
        return AeadError::Internal;
    }

    if (EVP_DecryptInit_ex2(ctx.get(), cipher.get(),
                            ubyte(key.data()), ubyte(n.b.data()), nullptr) != 1) {
        return AeadError::Internal;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG,
                            static_cast<int>(tag_len),
                            const_cast<Byte*>(in.data() + ct_len)) != 1) {
        return AeadError::Internal;
    }

    int olen = 0;
    if (aad.size() > 0 &&
        EVP_DecryptUpdate(ctx.get(), nullptr, &olen, ubyte(aad.data()),
                          static_cast<int>(aad.size())) != 1) {
        return AeadError::Internal;
    }

    if (ct_len > 0 &&
        EVP_DecryptUpdate(ctx.get(), ubyte(out.data()), &olen, ubyte(in.data()),
                          static_cast<int>(ct_len)) != 1) {
        return AeadError::Internal;
    }
    const std::size_t pt_len = static_cast<std::size_t>(olen);

    int final_len = 0;
    const int rv = EVP_DecryptFinal_ex(ctx.get(), ubyte(out.data() + pt_len), &final_len);
    if (rv != 1) {
        return AeadError::TagMismatch;
    }

    return pt_len;
}

} // namespace srts::crypto