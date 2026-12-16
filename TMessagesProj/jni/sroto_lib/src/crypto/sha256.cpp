#include "srts/crypto/sha256.h"

#include <openssl/evp.h>

#include <memory>

namespace srts::crypto {
namespace {

using MdCtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

} // namespace

bool sha256_into(Bytes data, MutableBytesN<32> out) noexcept {
    MdCtxPtr ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!ctx) {
        return false;
    }
    unsigned int len = 0;
    if (EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
        return false;
    }
    if (EVP_DigestUpdate(ctx.get(), ubyte(data.data()), data.size()) != 1) {
        return false;
    }
    if (EVP_DigestFinal_ex(ctx.get(), ubyte(out.data()), &len) != 1) {
        return false;
    }
    return true;
}

Result<Sha256Digest, CryptoError> sha256(Bytes data) noexcept {
    Sha256Digest out{};
    if (!sha256_into(data, out)) {
        return CryptoError::Internal;
    }
    return out;
}

} // namespace srts::crypto