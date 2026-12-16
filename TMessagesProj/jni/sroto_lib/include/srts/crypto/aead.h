#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/errors.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace srts::crypto {

// ---------------------------------------------------------------------------
// AeadError — ошибки AEAD (chacha-poly1305 / AES-256-GCM).
// Для логирования / метрик используется только аead_error_name(); байты
// (ключ, nonce, plaintext, ciphertext) никогда не попадают в лог.
// ---------------------------------------------------------------------------

enum class AeadError {
    TagMismatch, // Decrypt: тег не совпал — повреждение или подмена
    BadParam,    // неверные размеры входных буферов
    Internal,    // сбой OpenSSL (не должно происходить)
};

[[nodiscard]] constexpr std::string_view aead_error_name(AeadError e) noexcept {
    switch (e) {
        case AeadError::TagMismatch: return "TagMismatch";
        case AeadError::BadParam: return "BadParam";
        case AeadError::Internal: return "Internal";
    }
    return "?";
}

// ---------------------------------------------------------------------------
// Nonce12 — 12-байтный nonce, собирается из nonce_salt (4B) || counter (8B BE).
// ---------------------------------------------------------------------------
struct Nonce12 {
    std::array<Byte, 12> b{};

    static constexpr Nonce12 from_parts(BytesN<4> ns, uint64_t counter) noexcept {
        Nonce12 n;
        for (std::size_t i = 0; i < 4; ++i) {
            n.b[i] = ns[i];
        }
        for (int i = 11; i >= 4; --i) {
            n.b[static_cast<std::size_t>(i)] = static_cast<Byte>(counter & 0xFFu);
            counter >>= 8;
        }
        return n;
    }
};

// ---------------------------------------------------------------------------
// Aead — RAII-обёртка над EVP_CIPHER_CTX.
// шифр выбирается на этапе сборки: ChaCha20-Poly1305 (по умолчанию)
// или AES-256-GCM (-DSRTS_GCM=ON).
// ---------------------------------------------------------------------------

class Aead {
public:
    static constexpr std::size_t key_len = 32;
    static constexpr std::size_t iv_len = 12;
    static constexpr std::size_t tag_len = 16;

    // out.size() >= plaintext.size() + tag_len.
    // Возвращает: plaintext.size() + tag_len записанных в out байт.
    [[nodiscard]] static Result<std::size_t, AeadError> encrypt(
        Key32 key, const Nonce12& n, Bytes aad,
        Bytes plaintext, MutableBytes out) noexcept;

    // in = ciphertext || tag. out.size() >= in.size() - tag_len.
    // Возвращает: размер plaintext.
    [[nodiscard]] static Result<std::size_t, AeadError> decrypt(
        Key32 key, const Nonce12& n, Bytes aad,
        Bytes in, MutableBytes out) noexcept;
};

} // namespace srts::crypto