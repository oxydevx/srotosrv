#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/aead.h"
#include "srts/protocol/types.h"

#include <array>
#include <cstddef>
#include <cstdint>

namespace srts::proto {

// ---------------------------------------------------------------------------
// CellHeader — 32-байтный заголовок ячейки (в AAD).
// Поля: version(1) | type(1) | flags(2) | session_id(8) | counter(8) | reserved(12)
// ---------------------------------------------------------------------------

struct CellHeader {
    uint8_t version = PROTOCOL_VERSION;
    CellType type = CellType::APP;
    uint16_t flags = static_cast<uint16_t>(CellFlags::NONE);
    uint64_t session_id = 0;
    uint64_t counter = 0;

    static constexpr std::size_t size = HEADER_SIZE;
};

[[nodiscard]] bool serialize_header(const CellHeader& hdr,
                                    MutableBytesN<32> out) noexcept;

[[nodiscard]] Result<CellHeader, crypto::AeadError>
deserialize_header(Bytes buf) noexcept;

// ---------------------------------------------------------------------------
// Ячейка: layout (L байт, L % 512 == 0):
//
//   [0 .. 31]          header (plaintext, в AAD)
//   [32 .. L-49]       ciphertext: len4(BE) || app_data || zero_padding
//   [L-16 .. L-1]      AEAD tag (16 байт)
//
// inner_len(L) = L - 48 — размер AEAD-plaintext области.
// ---------------------------------------------------------------------------

[[nodiscard]] constexpr bool is_valid_cell_size(std::size_t n) noexcept {
    return n >= CELL_MIN_SIZE && n <= MAX_CELL_SIZE && (n % CELL_MIN_SIZE) == 0;
}

// Зашифровать application payload в ячейку. out.size() должен быть
// валидным размером ячейки. Возвращает out.size().
[[nodiscard]] Result<std::size_t, crypto::AeadError> cell_encrypt(
    const CellHeader& hdr,
    BytesN<4> nonce_salt,
    uint64_t counter,
    Key32 key,
    Bytes plaintext,
    MutableBytes out) noexcept;

// Расшифровать ячейку. Возвращает размер plaintext.
[[nodiscard]] Result<std::size_t, crypto::AeadError> cell_decrypt(
    Key32 key,
    BytesN<4> nonce_salt,
    Bytes cell,
    MutableBytes plaintext_out) noexcept;

} // namespace srts::proto