#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/aead.h"
#include "srts/crypto/ed25519.h"
#include "srts/crypto/errors.h"
#include "srts/crypto/sha256.h"
#include "srts/crypto/x25519.h"
#include "srts/protocol/types.h"
#include "srts/session/keypair.h"

#include <array>
#include <cstdint>

namespace srts::session {

using crypto::CryptoError;

// ---------------------------------------------------------------------------
// ClientHandshakeState
//
// Поля e_priv_c, e_pub_c, nonce_c, psk_id заполняются client_init().
// Поля session_id, e_pub_s, nonce_s, x_pub_s, transcript заполняются client_verify_s1auth().
// Все поля — публичные, POD-like.
// ---------------------------------------------------------------------------
struct ClientHandshakeState {
    crypto::X25519Private e_priv_c{};
    crypto::X25519Public  e_pub_c{};
    std::array<Byte, 32>  nonce_c{};
    std::array<Byte, 16>  psk_id{};
    uint16_t              flags = 0;

    uint64_t              session_id = 0;
    crypto::X25519Public  e_pub_s{};
    std::array<Byte, 32>  nonce_s{};
    crypto::X25519Public  x_pub_s{};   // статический X25519 сервера (подписан в S1AUTH)
    crypto::Sha256Digest  transcript{}; // T = SHA256(все поля C1+S1AUTH)
};

// ---------------------------------------------------------------------------
// ServerHandshakeState
//
// Поля e_pub_c, nonce_c, psk_id — ЯВНО сохранены из C1 и НЕ пересчитываются
// из каких-либо производных. Они хранятся между recv_c1() и build_s1auth().
// ---------------------------------------------------------------------------
struct ServerHandshakeState {
    // Из C1 (сохраняются между recv_c1 и build_s1auth)
    crypto::X25519Public  e_pub_c{};
    std::array<Byte, 32>  nonce_c{};
    std::array<Byte, 16>  psk_id{};

    // Серверные эфемерные
    crypto::X25519Private e_priv_s{};
    crypto::X25519Public  e_pub_s{};
    std::array<Byte, 32>  nonce_s{};
    crypto::X25519Public  x_pub_s{};   // статический X25519 сервера (для ES)
    uint64_t              session_id = 0;
    uint16_t              flags = 0;
    crypto::Sha256Digest  transcript{}; // T = SHA256(все поля C1+S1AUTH)

    // Результат подписи (для отладки)
    crypto::Ed25519Signature signature{};
};

// ---------------------------------------------------------------------------
// Клиентские функции
// ---------------------------------------------------------------------------

// Инициализация: генерация эфемерных ключей и nonce_c.
// psk_id по умолчанию — все нули (PSK не используется).
[[nodiscard]] Result<ClientHandshakeState, CryptoError>
client_init(const std::array<Byte, 16>& psk_id = {}) noexcept;

// Собрать C1 ячейку (512 байт).
[[nodiscard]] Result<std::array<Byte, proto::CELL_MIN_SIZE>, CryptoError>
client_build_c1(ClientHandshakeState& state) noexcept;

// Проверить S1AUTH ячейку и подпись. state заполняется полностью.
[[nodiscard]] Result<void, CryptoError>
client_verify_s1auth(ClientHandshakeState& state,
                     std::span<const Byte, 32> pinned_ed_pub,
                     Bytes s1auth_cell) noexcept;

// ---------------------------------------------------------------------------
// Серверские функции
// ---------------------------------------------------------------------------

// Принять C1. Генерирует эфемерные ключи сервера, сохраняет e_pub_c/nonce_c/psk_id.
[[nodiscard]] Result<ServerHandshakeState, CryptoError>
server_recv_c1(Bytes c1_cell) noexcept;

// Подписать транскрипт и собрать S1AUTH ячейку (512 байт).
[[nodiscard]] Result<std::array<Byte, proto::CELL_MIN_SIZE>, CryptoError>
server_build_s1auth(ServerHandshakeState& state,
                    const ServerKeypair& identity) noexcept;

} // namespace srts::session