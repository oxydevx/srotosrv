#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/errors.h"

#include <array>

namespace srts::session {

using crypto::CryptoError;

// Ключи сессии после handshake. Все — секреты; не копировать без необходимости.
struct SessionKeys {
    Secret root_send{};
    Secret root_recv{};
    Secret chain_send{};
    Secret chain_recv{};
    Secret4 ns_send{};
    Secret4 ns_recv{};
};

// ---------------------------------------------------------------------------
// derive_session_keys
//
//   ee = DH(my_eph_priv, peer_eph_pub)   (передаётся готовым)
//   es = DH(my_eph_priv, peer_static_pub) — для клиента;
//        для сервера: DH(my_static_priv, peer_eph_pub) — тот же секрет.
//   salt0 = PSK ? HKDF-Extract(zeros32, PSK) : zeros32
//   MS   = HKDF-Extract(salt0, ee || es || transcript)
//   (root_send, root_recv) = HKDF-Expand(MS, "srt1-dir", 64)
//   chain_send0 = Expand(root_send, "srt1-chain", 32)
//   chain_recv0  = Expand(root_recv,  "srt1-chain", 32)
//   ns_send      = Expand(root_send,  "srt1-ns", 4)
//   ns_recv      = Expand(root_recv,   "srt1-ns", 4)
//
// transcript — 32-байтный T из handshake (связывает ключи со всей сессией,
// защита от ключевого конфьюжена и «смешивания» сессий).
//
// psk: пустой span — PSK не используется; ровно 32 байта — PSK включён.
// ---------------------------------------------------------------------------
[[nodiscard]] Result<SessionKeys, CryptoError> derive_session_keys(
    Bytes ee,
    Bytes es,
    BytesN<32> transcript,
    Bytes psk) noexcept;

// ---------------------------------------------------------------------------
// ratchet_step — асимметричный (PCS) шаг для ОДНОГО направления.
// Выполняется, когда в этом направлении пришла/отправлена RATCHET-ячейка.
//
//   ikm_r  = dh_out(32) || fresh_random(32)          // nonce_r — свежий случайный
//   root'  = HKDF-Extract(salt = root_old, ikm = ikm_r)
//   chain' = HKDF-Expand(root', "srt1-asym-v1", 32)
//   ns'    = HKDF-Expand(root', "srt1-ns", 4)
//
// dh_out: для send-ратчета = X25519(new_eph_priv, peer_session_eph_pub);
//         для recv-ратчета = X25519(own_session_eph_priv, e_pub_new).
// root/chain/ns обновляются на месте; старые значения стираются.
// ---------------------------------------------------------------------------
[[nodiscard]] Result<void, CryptoError> ratchet_step(
    Secret& root, Secret& chain, Secret4& ns,
    Bytes dh_out, Bytes fresh_random) noexcept;

// ---------------------------------------------------------------------------
// chain_step — симметричный шаг цепочки для ОДНОГО сообщения.
//
//   (chain_{i+1}, mk_i) = HKDF-Expand(chain_i, "srt1-step-v1", 64)
//
// где первые 32 байта — новая цепочка (перезаписывает chain), последние
// 32 байта — мгновенный ключ сообщения mk_i, который и использует AEAD.
// Цепочка продвигается на КАЖДУЮ ячейку (APP, COVER, HEARTBEAT, RATCHET, ...).
// Старая цепочка стирается.
// ---------------------------------------------------------------------------
[[nodiscard]] Result<Secret, CryptoError> chain_step(Secret& chain) noexcept;

} // namespace srts::session