#pragma once
#include "mtproto/tl.h"
#include "srts/session/keypair.h"
#include "srts/crypto/x25519.h"
#include "srts/crypto/ed25519.h"
#include "srts/crypto/sha256.h"
#include <array>
#include <cstdint>
#include <optional>
#include <vector>

namespace smt::mtproto {

// SROTO no-RSA MTProto handshake (matches patched tgnet client):
// req_pq_multi -> resPQ
// req_DH_params (client_x25519_pub + new_nonce in encrypted_data) -> server_DH_params_ok
// set_client_DH_params -> dh_gen_ok
// Produces 256-byte auth_key and auth_key_id = SHA1(auth_key)[12:20].

struct HandshakeState {
    std::array<uint8_t,16> nonce{};
    std::array<uint8_t,16> server_nonce{};
    std::array<uint8_t,32> new_nonce{};
    std::array<uint8_t,32> client_x_pub{};
    std::array<uint8_t,32> server_eph_priv{};
    std::array<uint8_t,32> server_eph_pub{};
    bool got_pq = false;
    bool got_dh = false;
};

struct Handshake {
    srts::session::ServerKeypair identity;
    std::optional<HandshakeState> st;
    std::array<uint8_t,256> auth_key{};
    std::array<uint8_t,8> auth_key_id{};
    bool has_auth_key = false;

    explicit Handshake(srts::session::ServerKeypair id) : identity(std::move(id)) {}

    // payload = auth_key_id(8) + msg_id(8) + msg_len(4) + body
    std::vector<std::vector<uint8_t>> handle_unencrypted(const uint8_t* payload, size_t len);
};

} // namespace smt::mtproto
