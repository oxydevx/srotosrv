#pragma once
#include "mtproto/tl.h"
#include "srts/session/keypair.h"
#include "srts/crypto/x25519.h"
#include "srts/crypto/ed25519.h"
#include "srts/crypto/sha256.h"
#include <cstdint>
#include <vector>
#include <random>
#include <array>
#include <optional>

namespace smt::mtproto {

// Custom MTProto-like handshake (no RSA): uses server Ed25519/X25519 identity.
// 1) req_pq_multi          -> resPQ (nonce, server_nonce, pq, server_ed_pub, server_x_pub)
// 2) req_DH_params_custom  -> server_DH_params_ok (server_x_pub, signature, nonce, server_nonce)
// 3) set_client_DH_params  -> dh_gen_ok (auth_key_hash)
// Produces auth_key (32 bytes, X25519 shared).

struct HandshakeSession {
    std::array<uint8_t,16> nonce{};
    std::array<uint8_t,16> server_nonce{};
    std::array<uint8_t,32> new_nonce{};
    bool has_pq = false;
    bool has_dh = false;
    std::array<uint8_t,32> client_x_pub{};
    std::array<uint8_t,32> server_eph_priv{};
    std::array<uint8_t,32> server_eph_pub{};
    std::array<uint8_t,32> auth_key{};
    bool done = false;
};

struct Handshake {
    srts::session::ServerKeypair identity;
    std::mt19937_64 rng{std::random_device{}()};
    std::optional<HandshakeSession> sess;
    std::array<uint8_t,256> auth_key{};
    std::array<uint8_t,8> auth_key_id{};
    bool has_auth_key = false;

    explicit Handshake(srts::session::ServerKeypair id) : identity(std::move(id)) {}
    uint64_t rand64() { return rng(); }

    std::vector<std::vector<uint8_t>> handle_unencrypted(const uint8_t* payload, size_t len);
};

} // namespace smt::mtproto
