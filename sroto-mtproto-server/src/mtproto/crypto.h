#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>
#include <array>
#include <cstring>

namespace smt::mtproto {

struct AuthKey {
    std::array<uint8_t,256> key{};
    std::array<uint8_t,8> key_id{}; // last 8 bytes of SHA1(auth_key)
    bool ready = false;
};

void calc_msg_key(const uint8_t* auth_key, const uint8_t* plaintext, size_t len, bool incoming, uint8_t out_msg_key[16]);
void calc_aes_params(const uint8_t* auth_key, const uint8_t* msg_key, bool incoming, uint8_t aes_key[32], uint8_t aes_iv[32]);
void aes_ige_encrypt(const uint8_t* in, uint8_t* out, size_t len, const uint8_t key[32], const uint8_t iv[32]);
void aes_ige_decrypt(const uint8_t* in, uint8_t* out, size_t len, const uint8_t key[32], const uint8_t iv[32]);

void sha1(const uint8_t* data, size_t len, uint8_t out[20]);
void sha256(const uint8_t* data, size_t len, uint8_t out[32]);

std::array<uint8_t,8> calc_auth_key_id(const std::array<uint8_t,256>& auth_key);

} // namespace smt::mtproto
