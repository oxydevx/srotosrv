#include "mtproto/crypto.h"
#include <openssl/sha.h>
#include <openssl/aes.h>
#include <openssl/evp.h>
#include <cstring>

namespace smt::mtproto {

void sha1(const uint8_t* data, size_t len, uint8_t out[20]) { SHA1(data, len, out); }
void sha256(const uint8_t* data, size_t len, uint8_t out[32]) { SHA256(data, len, out); }

std::array<uint8_t,8> calc_auth_key_id(const std::array<uint8_t,256>& auth_key) {
    uint8_t h[20]; sha1(auth_key.data(), auth_key.size(), h);
    std::array<uint8_t,8> id{}; std::memcpy(id.data(), h + 12, 8);
    return id;
}

// MTProto 2.0
void calc_msg_key(const uint8_t* auth_key, const uint8_t* plaintext, size_t len, bool incoming, uint8_t out_msg_key[16]) {
    // x = 0 for msg from client, 8 for msg from server
    int x = incoming ? 0 : 8;
    std::vector<uint8_t> buf;
    buf.insert(buf.end(), auth_key + 88 + x, auth_key + 88 + x + 32);
    buf.insert(buf.end(), plaintext, plaintext + len);
    uint8_t h[32]; sha256(buf.data(), buf.size(), h);
    std::memcpy(out_msg_key, h + 8, 16);
}

void calc_aes_params(const uint8_t* auth_key, const uint8_t* msg_key, bool incoming, uint8_t aes_key[32], uint8_t aes_iv[32]) {
    int x = incoming ? 0 : 8;
    uint8_t sha256a[32], sha256b[32];
    {
        std::vector<uint8_t> b; b.insert(b.end(), msg_key, msg_key+16); b.insert(b.end(), auth_key + x, auth_key + x + 36);
        sha256(b.data(), b.size(), sha256a);
    }
    {
        std::vector<uint8_t> b; b.insert(b.end(), auth_key + 40 + x, auth_key + 40 + x + 36); b.insert(b.end(), msg_key, msg_key+16);
        sha256(b.data(), b.size(), sha256b);
    }
    // aes_key = substr(sha256a,0,8) + substr(sha256b,8,16) + substr(sha256a,24,8)
    std::memcpy(aes_key, sha256a, 8);
    std::memcpy(aes_key + 8, sha256b + 8, 16);
    std::memcpy(aes_key + 24, sha256a + 24, 8);
    // aes_iv = substr(sha256b,0,8) + substr(sha256a,8,16) + substr(sha256b,24,8)
    std::memcpy(aes_iv, sha256b, 8);
    std::memcpy(aes_iv + 8, sha256a + 8, 16);
    std::memcpy(aes_iv + 24, sha256b + 24, 8);
}

static void aes_ige_crypt(const uint8_t* in, uint8_t* out, size_t len, const uint8_t key[32], const uint8_t iv[32], bool encrypt) {
    // AES-IGE: iv is 64 bytes in OpenSSL terms? No, AES_ige_encrypt takes iv of 32 bytes (AES_BLOCK_SIZE*2).
    // But MTProto uses 32-byte iv split into iv1,iv2 (16+16)
    // OpenSSL AES_ige_encrypt takes ivec[32] = iv1||iv2
    std::vector<uint8_t> tmp(len);
    std::memcpy(tmp.data(), in, len);
    std::vector<uint8_t> ivec(32);
    std::memcpy(ivec.data(), iv, 32);
    AES_KEY akey;
    if (encrypt) {
        AES_set_encrypt_key(key, 256, &akey);
        AES_ige_encrypt(tmp.data(), out, len, &akey, ivec.data(), AES_ENCRYPT);
    } else {
        AES_set_decrypt_key(key, 256, &akey);
        AES_ige_encrypt(tmp.data(), out, len, &akey, ivec.data(), AES_DECRYPT);
    }
}

void aes_ige_encrypt(const uint8_t* in, uint8_t* out, size_t len, const uint8_t key[32], const uint8_t iv[32]) {
    aes_ige_crypt(in,out,len,key,iv,true);
}
void aes_ige_decrypt(const uint8_t* in, uint8_t* out, size_t len, const uint8_t key[32], const uint8_t iv[32]) {
    aes_ige_crypt(in,out,len,key,iv,false);
}

} // namespace smt::mtproto
