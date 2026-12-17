#include "mtproto/transport.h"
#include <cstring>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace smt::mtproto {

Transport::~Transport(){
    if (st.dec_ctx) { EVP_CIPHER_CTX_free(st.dec_ctx); st.dec_ctx=nullptr; }
    if (st.enc_ctx) { EVP_CIPHER_CTX_free(st.enc_ctx); st.enc_ctx=nullptr; }
}

static void ctr_apply(EVP_CIPHER_CTX*& ctx, const uint8_t key[32], const uint8_t iv[16], uint8_t* data, size_t len){
    if (!ctx) {
        ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return;
        EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, key, iv);
    }
    int outl=0;
    EVP_EncryptUpdate(ctx, data, &outl, data, (int)len);
}

void Transport::feed(const uint8_t* data, size_t len, const std::function<void(const uint8_t*, size_t)>& on_frame) {
    std::vector<uint8_t> chunk(data, data+len);

    if (st.kind == TransportKind::Unknown) {
        st.inbuf.insert(st.inbuf.end(), chunk.begin(), chunk.end());
        if (st.inbuf.size() < 1) return;

        if (st.inbuf[0] == 0xef) {
            st.kind = TransportKind::Abridged;
            st.inbuf.erase(st.inbuf.begin());
        } else if (st.inbuf.size() >= 4) {
            uint32_t v0=0; std::memcpy(&v0, st.inbuf.data(), 4);
            if (v0 == 0xeeeeeeee || v0 == 0xdddddddd) {
                st.kind = TransportKind::Intermediate;
                st.inbuf.erase(st.inbuf.begin(), st.inbuf.begin()+4);
            } else {
                // need 64 bytes to try obfuscated
                if (st.inbuf.size() < 64) return;
                uint8_t buf64[64]; std::memcpy(buf64, st.inbuf.data(), 64);
                uint8_t dec[64]; std::memcpy(dec, buf64, 64);
                uint8_t key[32]; std::memcpy(key, buf64+8, 32);
                uint8_t iv[16]; std::memcpy(iv, buf64+40, 16);
                // decrypt 64-byte header
                EVP_CIPHER_CTX* tctx = EVP_CIPHER_CTX_new();
                EVP_EncryptInit_ex(tctx, EVP_aes_256_ctr(), nullptr, key, iv);
                int outl=0; EVP_EncryptUpdate(tctx, dec, &outl, dec, 64);
                EVP_CIPHER_CTX_free(tctx);
                uint32_t marker=0; std::memcpy(&marker, dec+56, 4);
                if (marker == 0xefefefef || marker == 0xeeeeeeee || marker == 0xdddddddd) {
                    // obfuscated transport
                    st.obfuscated = true;
                    // server decrypt context uses key/iv from received buf
                    st.dec_ctx = EVP_CIPHER_CTX_new();
                    EVP_EncryptInit_ex(st.dec_ctx, EVP_aes_256_ctr(), nullptr, key, iv);
                    // advance by 64 bytes (we already decrypted header)
                    uint8_t dummy[64]; std::memset(dummy,0,sizeof(dummy)); outl=0; EVP_EncryptUpdate(st.dec_ctx, dummy, &outl, dummy, 64);

                    // encrypt context uses reversed key/iv
                    uint8_t rev[64]; for(int i=0;i<64;i++) rev[i]=buf64[63-i];
                    uint8_t enc_key[32]; std::memcpy(enc_key, rev+8, 32);
                    uint8_t enc_iv[16]; std::memcpy(enc_iv, rev+40, 16);
                    st.enc_ctx = EVP_CIPHER_CTX_new();
                    EVP_EncryptInit_ex(st.enc_ctx, EVP_aes_256_ctr(), nullptr, enc_key, enc_iv);
                    uint8_t dummy2[64]; std::memset(dummy2,0,sizeof(dummy2)); outl=0; EVP_EncryptUpdate(st.enc_ctx, dummy2, &outl, dummy2, 64);

                    if (marker == 0xefefefef) st.kind = TransportKind::Abridged;
                    else st.kind = TransportKind::Intermediate; // includes padded

                    // remaining bytes after 64 need decrypt
                    st.inbuf.erase(st.inbuf.begin(), st.inbuf.begin()+64);
                    if (!st.inbuf.empty()) {
                        int ol=0; EVP_EncryptUpdate(st.dec_ctx, st.inbuf.data(), &ol, st.inbuf.data(), (int)st.inbuf.size());
                    }
                } else {
                    // not obfuscated; assume intermediate length-prefixed
                    st.kind = TransportKind::Intermediate;
                }
            }
        } else {
            return;
        }
    } else {
        if (st.obfuscated && st.dec_ctx) {
            std::vector<uint8_t> dec(chunk.size());
            int outl=0; EVP_EncryptUpdate(st.dec_ctx, dec.data(), &outl, chunk.data(), (int)chunk.size());
            st.inbuf.insert(st.inbuf.end(), dec.begin(), dec.end());
        } else {
            st.inbuf.insert(st.inbuf.end(), chunk.begin(), chunk.end());
        }
    }

    process_frames(on_frame);
}

void Transport::process_frames(const std::function<void(const uint8_t*, size_t)>& on_frame) {
    for (;;) {
        if (st.kind == TransportKind::Abridged) {
            if (st.inbuf.size() < 1) return;
            uint32_t len4 = st.inbuf[0];
            size_t hdr = 1;
            if (len4 == 0x7f) {
                if (st.inbuf.size() < 4) return;
                len4 = static_cast<uint32_t>(st.inbuf[1]) |
                       (static_cast<uint32_t>(st.inbuf[2]) << 8) |
                       (static_cast<uint32_t>(st.inbuf[3]) << 16);
                hdr = 4;
            }
            size_t payload_len = static_cast<size_t>(len4) * 4;
            if (st.inbuf.size() < hdr + payload_len) return;
            on_frame(st.inbuf.data() + hdr, payload_len);
            st.inbuf.erase(st.inbuf.begin(), st.inbuf.begin() + static_cast<std::ptrdiff_t>(hdr + payload_len));
        } else { // Intermediate (also used for padded after obfuscation strip)
            if (st.inbuf.size() < 4) return;
            uint32_t payload_len = 0;
            std::memcpy(&payload_len, st.inbuf.data(), 4);
            if (payload_len > 32u * 1024u * 1024u) { st.inbuf.clear(); return; }
            if (st.inbuf.size() < 4 + payload_len) return;
            on_frame(st.inbuf.data() + 4, payload_len);
            st.inbuf.erase(st.inbuf.begin(), st.inbuf.begin() + static_cast<std::ptrdiff_t>(4 + payload_len));
        }
    }
}

std::vector<uint8_t> Transport::encode(const uint8_t* payload, size_t len) {
    std::vector<uint8_t> out;
    if (st.kind == TransportKind::Abridged) {
        size_t words = (len + 3) / 4;
        if (words < 127) {
            out.push_back(static_cast<uint8_t>(words));
        } else {
            out.push_back(0x7f);
            out.push_back(static_cast<uint8_t>(words & 0xff));
            out.push_back(static_cast<uint8_t>((words >> 8) & 0xff));
            out.push_back(static_cast<uint8_t>((words >> 16) & 0xff));
        }
        out.insert(out.end(), payload, payload + len);
        while (out.size() % 4 != 0) out.push_back(0);
    } else {
        uint32_t l = static_cast<uint32_t>(len);
        uint8_t* p = reinterpret_cast<uint8_t*>(&l);
        out.insert(out.end(), p, p+4);
        out.insert(out.end(), payload, payload + len);
    }
    if (st.obfuscated && st.enc_ctx) {
        int outl=0; EVP_EncryptUpdate(st.enc_ctx, out.data(), &outl, out.data(), (int)out.size());
    }
    return out;
}

} // namespace smt::mtproto
