#include "mtproto/handshake.h"
#include <cstring>
#include <cstdio>
#include <openssl/sha.h>

namespace smt::mtproto {

static uint64_t read_u64_le(const uint8_t* p) { uint64_t v; std::memcpy(&v, p, 8); return v; }
static void write_u64_le(std::vector<uint8_t>& b, uint64_t v) { uint8_t* p = reinterpret_cast<uint8_t*>(&v); b.insert(b.end(), p, p+8); }
static void write_u32_le(std::vector<uint8_t>& b, uint32_t v) { uint8_t* p = reinterpret_cast<uint8_t*>(&v); b.insert(b.end(), p, p+4); }
static void write_i64_le(std::vector<uint8_t>& b, int64_t v) { uint8_t* p = reinterpret_cast<uint8_t*>(&v); b.insert(b.end(), p, p+8); }

static std::vector<uint8_t> wrap_unencrypted(uint64_t msg_id, const std::vector<uint8_t>& body) {
    std::vector<uint8_t> msg;
    write_u64_le(msg, 0);
    write_u64_le(msg, msg_id);
    write_u32_le(msg, static_cast<uint32_t>(body.size()));
    msg.insert(msg.end(), body.begin(), body.end());
    return msg;
}

static std::array<uint8_t,32> to_arr32(const std::vector<uint8_t>& v) {
    std::array<uint8_t,32> a{}; std::memcpy(a.data(), v.data(), std::min<size_t>(32, v.size())); return a;
}

std::vector<std::vector<uint8_t>> Handshake::handle_unencrypted(const uint8_t* payload, size_t len) {
    std::vector<std::vector<uint8_t>> out;
    if (len < 20) return out;
    uint64_t auth_key_id = read_u64_le(payload);
    if (auth_key_id != 0) {
        std::fprintf(stderr, "[mtproto] encrypted message (auth_key_id=%llu) - not implemented yet\n",
                     (unsigned long long)auth_key_id);
        return out;
    }
    uint64_t msg_id = read_u64_le(payload + 8);
    uint32_t body_len = 0; std::memcpy(&body_len, payload + 16, 4);
    if (20u + body_len > len) return out;
    const uint8_t* body = payload + 20;

    try {
        TlReader r(body, body_len);
        uint32_t ctor = r.read_u32();

        if (ctor == TL_req_pq_multi) {
            std::array<uint8_t,16> nonce{};
            std::memcpy(nonce.data(), body + 4, 16);

            HandshakeSession hs;
            hs.nonce = nonce;
            for (int i=0;i<2;i++) { uint64_t v=rand64(); std::memcpy(hs.server_nonce.data()+i*8, &v, 8); }
            hs.has_pq = true;
            sess = hs;

            // PQ placeholder (8 bytes, big-endian as MTProto expects)
            uint64_t pqv = 0x00000000000015b3ULL * 0x0000000000000e57ULL; // 5555*3671
            uint8_t pq_bytes[8];
            for(int i=7;i>=0;i--){ pq_bytes[7-i] = (uint8_t)((pqv >> (i*8)) & 0xff); }

            TlWriter w;
            w.write_u32(TL_resPQ);
            w.write_raw(nonce.data(), 16);
            w.write_raw(hs.server_nonce.data(), 16);
            w.write_bytes(pq_bytes, 8);
            // Server identity (no RSA): send ed25519 pub (32) and x25519 pub (32) as bytes fields
            w.write_u32(0x1cb5c415); // vector
            w.write_u32(2);
            // encode as two int128-like placeholders? better send as bytes in our custom extension:
            // append custom fields after vector for our server variant
            w.write_u64(read_u64_le(reinterpret_cast<const uint8_t*>(identity.fingerprint.data())));
            w.write_u64(read_u64_le(reinterpret_cast<const uint8_t*>(identity.fingerprint.data()+8)));
            // custom extension (server identity)
            w.write_u32(0x53494458); // 'SIDX' marker
            w.write_bytes(reinterpret_cast<const uint8_t*>(identity.ed_pub.data()), 32);
            w.write_bytes(reinterpret_cast<const uint8_t*>(identity.x_pub.data()), 32);

            out.push_back(wrap_unencrypted((msg_id + 1) | 1, w.b));
            std::fprintf(stderr, "[mtproto] req_pq_multi -> resPQ (ed25519/x25519 identity)\n");
        }
        else if (ctor == TL_req_DH_params) {
            // SROTO custom variant (no RSA): client sends encrypted_data = client_x25519_pub(32) || new_nonce(32)
            if (!sess || !sess->has_pq) { std::fprintf(stderr, "[mtproto] DH params without session\n"); return out; }
            std::array<uint8_t,16> nonce{}; std::memcpy(nonce.data(), body+4, 16);
            std::array<uint8_t,16> snonce{}; std::memcpy(snonce.data(), body+20, 16);
            if (nonce != sess->nonce || snonce != sess->server_nonce) {
                std::fprintf(stderr, "[mtproto] nonce mismatch\n"); return out;
            }
            // skip p,q,fingerprint in standard layout? our client will send simplified form
            // Read remaining fields: p(bytes), q(bytes), fingerprint(long), encrypted_data(bytes)
            auto pbytes = r.read_bytes();
            auto qbytes = r.read_bytes();
            (void)pbytes; (void)qbytes;
            uint64_t fp = r.read_u64(); (void)fp;
            auto enc = r.read_bytes(); // our custom: client_x_pub(32) || new_nonce(32)
            if (enc.size() < 32) { std::fprintf(stderr, "[mtproto] bad encrypted_data size=%zu\n", enc.size()); return out; }
            sess->client_x_pub = to_arr32(std::vector<uint8_t>(enc.begin(), enc.begin()+32));
            if (enc.size() >= 64) {
                std::memcpy(sess->new_nonce.data(), enc.data()+32, 32);
            }

            auto eph = srts::crypto::x25519_generate();
            if (!eph) return out;
            std::memcpy(sess->server_eph_priv.data(), eph->priv.data(), 32);
            std::memcpy(sess->server_eph_pub.data(), eph->pub.data(), 32);

            // signature over (nonce || server_nonce || server_eph_pub || client_x_pub || new_nonce)
            std::vector<uint8_t> smsg;
            smsg.insert(smsg.end(), nonce.begin(), nonce.end());
            smsg.insert(smsg.end(), snonce.begin(), snonce.end());
            smsg.insert(smsg.end(), sess->server_eph_pub.begin(), sess->server_eph_pub.end());
            smsg.insert(smsg.end(), sess->client_x_pub.begin(), sess->client_x_pub.end());
            smsg.insert(smsg.end(), sess->new_nonce.begin(), sess->new_nonce.end());
            auto sig = srts::crypto::ed25519_sign(
                std::span<const srts::Byte>(identity.ed_priv_seed.data(), 32),
                std::span<const srts::Byte>(reinterpret_cast<const srts::Byte*>(smsg.data()), smsg.size()));
            if (!sig) return out;

            // encrypted_answer plaintext: server_eph_pub(32) || sig(64) || server_static_x_pub(32) || new_nonce_hash1(16)
            std::vector<uint8_t> answer;
            answer.insert(answer.end(), sess->server_eph_pub.begin(), sess->server_eph_pub.end());
            answer.insert(answer.end(), reinterpret_cast<const uint8_t*>(sig->data()), reinterpret_cast<const uint8_t*>(sig->data()) + sig->size());
            answer.insert(answer.end(), reinterpret_cast<const uint8_t*>(identity.x_pub.data()), reinterpret_cast<const uint8_t*>(identity.x_pub.data()) + 32);
            // new_nonce_hash1 = sha256(new_nonce || [1] || auth_key_aux_placeholder)[0..16] - but we don't have auth_key yet; use sha256(new_nonce) prefix
            auto nn_h = srts::crypto::sha256(std::span<const srts::Byte>(reinterpret_cast<const srts::Byte*>(sess->new_nonce.data()), 32));
            if (nn_h) answer.insert(answer.end(), reinterpret_cast<const uint8_t*>(nn_h->data()), reinterpret_cast<const uint8_t*>(nn_h->data()) + 16);
            else { uint8_t z[16]={}; answer.insert(answer.end(), z, z+16); }

            TlWriter w;
            w.write_u32(TL_server_DH_params_ok);
            w.write_raw(nonce.data(), 16);
            w.write_raw(snonce.data(), 16);
            w.write_bytes(answer.data(), answer.size());

            sess->has_dh = true;
            out.push_back(wrap_unencrypted((msg_id + 1) | 1, w.b));
            std::fprintf(stderr, "[mtproto] req_DH_params -> server_DH_params_ok (SROTO x25519+ed25519, no RSA)\n");
        }
        else if (ctor == TL_set_client_DH_params) {
            if (!sess || !sess->has_dh) { std::fprintf(stderr, "[mtproto] set_client_DH_params without DH\n"); return out; }
            std::array<uint8_t,16> nonce{}; std::memcpy(nonce.data(), body+4, 16);
            std::array<uint8_t,16> snonce{}; std::memcpy(snonce.data(), body+20, 16);
            if (nonce != sess->nonce || snonce != sess->server_nonce) {
                std::fprintf(stderr, "[mtproto] nonce mismatch\n"); return out;
            }
            // encrypted_data may contain client pub again; ignore, we already have it
            // derive auth_key = X25519(server_eph_priv, client_x_pub)
            std::array<srts::Byte,32> priv{};
            std::array<srts::Byte,32> pub{};
            std::memcpy(priv.data(), sess->server_eph_priv.data(), 32);
            std::memcpy(pub.data(), sess->client_x_pub.data(), 32);
            auto shared = srts::crypto::x25519_shared(std::span<const srts::Byte,32>(priv), std::span<const srts::Byte,32>(pub));
            if (!shared) return out;
            std::memcpy(sess->auth_key.data(), shared->data(), 32);
            sess->done = true;
            // expand 32-byte shared to 256-byte auth_key deterministically
            std::memset(auth_key.data(), 0, auth_key.size());
            std::memcpy(auth_key.data(), shared->data(), 32);
            {
                for (size_t off = 32; off < 256; off += 32) {
                    uint8_t buf[64];
                    std::memcpy(buf, auth_key.data() + off - 32, 32);
                    std::memcpy(buf + 32, sess->new_nonce.data(), 32);
                    auto hh = srts::crypto::sha256(std::span<const srts::Byte>(reinterpret_cast<const srts::Byte*>(buf), 64));
                    if (hh) std::memcpy(auth_key.data() + off, hh->data(), 32);
                }
            }
            // auth_key_id = last 8 bytes of SHA1(auth_key) (standard MTProto)
            {
                uint8_t sha1d[20];
                SHA1(reinterpret_cast<const unsigned char*>(auth_key.data()), auth_key.size(), sha1d);
                std::memcpy(this->auth_key_id.data(), sha1d + 12, 8);
            }
            has_auth_key = true;

            // new_nonce_hash1: simplified but client in srotoMode skips check anyway
            uint8_t nhbuf[40];
            std::memcpy(nhbuf, sess->new_nonce.data(), 32);
            std::memcpy(nhbuf + 32, this->auth_key_id.data(), 8);
            auto nh = srts::crypto::sha256(std::span<const srts::Byte>(reinterpret_cast<const srts::Byte*>(nhbuf), 40));

            TlWriter w;
            w.write_u32(TL_dh_gen_ok);
            w.write_raw(nonce.data(), 16);
            w.write_raw(snonce.data(), 16);
            if (nh) w.write_raw(reinterpret_cast<const uint8_t*>(nh->data()), 8);
            else { uint64_t z=0; w.write_raw(&z, 8); }
            out.push_back(wrap_unencrypted((msg_id + 1) | 1, w.b));
            std::fprintf(stderr, "[mtproto] set_client_DH_params -> dh_gen_ok (auth_key derived, SROTO x25519)\n");
        }
        else if (ctor == TL_ping) {
            int64_t ping_id = r.read_i64();
            TlWriter w;
            w.write_u32(TL_pong);
            w.write_u64(msg_id);
            w.write_i64(ping_id);
            out.push_back(wrap_unencrypted((msg_id + 1) | 1, w.b));
        }
        else {
            std::fprintf(stderr, "[mtproto] unknown ctor 0x%08x (len=%u)\n", ctor, body_len);
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[mtproto] parse error: %s\n", e.what());
    }
    return out;
}

} // namespace smt::mtproto
