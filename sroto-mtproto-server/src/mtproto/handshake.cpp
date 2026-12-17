#include "mtproto/handshake.h"
#include <openssl/sha.h>
#include <cstdio>
#include <cstring>
#include <random>

namespace smt::mtproto {
namespace {

static uint64_t read_u64_le(const uint8_t* p) { uint64_t v; std::memcpy(&v, p, 8); return v; }
static void append_u64_le(std::vector<uint8_t>& b, uint64_t v) { const uint8_t* p=reinterpret_cast<const uint8_t*>(&v); b.insert(b.end(), p, p+8); }
static void append_u32_le(std::vector<uint8_t>& b, uint32_t v) { const uint8_t* p=reinterpret_cast<const uint8_t*>(&v); b.insert(b.end(), p, p+4); }

static std::vector<uint8_t> wrap_unencrypted(uint64_t msg_id, const std::vector<uint8_t>& body) {
    std::vector<uint8_t> msg;
    append_u64_le(msg, 0); // auth_key_id = 0
    append_u64_le(msg, msg_id);
    append_u32_le(msg, static_cast<uint32_t>(body.size()));
    msg.insert(msg.end(), body.begin(), body.end());
    return msg;
}

static std::array<uint8_t,32> arr32(const std::vector<uint8_t>& v) {
    std::array<uint8_t,32> a{}; std::memcpy(a.data(), v.data(), v.size() < 32 ? v.size() : 32); return a;
}

static uint64_t rand64() {
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    return rng();
}

} // namespace

std::vector<std::vector<uint8_t>> Handshake::handle_unencrypted(const uint8_t* payload, size_t len) {
    std::vector<std::vector<uint8_t>> out;
    if (len < 20) return out;

    const uint64_t auth_key_id_in = read_u64_le(payload);
    if (auth_key_id_in != 0) {
        std::fprintf(stderr, "[mtproto] encrypted message before auth (auth_key_id!=0)\n");
        return out;
    }
    const uint64_t msg_id = read_u64_le(payload + 8);
    uint32_t body_len = 0; std::memcpy(&body_len, payload + 16, 4);
    if (20u + body_len > len) return out;
    const uint8_t* body = payload + 20;

    try {
        TlReader r(body, body_len);
        const uint32_t ctor = r.read_u32();

        if (ctor == TL_req_pq_multi) {
            HandshakeState s{};
            r.need(16); std::memcpy(s.nonce.data(), r.p, 16); r.p += 16;
            for (int i = 0; i < 2; i++) { uint64_t v = rand64(); std::memcpy(s.server_nonce.data()+i*8, &v, 8); }
            s.got_pq = true;
            st = s;

            // semiprime PQ (8 bytes, big-endian)
            const uint64_t pqv = 40009ULL * 40013ULL;
            uint8_t pq_bytes[8];
            for (int i = 7; i >= 0; i--) pq_bytes[7-i] = static_cast<uint8_t>((pqv >> (i*8)) & 0xff);

            uint64_t fp = 0;
            std::memcpy(&fp, identity.fingerprint.data(), 8);

            TlWriter w;
            w.write_u32(TL_resPQ);
            w.write_raw(s.nonce.data(), 16);
            w.write_raw(s.server_nonce.data(), 16);
            w.write_bytes(pq_bytes, 8);
            w.write_u32(0x1cb5c415); // vector
            w.write_u32(1);
            w.write_u64(fp);

            out.push_back(wrap_unencrypted((msg_id + 1) | 1, w.b));
            std::fprintf(stderr, "[mtproto] req_pq_multi -> resPQ\n");
            return out;
        }

        if (ctor == TL_req_DH_params) {
            if (!st || !st->got_pq) { std::fprintf(stderr, "[mtproto] req_DH_params without session\n"); return out; }
            std::array<uint8_t,16> nonce{}; r.need(16); std::memcpy(nonce.data(), r.p, 16); r.p += 16;
            std::array<uint8_t,16> snonce{}; r.need(16); std::memcpy(snonce.data(), r.p, 16); r.p += 16;
            if (nonce != st->nonce || snonce != st->server_nonce) { std::fprintf(stderr, "[mtproto] nonce mismatch\n"); return out; }

            (void)r.read_bytes(); // p
            (void)r.read_bytes(); // q
            (void)r.read_u64();   // fingerprint
            auto enc = r.read_bytes(); // client_x25519_pub(32) + new_nonce(32)
            if (enc.size() < 32) { std::fprintf(stderr, "[mtproto] bad encrypted_data size=%zu\n", enc.size()); return out; }

            st->client_x_pub = arr32(enc);
            if (enc.size() >= 64) std::memcpy(st->new_nonce.data(), enc.data() + 32, 32);

            auto eph = srts::crypto::x25519_generate();
            if (!eph) { std::fprintf(stderr, "[mtproto] x25519_generate failed\n"); return out; }
            std::memcpy(st->server_eph_priv.data(), eph->priv.data(), 32);
            std::memcpy(st->server_eph_pub.data(), eph->pub.data(), 32);

            // signature over nonce||server_nonce||server_eph_pub||client_x_pub||new_nonce
            std::vector<uint8_t> smsg;
            smsg.insert(smsg.end(), nonce.begin(), nonce.end());
            smsg.insert(smsg.end(), snonce.begin(), snonce.end());
            smsg.insert(smsg.end(), st->server_eph_pub.begin(), st->server_eph_pub.end());
            smsg.insert(smsg.end(), st->client_x_pub.begin(), st->client_x_pub.end());
            smsg.insert(smsg.end(), st->new_nonce.begin(), st->new_nonce.end());
            auto sig = srts::crypto::ed25519_sign(
                std::span<const srts::Byte>(identity.ed_priv_seed.data(), 32),
                std::span<const srts::Byte>(reinterpret_cast<const srts::Byte*>(smsg.data()), smsg.size()));
            if (!sig) { std::fprintf(stderr, "[mtproto] ed25519_sign failed\n"); return out; }

            std::vector<uint8_t> answer;
            answer.insert(answer.end(), st->server_eph_pub.begin(), st->server_eph_pub.end());
            answer.insert(answer.end(), reinterpret_cast<const uint8_t*>(sig->data()), reinterpret_cast<const uint8_t*>(sig->data()) + sig->size());
            answer.insert(answer.end(), reinterpret_cast<const uint8_t*>(identity.x_pub.data()), reinterpret_cast<const uint8_t*>(identity.x_pub.data()) + 32);
            auto nn_h = srts::crypto::sha256(std::span<const srts::Byte>(reinterpret_cast<const srts::Byte*>(st->new_nonce.data()), 32));
            if (nn_h) answer.insert(answer.end(), reinterpret_cast<const uint8_t*>(nn_h->data()), reinterpret_cast<const uint8_t*>(nn_h->data()) + 16);
            else { uint8_t z[16]{}; answer.insert(answer.end(), z, z+16); }

            TlWriter w;
            w.write_u32(TL_server_DH_params_ok);
            w.write_raw(nonce.data(), 16);
            w.write_raw(snonce.data(), 16);
            w.write_bytes(answer.data(), answer.size());

            st->got_dh = true;
            out.push_back(wrap_unencrypted((msg_id + 1) | 1, w.b));
            std::fprintf(stderr, "[mtproto] req_DH_params -> server_DH_params_ok\n");
            return out;
        }

        if (ctor == TL_set_client_DH_params) {
            if (!st || !st->got_dh) { std::fprintf(stderr, "[mtproto] set_client_DH_params without DH\n"); return out; }
            std::array<uint8_t,16> nonce{}; r.need(16); std::memcpy(nonce.data(), r.p, 16); r.p += 16;
            std::array<uint8_t,16> snonce{}; r.need(16); std::memcpy(snonce.data(), r.p, 16); r.p += 16;
            if (nonce != st->nonce || snonce != st->server_nonce) { std::fprintf(stderr, "[mtproto] nonce mismatch\n"); return out; }

            std::array<srts::Byte,32> priv{}; std::memcpy(priv.data(), st->server_eph_priv.data(), 32);
            std::array<srts::Byte,32> pub{};  std::memcpy(pub.data(),  st->client_x_pub.data(), 32);
            auto shared = srts::crypto::x25519_shared(std::span<const srts::Byte,32>(priv), std::span<const srts::Byte,32>(pub));
            if (!shared) { std::fprintf(stderr, "[mtproto] x25519_shared failed\n"); return out; }

            // auth_key = shared(32) + sha256(prev32||new_nonce) chain (256 bytes total)
            std::memset(auth_key.data(), 0, auth_key.size());
            std::memcpy(auth_key.data(), shared->data(), 32);
            for (size_t off = 32; off < 256; off += 32) {
                uint8_t buf[64];
                std::memcpy(buf, auth_key.data() + off - 32, 32);
                std::memcpy(buf + 32, st->new_nonce.data(), 32);
                auto hh = srts::crypto::sha256(std::span<const srts::Byte>(reinterpret_cast<const srts::Byte*>(buf), 64));
                if (hh) std::memcpy(auth_key.data() + off, hh->data(), 32);
            }

            // auth_key_id = SHA1(auth_key)[12:20] (MTProto standard)
            uint8_t sha1d[20];
            SHA1(reinterpret_cast<const unsigned char*>(auth_key.data()), auth_key.size(), sha1d);
            std::memcpy(auth_key_id.data(), sha1d + 12, 8);
            has_auth_key = true;

            // new_nonce_hash1 (simplified; patched client skips strict check)
            uint8_t nhbuf[40];
            std::memcpy(nhbuf, st->new_nonce.data(), 32);
            std::memcpy(nhbuf + 32, auth_key_id.data(), 8);
            auto nh = srts::crypto::sha256(std::span<const srts::Byte>(reinterpret_cast<const srts::Byte*>(nhbuf), 40));

            TlWriter w;
            w.write_u32(TL_dh_gen_ok);
            w.write_raw(nonce.data(), 16);
            w.write_raw(snonce.data(), 16);
            if (nh) w.write_raw(reinterpret_cast<const uint8_t*>(nh->data()), 8);
            else { uint64_t z=0; w.write_raw(&z, 8); }

            out.push_back(wrap_unencrypted((msg_id + 1) | 1, w.b));
            std::fprintf(stderr, "[mtproto] set_client_DH_params -> dh_gen_ok (auth_key ready)\n");
            return out;
        }

        if (ctor == TL_ping) {
            int64_t ping_id = r.read_i64();
            TlWriter w;
            w.write_u32(TL_pong);
            w.write_u64(msg_id);
            w.write_i64(ping_id);
            out.push_back(wrap_unencrypted((msg_id + 1) | 1, w.b));
            return out;
        }

        std::fprintf(stderr, "[mtproto] unknown unencrypted ctor 0x%08x\n", ctor);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[mtproto] handshake parse error: %s\n", e.what());
    }
    return out;
}

} // namespace smt::mtproto
