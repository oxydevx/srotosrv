#include "srts/session/handshake.h"

#include "srts/crypto/random.h"
#include "srts/crypto/sha256.h"
#include "srts/protocol/bstream.h"
#include "srts/protocol/cell.h"

#include <algorithm>

namespace srts::session {

using srts::proto::CELL_MIN_SIZE;
using srts::crypto::Ed25519Signature;

namespace {

// T = SHA256("srt1-v1" || e_pub_c || nonce_c || psk_id ||
//            session_id_BE || e_pub_s || nonce_s || x_pub_s || flags_BE)
//
// buf layout (указаны длины):
//   0-6    "srt1-v1" (7)
//   7-38   e_pub_c (32)
//   39-70  nonce_c (32)
//   71-86  psk_id (16)
//   87-94  session_id (8, BE)
//   95-126 e_pub_s (32)
//   127-158 nonce_s (32)
//   159-190 x_pub_s (32)
//   191-192 flags (2, BE)
//   итого 193 байта
Result<crypto::Sha256Digest, CryptoError> compute_transcript(
    const crypto::X25519Public& e_pub_c,
    const std::array<Byte, 32>& nonce_c,
    const std::array<Byte, 16>& psk_id,
    uint64_t session_id,
    const crypto::X25519Public& e_pub_s,
    const std::array<Byte, 32>& nonce_s,
    const crypto::X25519Public& x_pub_s,
    uint16_t flags) noexcept
{
    std::array<Byte, 193> buf{};

    constexpr char tag[] = "srt1-v1";
    for (int i = 0; i < 7; ++i) {
        buf[static_cast<std::size_t>(i)] = static_cast<Byte>(tag[i]);
    }

    std::copy(e_pub_c.begin(), e_pub_c.end(), buf.begin() + 7);
    std::copy(nonce_c.begin(), nonce_c.end(), buf.begin() + 39);
    std::copy(psk_id.begin(), psk_id.end(), buf.begin() + 71);

    for (int i = 7; i >= 0; --i) {
        buf[87 + (7 - i)] = static_cast<Byte>((session_id >> (i * 8)) & 0xFF);
    }

    std::copy(e_pub_s.begin(), e_pub_s.end(), buf.begin() + 95);
    std::copy(nonce_s.begin(), nonce_s.end(), buf.begin() + 127);
    std::copy(x_pub_s.begin(), x_pub_s.end(), buf.begin() + 159);

    buf[191] = static_cast<Byte>((flags >> 8) & 0xFF);
    buf[192] = static_cast<Byte>(flags & 0xFF);

    return crypto::sha256(buf);
}

bool all_zero(Bytes data) noexcept {
    for (Byte b : data) {
        if (b != Byte{0}) return false;
    }
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

Result<ClientHandshakeState, CryptoError> client_init(
    const std::array<Byte, 16>& psk_id) noexcept
{
    ClientHandshakeState st{};

    auto eph = crypto::x25519_generate();
    if (!eph) return eph.error();
    st.e_priv_c = eph->priv;
    st.e_pub_c = eph->pub;

    auto nonce = crypto::random_array<32>();
    if (!nonce) return nonce.error();
    st.nonce_c = *nonce;

    if (!all_zero(psk_id)) {
        std::copy(psk_id.begin(), psk_id.end(), st.psk_id.begin());
    }
    return st;
}

Result<std::array<Byte, CELL_MIN_SIZE>, CryptoError> client_build_c1(
    ClientHandshakeState& state) noexcept
{
    std::array<Byte, CELL_MIN_SIZE> cell{};

    proto::CellHeader hdr{};
    hdr.version = proto::PROTOCOL_VERSION;
    hdr.type = proto::CellType::HS_CLIENT_HELLO;
    hdr.flags = 0;
    hdr.session_id = 0;
    hdr.counter = 0;
    if (!proto::serialize_header(hdr,
                                 MutableBytesN<32>(cell.data(), proto::HEADER_SIZE))) {
        return CryptoError::Internal;
    }

    auto* p = cell.data() + proto::HEADER_SIZE;
    std::copy(state.e_pub_c.begin(), state.e_pub_c.end(), p);         // +0..31
    std::copy(state.nonce_c.begin(), state.nonce_c.end(), p + 32);    // +32..63
    std::copy(state.psk_id.begin(), state.psk_id.end(), p + 64);      // +64..79
    // +80..95  reserved (нули)
    // +96..479 padding (нули)

    return cell;
}

Result<void, CryptoError> client_verify_s1auth(
    ClientHandshakeState& state,
    std::span<const Byte, 32> pinned_ed_pub,
    Bytes s1auth_cell) noexcept
{
    if (s1auth_cell.size() < CELL_MIN_SIZE) {
        return CryptoError::DecodeFailure;
    }

    auto hdr = proto::deserialize_header(s1auth_cell);
    if (!hdr) return CryptoError::DecodeFailure;
    if (hdr->version != proto::PROTOCOL_VERSION) {
        return CryptoError::DecodeFailure;
    }
    if (hdr->type != proto::CellType::HS_SERVER_AUTH) {
        return CryptoError::DecodeFailure;
    }
    if (hdr->counter != 0) {
        return CryptoError::DecodeFailure;
    }

    const Bytes payload = s1auth_cell.subspan(proto::HEADER_SIZE,
                                              CELL_MIN_SIZE - proto::HEADER_SIZE);

    uint64_t sid = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        sid = (sid << 8) | static_cast<uint64_t>(payload[i]);
    }
    if (hdr->session_id != sid) {
        return CryptoError::DecodeFailure;
    }
    state.session_id = sid;

    std::copy(payload.begin() + 8, payload.begin() + 40, state.e_pub_s.begin());
    std::copy(payload.begin() + 40, payload.begin() + 72, state.nonce_s.begin());
    std::copy(payload.begin() + 72, payload.begin() + 104, state.x_pub_s.begin());

    Ed25519Signature sig{};
    std::copy(payload.begin() + 104, payload.begin() + 168, sig.begin());

    auto T = compute_transcript(state.e_pub_c, state.nonce_c, state.psk_id,
                                state.session_id, state.e_pub_s, state.nonce_s,
                                state.x_pub_s, hdr->flags);
    if (!T) return T.error();
    state.transcript = *T;

    auto ok = crypto::ed25519_verify(pinned_ed_pub, *T, sig);
    if (!ok) return ok.error();
    if (!*ok) return CryptoError::BadSignature;

    state.flags = hdr->flags;
    return {};
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

Result<ServerHandshakeState, CryptoError> server_recv_c1(Bytes c1_cell) noexcept {
    if (c1_cell.size() < CELL_MIN_SIZE) {
        return CryptoError::DecodeFailure;
    }

    auto hdr = proto::deserialize_header(c1_cell);
    if (!hdr) return CryptoError::DecodeFailure;
    if (hdr->version != proto::PROTOCOL_VERSION) {
        return CryptoError::DecodeFailure;
    }
    if (hdr->type != proto::CellType::HS_CLIENT_HELLO) {
        return CryptoError::DecodeFailure;
    }

    ServerHandshakeState st{};

    const Bytes payload = c1_cell.subspan(proto::HEADER_SIZE,
                                          CELL_MIN_SIZE - proto::HEADER_SIZE);

    // e_pub_c: payload[0..31]
    std::copy(payload.begin(), payload.begin() + 32, st.e_pub_c.begin());
    // nonce_c: payload[32..63]
    std::copy(payload.begin() + 32, payload.begin() + 64, st.nonce_c.begin());
    // psk_id: payload[64..79]
    std::copy(payload.begin() + 64, payload.begin() + 80, st.psk_id.begin());

    auto eph = crypto::x25519_generate();
    if (!eph) return eph.error();
    st.e_priv_s = eph->priv;
    st.e_pub_s = eph->pub;

    auto nonce_s = crypto::random_array<32>();
    if (!nonce_s) return nonce_s.error();
    st.nonce_s = *nonce_s;

    auto sid = crypto::random_array<8>();
    if (!sid) return sid.error();
    st.session_id = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        st.session_id = (st.session_id << 8) | static_cast<uint64_t>((*sid)[i]);
    }

    st.flags = 0;
    return st;
}

Result<std::array<Byte, CELL_MIN_SIZE>, CryptoError> server_build_s1auth(
    ServerHandshakeState& state,
    const ServerKeypair& identity) noexcept
{
    auto T = compute_transcript(state.e_pub_c, state.nonce_c, state.psk_id,
                                state.session_id, state.e_pub_s, state.nonce_s,
                                identity.x_pub, state.flags);
    if (!T) return T.error();
    state.transcript = *T;
    state.x_pub_s = identity.x_pub;

    auto sig = crypto::ed25519_sign(identity.ed_priv_seed, *T);
    if (!sig) return sig.error();
    state.signature = *sig;

    std::array<Byte, CELL_MIN_SIZE> cell{};

    proto::CellHeader hdr{};
    hdr.version = proto::PROTOCOL_VERSION;
    hdr.type = proto::CellType::HS_SERVER_AUTH;
    hdr.flags = state.flags;
    hdr.session_id = state.session_id;
    hdr.counter = 0;
    if (!proto::serialize_header(hdr,
                                 MutableBytesN<32>(cell.data(), proto::HEADER_SIZE))) {
        return CryptoError::Internal;
    }

    auto* p = cell.data() + proto::HEADER_SIZE;
    // session_id BE: payload[0..7]
    for (int i = 7; i >= 0; --i) {
        p[7 - i] = static_cast<Byte>((state.session_id >> (i * 8)) & 0xFF);
    }
    // e_pub_s: payload[8..39]
    std::copy(state.e_pub_s.begin(), state.e_pub_s.end(), p + 8);
    // nonce_s: payload[40..71]
    std::copy(state.nonce_s.begin(), state.nonce_s.end(), p + 40);
    // x_pub_s: payload[72..103]
    std::copy(state.x_pub_s.begin(), state.x_pub_s.end(), p + 72);
    // sig: payload[104..167]
    std::copy(state.signature.begin(), state.signature.end(), p + 104);
    // payload[168..479] padding (нули)

    return cell;
}

} // namespace srts::session