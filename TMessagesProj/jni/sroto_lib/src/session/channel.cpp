#include "srts/session/channel.h"

#include "srts/crypto/random.h"
#include "srts/protocol/cell.h"

#include <openssl/crypto.h>

#include <algorithm>

namespace srts::session {
namespace {

bool is_all_zero(Bytes b) noexcept {
    return std::all_of(b.begin(), b.end(), [](Byte x) { return x == Byte{0}; });
}

} // namespace

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

Result<Channel, ChannelError> Channel::create(
    bool as_client,
    SessionKeys keys,
    uint64_t session_id,
    crypto::X25519Private session_eph_priv,
    crypto::X25519Public peer_eph_pub) noexcept
{
    Channel ch(session_id, session_eph_priv, peer_eph_pub);
    if (as_client) {
        ch.send_ = {keys.chain_send, keys.root_send, keys.ns_send, 0, 0};
        ch.recv_ = {keys.chain_recv, keys.root_recv, keys.ns_recv, 0, 0};
    } else {
        ch.send_ = {keys.chain_recv, keys.root_recv, keys.ns_recv, 0, 0};
        ch.recv_ = {keys.chain_send, keys.root_send, keys.ns_send, 0, 0};
    }
    // Параметр-копию SessionKeys больше не используем; стираем.
    OPENSSL_cleanse(&keys, sizeof(keys));
    return ch;
}

Result<Channel, ChannelError> Channel::create_client(
    SessionKeys keys,
    uint64_t session_id,
    crypto::X25519Private session_eph_priv,
    crypto::X25519Public peer_eph_pub) noexcept
{
    return create(true, keys, session_id, session_eph_priv, peer_eph_pub);
}

Result<Channel, ChannelError> Channel::create_server(
    SessionKeys keys,
    uint64_t session_id,
    crypto::X25519Private session_eph_priv,
    crypto::X25519Public peer_eph_pub) noexcept
{
    return create(false, keys, session_id, session_eph_priv, peer_eph_pub);
}

Channel::Channel(uint64_t session_id,
                 crypto::X25519Private session_eph_priv,
                 crypto::X25519Public peer_eph_pub) noexcept
    : session_id_(session_id),
      session_eph_priv_(session_eph_priv),
      peer_eph_pub_(peer_eph_pub)
{}

Channel::Channel(Channel&& o) noexcept
    : send_(o.send_),
      recv_(o.recv_),
      session_id_(o.session_id_),
      session_eph_priv_(o.session_eph_priv_),
      peer_eph_pub_(o.peer_eph_pub_)
{
    o.wipe();
}

Channel& Channel::operator=(Channel&& o) noexcept {
    if (this == &o) {
        return *this;
    }
    wipe();
    send_ = o.send_;
    recv_ = o.recv_;
    session_id_ = o.session_id_;
    session_eph_priv_ = o.session_eph_priv_;
    peer_eph_pub_ = o.peer_eph_pub_;
    o.wipe();
    return *this;
}

Channel::~Channel() {
    wipe();
}

void Channel::wipe() noexcept {
    OPENSSL_cleanse(send_.chain.data(), send_.chain.size());
    OPENSSL_cleanse(send_.root.data(), send_.root.size());
    OPENSSL_cleanse(send_.ns.data(), send_.ns.size());
    OPENSSL_cleanse(recv_.chain.data(), recv_.chain.size());
    OPENSSL_cleanse(recv_.root.data(), recv_.root.size());
    OPENSSL_cleanse(recv_.ns.data(), recv_.ns.size());
    OPENSSL_cleanse(session_eph_priv_.data(), session_eph_priv_.size());
    OPENSSL_cleanse(peer_eph_pub_.data(), peer_eph_pub_.size());
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

Result<std::size_t, ChannelError> Channel::build_cell(
    proto::CellType type, Bytes payload, std::size_t cell_size,
    SendCell& out) noexcept
{
    proto::CellHeader hdr{};
    hdr.type = type;
    hdr.session_id = session_id_;
    hdr.counter = send_.counter;

    // Каждая ячейка продвигает цепочку: ключ сообщения — mk_i.
    auto mk = chain_step(send_.chain);
    if (!mk) {
        return ChannelError::Internal;
    }

    MutableBytes out_buf(out.bytes.data(), cell_size);
    auto r = proto::cell_encrypt(hdr, fixed_bytes<4>(send_.ns), send_.counter,
                                 key32(*mk), payload, out_buf);
    if (!r) {
        return ChannelError::Internal;
    }
    out.size = cell_size;
    return out.size;
}

Result<void, ChannelError> Channel::emit_ratchet(SendCell& out) noexcept {
    // 1. Свежие эфемерный ключ и random для следующего набора ключей.
    auto kp = crypto::x25519_generate();
    auto nonce_r = crypto::random_array<32>();
    if (!kp || !nonce_r) {
        return ChannelError::Internal;
    }

    // 2. payload = e_pub_new(32) || nonce_r(32) || reserved(16).
    std::array<Byte, RATCHET_PAYLOAD_SIZE> payload{};
    std::copy(kp->pub.begin(), kp->pub.end(), payload.begin());
    std::copy(nonce_r->begin(), nonce_r->end(), payload.begin() + 32);

    // 3. Ячейка шифруется СТАРОЙ цепочкой (её копию пир расшифрует прежде,
    //    чем применит ратчет). Размер всегда минимальный (512B).
    auto n = build_cell(proto::CellType::RATCHET, Bytes(payload),
                        proto::CELL_MIN_SIZE, out);
    if (!n) {
        return n.error();
    }

    // 4. DH-секрет: ee = X25519(новый_priv, peer_session_eph_pub).
    auto ee = crypto::x25519_shared(kp->priv, peer_eph_pub_);
    if (!ee || is_all_zero(Bytes(*ee))) {
        return ChannelError::Internal;
    }

    ++send_.counter; // ячейка RATCHET израсходовала текущий counter

    auto st = ratchet_step(send_.root, send_.chain, send_.ns, Bytes(*ee), Bytes(*nonce_r));
    if (!st) {
        return ChannelError::Internal;
    }
    send_.ratchet_count = 0;
    return {};
}

Result<SendResult, ChannelError> Channel::send_application(
    Bytes msg, std::size_t random_index) noexcept
{
    if (msg.size() > max_plaintext_size) {
        return ChannelError::TooLarge;
    }

    SendResult out;
    std::size_t n = 0;

    if (send_.ratchet_count == RATCHET_N) {
        auto r = emit_ratchet(out.cells[0]);
        if (!r) {
            return r.error();
        }
        n = 1;
    }

    const std::size_t L = proto::pick_cell_size(msg.size(), random_index);
    auto r = build_cell(proto::CellType::APP, msg, L, out.cells[n]);
    if (!r) {
        return r.error();
    }
    ++n;

    ++send_.counter;
    ++send_.ratchet_count;

    out.count = n;
    return out;
}

Result<SendResult, ChannelError> Channel::send_cover(std::size_t random_index) noexcept {
    SendResult out;
    const std::size_t L = proto::pick_cell_size(0, random_index);
    auto r = build_cell(proto::CellType::COVER, Bytes{}, L, out.cells[0]);
    if (!r) {
        return r.error();
    }
    ++send_.counter;
    out.count = 1;
    return out;
}

Result<SendResult, ChannelError> Channel::send_heartbeat() noexcept {
    SendResult out;
    auto r = build_cell(proto::CellType::HEARTBEAT, Bytes{},
                        proto::CELL_MIN_SIZE, out.cells[0]);
    if (!r) {
        return r.error();
    }
    ++send_.counter;
    out.count = 1;
    return out;
}

Result<SendResult, ChannelError> Channel::send_close() noexcept {
    SendResult out;
    auto r = build_cell(proto::CellType::CLOSE, Bytes{},
                        proto::CELL_MIN_SIZE, out.cells[0]);
    if (!r) {
        return r.error();
    }
    ++send_.counter;
    out.count = 1;
    return out;
}

// ---------------------------------------------------------------------------
// Receiving
// ---------------------------------------------------------------------------

Result<RecvResult, ChannelError> Channel::recv_cell(
    Bytes cell, MutableBytes plaintext_out) noexcept
{
    if (!proto::is_valid_cell_size(cell.size())) {
        return ChannelError::Malformed;
    }
    if (plaintext_out.size() < recv_buffer_size) {
        return ChannelError::Internal;
    }

    auto hdr = proto::deserialize_header(cell);
    if (!hdr) return ChannelError::BadHeader;
    if (hdr->version != proto::PROTOCOL_VERSION) return ChannelError::Version;
    if (hdr->session_id != session_id_) return ChannelError::SessionMismatch;
    if (hdr->counter != recv_.counter) return ChannelError::CounterReplay;

    const proto::CellType type = hdr->type;
    if (type == proto::CellType::RATCHET) {
        if (recv_.ratchet_count != RATCHET_N) return ChannelError::RatchetFailed;
    } else if (!(type == proto::CellType::APP ||
                 type == proto::CellType::COVER ||
                 type == proto::CellType::HEARTBEAT ||
                 type == proto::CellType::CLOSE)) {
        return ChannelError::Malformed;
    }

    // Работаем с локальной копией; коммит только после успешной проверки тега.
    Dir next = recv_;
    ++next.counter;
    auto mk = chain_step(next.chain);
    if (!mk) return ChannelError::Internal;

    auto app = proto::cell_decrypt(key32(*mk), fixed_bytes<4>(next.ns),
                                   cell, plaintext_out);
    if (!app) {
        switch (app.error()) {
            case crypto::AeadError::BadParam:  return ChannelError::Malformed;
            case crypto::AeadError::Internal:  return ChannelError::Internal;
            case crypto::AeadError::TagMismatch: return ChannelError::Decrypt;
        }
        return ChannelError::Internal;
    }

    // Тег валиден — коммитим состояние.
    recv_ = next;

    switch (type) {
        case proto::CellType::RATCHET: {
            if (*app != RATCHET_PAYLOAD_SIZE) return ChannelError::Malformed;
            std::array<Byte, 32> e_pub_new{};
            std::array<Byte, 32> nonce_r{};
            std::copy_n(plaintext_out.begin(), 32, e_pub_new.begin());
            std::copy_n(plaintext_out.begin() + 32, 32, nonce_r.begin());
            if (is_all_zero(Bytes(e_pub_new))) return ChannelError::RatchetFailed;

            auto ee = crypto::x25519_shared(session_eph_priv_, Bytes(e_pub_new));
            if (!ee || is_all_zero(Bytes(*ee))) return ChannelError::RatchetFailed;

            auto st = ratchet_step(recv_.root, recv_.chain, recv_.ns,
                                   Bytes(*ee), Bytes(nonce_r));
            if (!st) return ChannelError::Internal;
            recv_.ratchet_count = 0;
            return RecvResult{RecvType::Ratchet, 0};
        }
        case proto::CellType::APP:
            ++recv_.ratchet_count;
            return RecvResult{RecvType::Application, *app};
        case proto::CellType::COVER:  return RecvResult{RecvType::Cover, 0};
        case proto::CellType::HEARTBEAT: return RecvResult{RecvType::Heartbeat, 0};
        case proto::CellType::CLOSE:  return RecvResult{RecvType::Close, 0};
    }
    return ChannelError::Malformed;
}

} // namespace srts::session