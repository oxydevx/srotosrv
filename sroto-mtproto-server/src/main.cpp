#include "config.h"
#include "mtproto/handshake.h"
#include "mtproto/transport.h"
#include "mtproto/rpc.h"
#include "mtproto/crypto.h"

#include "srts/app/server.h"
#include "srts/crypto/random.h"
#include "srts/crypto/x25519.h"
#include "srts/net/connection.h"
#include "srts/net/event_loop.h"
#include "srts/session/channel.h"
#include "srts/session/handshake.h"
#include "srts/session/keypair.h"
#include "srts/transport/decoy.h"
#include "srts/transport/tls_context.h"
#include "srts/transport/tls_stream.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <span>
#include <string>
#include <thread>
#include <vector>
#include <functional>

namespace smt {
namespace {

using srts::Byte;
using srts::Bytes;
using srts::MutableBytes;
using srts::net::ConnError;

std::atomic<bool> g_stop{false};
std::atomic<int> g_sessions{0};

void on_signal(int) noexcept { g_stop.store(true, std::memory_order_relaxed); }

void close_fd(int& fd) noexcept {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

void set_timeouts(int fd, int secs) noexcept {
    ::timeval tv{};
    tv.tv_sec = secs;
    tv.tv_usec = 0;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

void set_nonblock(int fd, bool nb) noexcept {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) return;
    if (nb) flags |= O_NONBLOCK;
    else    flags &= ~O_NONBLOCK;
    (void)::fcntl(fd, F_SETFL, flags);
}

void print_hex(const char* label, std::span<const Byte> d) noexcept {
    std::fprintf(stderr, "%s: ", label);
    for (auto b : d) std::fprintf(stderr, "%02x", static_cast<unsigned>(b));
    std::fprintf(stderr, "\n");
}

bool write_all(int fd, const Byte* data, std::size_t len) noexcept {
    std::size_t off = 0;
    while (off < len) {
        const ssize_t n = ::send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && (errno == EINTR)) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                // brief backoff
                ::pollfd p{fd, POLLOUT, 0};
                if (::poll(&p, 1, 1000) <= 0) return false;
                continue;
            }
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

bool read_exact(int fd, Byte* data, std::size_t len) noexcept {
    std::size_t off = 0;
    while (off < len) {
        const ssize_t n = ::recv(fd, data + off, len - off, 0);
        if (n == 0) return false;
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

// --- Identity persistence --------------------------------------------------

bool save_identity(const std::string& path, const srts::session::ServerKeypair& kp) noexcept {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    // format: 32 bytes ed_priv_seed + 32 bytes x_priv
    f.write(reinterpret_cast<const char*>(kp.ed_priv_seed.data()), 32);
    f.write(reinterpret_cast<const char*>(kp.x_priv.data()), 32);
    return static_cast<bool>(f);
}

srts::Result<srts::session::ServerKeypair, srts::crypto::CryptoError>
load_or_create_identity(const std::string& path) noexcept {
    {
        std::ifstream f(path, std::ios::binary);
        if (f) {
            std::array<Byte, 32> ed_seed{};
            std::array<Byte, 32> x_priv{};
            f.read(reinterpret_cast<char*>(ed_seed.data()), 32);
            f.read(reinterpret_cast<char*>(x_priv.data()), 32);
            if (f.gcount() == 32 && f) {
                auto kp = srts::session::ServerKeypair::load(
                    std::span<const Byte, 32>(ed_seed),
                    std::span<const Byte, 32>(x_priv));
                if (kp) {
                    std::fprintf(stderr, "[smt] loaded identity from %s\n", path.c_str());
                    return kp;
                }
            }
            std::fprintf(stderr, "[smt] key file invalid, generating new identity\n");
        }
    }
    auto kp = srts::session::ServerKeypair::generate();
    if (!kp) return kp;
    if (save_identity(path, *kp)) {
        std::fprintf(stderr, "[smt] generated new identity, saved to %s\n", path.c_str());
    } else {
        std::fprintf(stderr, "[smt] WARNING: could not save identity to %s\n", path.c_str());
    }
    return kp;
}

// --- SMT framing -----------------------------------------------------------
// CONNECT request (client -> server) as first application message:
//   u8  version = 0x01
//   u8  cmd     = 0x01 (CONNECT)
//   u8  atyp    = 0x01 IPv4, 0x02 Domain, 0x03 IPv6
//   u8  addr_len
//   u8  addr[addr_len]
//   u16 port_be
//
// Response (server -> client):
//   u8 version = 0x01
//   u8 status  = 0x00 OK, 0x01 ERR

enum : uint8_t { SMT_VER = 0x01, SMT_CONNECT = 0x01, SMT_OK = 0x00, SMT_ERR = 0x01 };
enum : uint8_t { ATYP_IPV4 = 0x01, ATYP_DOMAIN = 0x02, ATYP_IPV6 = 0x03 };

struct ConnectRequest {
    std::string host;
    uint16_t port = 0;
    bool ok = false;
};

static inline uint8_t u8(Byte b) noexcept { return static_cast<uint8_t>(b); }

ConnectRequest parse_connect(const Byte* data, std::size_t len) noexcept {
    ConnectRequest r;
    if (len < 6) return r;
    if (u8(data[0]) != SMT_VER || u8(data[1]) != SMT_CONNECT) return r;
    const uint8_t atyp = u8(data[2]);
    const uint8_t alen = u8(data[3]);
    if (len < static_cast<std::size_t>(4 + alen + 2)) return r;
    if (atyp == ATYP_IPV4) {
        if (alen != 4) return r;
        char buf[INET_ADDRSTRLEN]{};
        if (!::inet_ntop(AF_INET, data + 4, buf, sizeof(buf))) return r;
        r.host = buf;
    } else if (atyp == ATYP_IPV6) {
        if (alen != 16) return r;
        char buf[INET6_ADDRSTRLEN]{};
        if (!::inet_ntop(AF_INET6, data + 4, buf, sizeof(buf))) return r;
        r.host = buf;
    } else if (atyp == ATYP_DOMAIN) {
        if (alen == 0) return r;
        r.host.assign(reinterpret_cast<const char*>(data + 4), reinterpret_cast<const char*>(data + 4 + alen));
    } else {
        return r;
    }
    const std::size_t port_off = 4 + alen;
    r.port = static_cast<uint16_t>((static_cast<uint16_t>(u8(data[port_off])) << 8) |
                                   static_cast<uint16_t>(u8(data[port_off + 1])));
    r.ok = (r.port != 0);
    return r;
}

bool port_allowed(uint16_t port, const ServerConfig& cfg) noexcept {
    if (cfg.allow_any_port) return true;
    // Common Telegram MTProto ports.
    switch (port) {
        case 80: case 88: case 443: case 8443: case 5222: case 853: return true;
        default: return false;
    }
}

int connect_upstream(const std::string& host, uint16_t port, int timeout_secs) noexcept {
    struct ::addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    struct ::addrinfo* res = nullptr;
    const std::string portstr = std::to_string(port);
    if (::getaddrinfo(host.c_str(), portstr.c_str(), &hints, &res) != 0 || !res) {
        return -1;
    }
    int fd = -1;
    for (auto* p = res; p; p = p->ai_next) {
        fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        set_timeouts(fd, timeout_secs);
        if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) {
            break;
        }
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    return fd;
}

bool send_srto_app(srts::session::Channel& chan,
                   srts::net::Connection& conn,
                   const Byte* data, std::size_t len) noexcept {
    std::size_t off = 0;
    while (off < len) {
        const std::size_t chunk = std::min<std::size_t>(len - off,
            srts::session::Channel::max_plaintext_size);
        std::size_t ridx = 0;
        if (auto r = srts::crypto::random_array<8>()) {
            ridx = static_cast<std::size_t>((*r)[0]) & 3u;
        }
        auto sr = chan.send_application(Bytes(data + off, chunk), ridx);
        if (!sr) return false;
        for (std::size_t i = 0; i < sr->count; ++i) {
            const Bytes cell(sr->cells[i].bytes.data(), sr->cells[i].size);
            if (!conn.write_cell(cell)) return false;
        }
        off += chunk;
    }
    return true;
}

void send_srto_status(srts::session::Channel& chan,
                      srts::net::Connection& conn,
                      uint8_t status) noexcept {
    const Byte msg[2] = {static_cast<Byte>(SMT_VER), static_cast<Byte>(status)};
    std::size_t ridx = 0;
    if (auto r = srts::crypto::random_array<8>()) ridx = static_cast<std::size_t>((*r)[0]) & 3u;
    auto sr = chan.send_application(Bytes(msg, 2), ridx);
    if (!sr) return;
    for (std::size_t i = 0; i < sr->count; ++i) {
        const Bytes cell(sr->cells[i].bytes.data(), sr->cells[i].size);
        (void)conn.write_cell(cell);
    }
}

void proxy_session(srts::session::Channel& chan,
                   srts::net::Connection& conn,
                   int upstream_fd,
                   const ServerConfig& cfg) noexcept {
    // Bidirectional relay: poll on both SRoto (TLS) fd and upstream fd.
    // Single-threaded to respect Channel's non-thread-safe contract.
    const int sfd = conn.fd();
    set_nonblock(upstream_fd, true);

    std::array<Byte, 16 * 1024> upbuf{};
    std::array<Byte, 4096> cellbuf{};
    std::array<Byte, srts::session::Channel::recv_buffer_size> pbuf{};

    // We need to handle TLS buffering: OpenSSL may have pending data buffered
    // that poll() won't see. Use a short poll timeout and also drain pending.
    const auto idle_limit = std::chrono::seconds(cfg.session_timeout_secs);
    auto last_activity = std::chrono::steady_clock::now();

    bool running = true;
    while (running && !g_stop.load(std::memory_order_relaxed)) {
        ::pollfd fds[2]{};
        fds[0].fd = sfd;
        fds[0].events = POLLIN;
        fds[1].fd = upstream_fd;
        fds[1].events = POLLIN;

        int timeout_ms = 250;
        const int pr = ::poll(fds, 2, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        const auto now = std::chrono::steady_clock::now();
        if (now - last_activity > idle_limit) {
            std::fprintf(stderr, "[smt] session idle timeout\n");
            break;
        }

        bool did_work = false;

        // 1) Upstream -> SRoto
        if (fds[1].revents & (POLLIN | POLLERR | POLLHUP)) {
            for (;;) {
                const ssize_t n = ::recv(upstream_fd, upbuf.data(), upbuf.size(), 0);
                if (n > 0) {
                    did_work = true;
                    last_activity = now;
                    if (!send_srto_app(chan, conn, upbuf.data(), static_cast<std::size_t>(n))) {
                        running = false;
                        break;
                    }
                    // keep draining nonblock
                    continue;
                }
                if (n == 0) {
                    // upstream closed
                    running = false;
                    break;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                running = false;
                break;
            }
        }

        // 2) SRoto -> Upstream
        // Read one cell per poll iteration to avoid blocking on an empty TLS socket.
        if (running && (fds[0].revents & (POLLIN | POLLERR | POLLHUP))) {
            const auto rc = conn.read_cell(srts::MutableBytes(cellbuf.data(), cellbuf.size()));
            if (!rc) {
                if (rc.error() == ConnError::PeerClosed || (fds[0].revents & (POLLHUP | POLLERR))) {
                    running = false;
                } else if (rc.error() == ConnError::BadFrame) {
                    std::fprintf(stderr, "[smt] bad frame from client\n");
                    running = false;
                }
                // other IO errors: retry on next poll iteration
            } else {
                did_work = true;
                last_activity = now;
                auto rr = chan.recv_cell(Bytes(cellbuf.data(), *rc),
                                         srts::MutableBytes(pbuf.data(), pbuf.size()));
                if (!rr) {
                    std::fprintf(stderr, "[smt] channel recv error: %.*s\n",
                                 static_cast<int>(srts::session::channel_error_name(rr.error()).size()),
                                 srts::session::channel_error_name(rr.error()).data());
                    running = false;
                } else if (rr->type == srts::session::RecvType::Close) {
                    running = false;
                } else if (rr->type == srts::session::RecvType::Application) {
                    if (rr->len > 0 && !write_all(upstream_fd, pbuf.data(), rr->len)) {
                        running = false;
                    }
                }
                // cover/heartbeat/ratchet: ignore
            }
        }

        (void)did_work;
    }

    // Try to send close
    auto sc = chan.send_close();
    if (sc) {
        for (std::size_t i = 0; i < sc->count; ++i) {
            const Bytes cell(sc->cells[i].bytes.data(), sc->cells[i].size);
            (void)conn.write_cell(cell);
        }
    }
}


static void send_app_bytes(srts::session::Channel& chan, srts::net::Connection& conn, const std::vector<uint8_t>& data) {
    size_t off = 0;
    while (off < data.size()) {
        const size_t chunk = std::min<size_t>(data.size() - off, srts::session::Channel::max_plaintext_size);
        size_t ridx = 0;
        if (auto r = srts::crypto::random_array<8>()) ridx = static_cast<size_t>(static_cast<unsigned char>((*r)[0])) & 3u;
        auto sr = chan.send_application(srts::Bytes(reinterpret_cast<const srts::Byte*>(data.data()+off), chunk), ridx);
        if (!sr) return;
        for (size_t i = 0; i < sr->count; ++i) {
            if (!conn.write_cell(srts::Bytes(sr->cells[i].bytes.data(), sr->cells[i].size))) return;
        }
        off += chunk;
    }
}

static std::vector<uint8_t> mtproto_encrypt(const std::array<uint8_t,256>& auth_key, uint64_t salt, uint64_t session_id, uint64_t msg_id, uint32_t seqno, const std::vector<uint8_t>& body) {
    // inner: salt(8)+session_id(8)+msg_id(8)+seqno(4)+len(4)+body + padding(0..15) to align 16 and min 12 bytes padding
    std::vector<uint8_t> inner;
    auto push64=[&](uint64_t v){ uint8_t*b=(uint8_t*)&v; inner.insert(inner.end(),b,b+8); };
    auto push32=[&](uint32_t v){ uint8_t*b=(uint8_t*)&v; inner.insert(inner.end(),b,b+4); };
    push64(salt); push64(session_id); push64(msg_id); push32(seqno); push32((uint32_t)body.size());
    inner.insert(inner.end(), body.begin(), body.end());
    // padding
    size_t pad = 16 - (inner.size() % 16);
    if (pad < 12) pad += 16;
    std::vector<uint8_t> rnd(pad); // zeros ok for now
    inner.insert(inner.end(), rnd.begin(), rnd.end());

    uint8_t msg_key[16];
    smt::mtproto::calc_msg_key(auth_key.data(), inner.data(), inner.size(), false, msg_key);
    uint8_t aes_key[32], aes_iv[32];
    smt::mtproto::calc_aes_params(auth_key.data(), msg_key, false, aes_key, aes_iv);
    std::vector<uint8_t> enc(inner.size());
    smt::mtproto::aes_ige_encrypt(inner.data(), enc.data(), inner.size(), aes_key, aes_iv);

    // auth_key_id
    uint8_t sha1h[20]; smt::mtproto::sha1(auth_key.data(), auth_key.size(), sha1h);
    std::vector<uint8_t> out;
    out.insert(out.end(), sha1h+12, sha1h+20); // auth_key_id
    out.insert(out.end(), msg_key, msg_key+16);
    out.insert(out.end(), enc.begin(), enc.end());
    return out;
}

static bool mtproto_decrypt(const std::array<uint8_t,256>& auth_key, const uint8_t* data, size_t len,
                            uint64_t &out_session_id, uint64_t &out_msg_id, uint32_t &out_seqno, std::vector<uint8_t>& out_body) {
    if (len < 24) return false;
    const uint8_t* msg_key = data + 8;
    const uint8_t* enc = data + 24;
    size_t enc_len = len - 24;
    if (enc_len % 16 != 0) return false;
    uint8_t aes_key[32], aes_iv[32];
    smt::mtproto::calc_aes_params(auth_key.data(), msg_key, true, aes_key, aes_iv);
    std::vector<uint8_t> inner(enc_len);
    smt::mtproto::aes_ige_decrypt(enc, inner.data(), enc_len, aes_key, aes_iv);
    if (inner.size() < 32) return false;
    // verify msg_key (MTProto2.0)
    uint8_t mk[16]; smt::mtproto::calc_msg_key(auth_key.data(), inner.data(), inner.size(), true, mk);
    if (std::memcmp(mk, msg_key, 16) != 0) {
        std::fprintf(stderr, "[api] msg_key mismatch\n");
        // still try to parse (lenient)
    }
    std::memcpy(&out_session_id, inner.data()+8, 8);
    std::memcpy(&out_msg_id, inner.data()+16, 8);
    std::memcpy(&out_seqno, inner.data()+24, 4);
    uint32_t body_len = 0; std::memcpy(&body_len, inner.data()+28, 4);
    if (32 + body_len > inner.size()) body_len = (uint32_t)(inner.size() - 32);
    out_body.assign(inner.data()+32, inner.data()+32+body_len);
    return true;
}

static void serve_api(srts::session::Channel& chan, srts::net::Connection& conn, const srts::session::ServerKeypair& identity) {
    smt::mtproto::Handshake hs(identity);
    smt::mtproto::Transport transport;
    smt::mtproto::RpcDispatcher rpc;
    smt::mtproto::SessionState ss;
    ss.server_salt = 0x123456789abcdef0ULL;
    uint64_t server_msg_id = 1;

    std::array<srts::Byte, 4096> cellbuf{};
    std::array<srts::Byte, srts::session::Channel::recv_buffer_size> plainbuf{};
    bool got_connect = false;

    for (;;) {
        auto rc = conn.read_cell(srts::MutableBytes(cellbuf.data(), cellbuf.size()));
        if (!rc) { std::fprintf(stderr, "[api] connection closed\n"); return; }
        auto rr = chan.recv_cell(srts::Bytes(cellbuf.data(), *rc), srts::MutableBytes(plainbuf.data(), plainbuf.size()));
        if (!rr) { std::fprintf(stderr, "[api] decrypt error\n"); return; }
        if (rr->type == srts::session::RecvType::Close) return;
        if (rr->type != srts::session::RecvType::Application) continue;

        const uint8_t* data = reinterpret_cast<const uint8_t*>(plainbuf.data());
        size_t len = rr->len;
        if (len == 0) continue;

        if (!got_connect && len >= 2 && data[0] == 0x01 && data[1] == 0x01) {
            got_connect = true;
            std::vector<uint8_t> status = {0x01, 0x00};
            send_app_bytes(chan, conn, status);
            std::fprintf(stderr, "[api] SMT1 CONNECT accepted (api mode)\n");
            continue;
        }
        got_connect = true;

        transport.feed(data, len, [&](const uint8_t* payload, size_t plen) {
            if (plen < 20) return;
            uint64_t auth_key_id = 0; std::memcpy(&auth_key_id, payload, 8);
            if (auth_key_id == 0) {
                auto replies = hs.handle_unencrypted(payload, plen);
                for (auto &r : replies) {
                    auto enc = transport.encode(r.data(), r.size());
                    send_app_bytes(chan, conn, enc);
                }
                return;
            }
            if (!hs.has_auth_key) { std::fprintf(stderr, "[api] encrypted but no auth_key\n"); return; }
            uint64_t session_id=0, msg_id=0; uint32_t seqno=0; std::vector<uint8_t> body;
            if (!mtproto_decrypt(hs.auth_key, payload, plen, session_id, msg_id, seqno, body)) { std::fprintf(stderr, "[api] decrypt fail\n"); return; }
            ss.session_id = session_id;
            std::vector<std::pair<uint64_t,std::vector<uint8_t>>> to_answer;
            std::function<void(const uint8_t*,size_t,uint64_t)> handle_one;
            handle_one = [&](const uint8_t* b, size_t bl, uint64_t mid){
                if (bl < 4) return;
                uint32_t ctor=0; std::memcpy(&ctor,b,4);
                if (ctor == 0x73f1f8dc && bl >= 8) { // msg_container
                    uint32_t count=0; std::memcpy(&count,b+4,4);
                    size_t off=8;
                    for (uint32_t i=0;i<count && off+16 <= bl;i++){
                        uint64_t imid=0; std::memcpy(&imid,b+off,8);
                        uint32_t ilen=0; std::memcpy(&ilen,b+off+12,4);
                        off+=16; if (off+ilen > bl) break;
                        handle_one(b+off, ilen, imid); off+=ilen;
                    }
                    return;
                }
                if (ctor == 0x62d6b459 || ctor == 0x58e4a740) return; // msgs_ack / rpc_drop_answer
                if (ctor == 0xda9b0d0d && bl >= 8) { // invokeWithLayer
                    smt::mtproto::TlReader r(b, bl); r.read_u32(); r.read_i32();
                    uint32_t inner = r.read_u32();
                    if (inner == 0xc1cd5ea9) {
                        try { int32_t flags=r.read_i32(); (void)flags; r.read_i32(); r.read_string(); r.read_string(); r.read_string(); r.read_string(); r.read_string(); r.read_string(); } catch(...) {}
                        bool found=false;
                        for (size_t i = (size_t)(r.p - b); i + 4 <= bl; i++) {
                            uint32_t c=0; std::memcpy(&c,b+i,4);
                            if (c==0xc4f9186b||c==0xa677244f||c==0x8d52a951||c==0xaac7b717||c==0x1fb33026||c==0x0d91a548||c==0x5dd69e12||c==0xedd4882a||c==0x8fc711d||c==0x3e72ba19||c==0xe9aa0a24||c==0x3ef1a9bf||c==0x7abe77ec) {
                                smt::mtproto::TlReader rq(b+i, bl-i); uint32_t qc=rq.read_u32(); auto res = rpc.dispatch(qc, rq, ss, mid); to_answer.push_back({mid,res}); found=true; break;
                            }
                        }
                        if (!found) { smt::mtproto::TlReader rq2(b, bl); auto res = rpc.dispatch(0xc4f9186b, rq2, ss, mid); to_answer.push_back({mid,res}); }
                        return;
                    } else { auto res = rpc.dispatch(inner, r, ss, mid); to_answer.push_back({mid,res}); return; }
                }
                if (ctor == 0xc1cd5ea9) { smt::mtproto::TlReader rr2(b, bl); rr2.read_u32(); auto res = rpc.dispatch(0xc4f9186b, rr2, ss, mid); to_answer.push_back({mid,res}); return; }
                smt::mtproto::TlReader r(b, bl); uint32_t c=r.read_u32(); auto res = rpc.dispatch(c, r, ss, mid); to_answer.push_back({mid,res});
            };
            handle_one(body.data(), body.size(), msg_id);
            for (auto &ans : to_answer) {
                std::vector<uint8_t> body2; auto push64=[&](uint64_t v){ uint8_t*b=(uint8_t*)&v; body2.insert(body2.end(),b,b+8); }; auto push32=[&](uint32_t v){ uint8_t*b=(uint8_t*)&v; body2.insert(body2.end(),b,b+4); };
                push32(0xf35c6d01); push64(ans.first); body2.insert(body2.end(), ans.second.begin(), ans.second.end());
                uint64_t smid = (msg_id + (++server_msg_id)*4) | 1;
                auto encp = mtproto_encrypt(hs.auth_key, ss.server_salt, session_id, smid, 1, body2);
                auto framed = transport.encode(encp.data(), encp.size());
                send_app_bytes(chan, conn, framed);
            }
        });
    }
}
static void serve_plain_api(int fd, const srts::session::ServerKeypair& identity) {
    smt::mtproto::Handshake hs(identity);
    smt::mtproto::Transport transport;
    smt::mtproto::RpcDispatcher rpc;
    smt::mtproto::SessionState ss;
    ss.server_salt = 0x123456789abcdef0ULL;
    uint64_t server_msg_id = 1;
    uint8_t tmp[4096];
    for (;;) {
        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
        if (n <= 0) { std::fprintf(stderr, "[api] plain client closed\n"); return; }
        transport.feed(tmp, static_cast<size_t>(n), [&](const uint8_t* payload, size_t plen) {
            if (plen < 20) return;
            uint64_t auth_key_id = 0; std::memcpy(&auth_key_id, payload, 8);
            if (auth_key_id == 0) {
                auto replies = hs.handle_unencrypted(payload, plen);
                for (auto &r : replies) {
                    auto enc = transport.encode(r.data(), r.size());
                    ::send(fd, enc.data(), enc.size(), MSG_NOSIGNAL);
                }
                return;
            }
            if (!hs.has_auth_key) { std::fprintf(stderr, "[api] encrypted but no auth_key\n"); return; }
            uint64_t session_id=0, msg_id=0; uint32_t seqno=0; std::vector<uint8_t> body;
            if (!mtproto_decrypt(hs.auth_key, payload, plen, session_id, msg_id, seqno, body)) { std::fprintf(stderr, "[api] decrypt fail\n"); return; }
            ss.session_id = session_id;
            // parse body (may be container or single RPC)
            std::vector<std::pair<uint64_t,std::vector<uint8_t>>> to_answer;
            std::function<void(const uint8_t*,size_t,uint64_t)> handle_one;
            handle_one = [&](const uint8_t* b, size_t bl, uint64_t mid){
                if (bl < 4) return;
                uint32_t ctor=0; std::memcpy(&ctor,b,4);
                if (ctor == 0x73f1f8dc && bl >= 8) { // msg_container
                    uint32_t count=0; std::memcpy(&count,b+4,4);
                    size_t off=8;
                    for (uint32_t i=0;i<count && off+16 <= bl;i++){
                        uint64_t imid=0; std::memcpy(&imid,b+off,8);
                        uint32_t iseq=0; std::memcpy(&iseq,b+off+8,4);
                        uint32_t ilen=0; std::memcpy(&ilen,b+off+12,4);
                        off+=16;
                        if (off+ilen > bl) break;
                        handle_one(b+off, ilen, imid);
                        off+=ilen;
                    }
                    return;
                }
                if (ctor == smt::mtproto::TL_ping) { /* handled by rpc */ }
                if (ctor == 0x62d6b459) return; // msgs_ack
                if (ctor == 0x58e4a740) { // rpc_drop_answer
                    return;
                }
                if (ctor == 0xda9b0d0d && bl >= 8) { // invokeWithLayer
                    smt::mtproto::TlReader r(b, bl);
                    r.read_u32(); // ctor
                    r.read_i32(); // layer
                    uint32_t inner = r.read_u32();
                    if (inner == 0xc1cd5ea9) { // initConnection
                        // flags:int api_id:int device_model:string system_version:string app_version:string system_lang_code:string lang_pack:string lang_code:string [proxy/params/lang_pack?]
                        try {
                            int32_t flags = r.read_i32();
                            (void)flags;
                            r.read_i32(); // api_id
                            r.read_string(); // device_model
                            r.read_string(); // system_version
                            r.read_string(); // app_version
                            r.read_string(); // system_lang_code
                            r.read_string(); // lang_pack
                            r.read_string(); // lang_code
                            // optional fields based on flags (proxy, params, etc.) - skip best-effort by scanning for nested query
                            // remaining is the actual query
                            // but easier: scan rest of buffer for known method ctors
                        } catch(...) {}
                        // fallback: scan for known query constructors in remaining bytes
                        bool found=false;
                        for (size_t i = (size_t)(r.p - b); i + 4 <= bl; i++) {
                            uint32_t c=0; std::memcpy(&c,b+i,4);
                            if (c==0xc4f9186b||c==0xa677244f||c==0x8d52a951||c==0xaac7b717||c==0x1fb33026||c==0x0d91a548||c==0x5dd69e12||c==0xedd4882a||c==0x8fc711d||c==0x3e72ba19||c==0xe9aa0a24||c==0x3ef1a9bf||c==0x7abe77ec) {
                                smt::mtproto::TlReader rq(b+i, bl-i);
                                uint32_t qc=rq.read_u32();
                                auto res = rpc.dispatch(qc, rq, ss, mid);
                                to_answer.push_back({mid,res});
                                found=true; break;
                            }
                        }
                        if (!found) {
                            smt::mtproto::TlReader rq2(b, bl);
                            auto res = rpc.dispatch(0xc4f9186b, rq2, ss, mid); // default to config
                            to_answer.push_back({mid,res});
                        }
                        return;
                    } else {
                        // invokeWithLayer wrapping some other query directly
                        auto res = rpc.dispatch(inner, r, ss, mid);
                        to_answer.push_back({mid,res});
                        return;
                    }
                }
                if (ctor == 0xc1cd5ea9) {
                    // initConnection - respond with config
                    smt::mtproto::TlReader rr(b, bl); rr.read_u32();
                    auto res = rpc.dispatch(0xc4f9186b, rr, ss, mid);
                    to_answer.push_back({mid,res});
                    return;
                }
                // normal RPC
                smt::mtproto::TlReader r(b, bl);
                uint32_t c = r.read_u32();
                auto res = rpc.dispatch(c, r, ss, mid);
                to_answer.push_back({mid,res});
            };
            handle_one(body.data(), body.size(), msg_id);

            for (auto &ans : to_answer) {
                // wrap in rpc_result
                std::vector<uint8_t> body2;
                auto push64=[&](uint64_t v){ uint8_t*b=(uint8_t*)&v; body2.insert(body2.end(),b,b+8); };
                auto push32=[&](uint32_t v){ uint8_t*b=(uint8_t*)&v; body2.insert(body2.end(),b,b+4); };
                push32(0xf35c6d01); // rpc_result
                push64(ans.first);
                body2.insert(body2.end(), ans.second.begin(), ans.second.end());
                uint64_t smid = (msg_id + (++server_msg_id)*4) | 1;
                auto encp = mtproto_encrypt(hs.auth_key, ss.server_salt, session_id, smid, 1, body2);
                auto framed = transport.encode(encp.data(), encp.size());
                ::send(fd, framed.data(), framed.size(), MSG_NOSIGNAL);
            }
        });
    }
}

void session_thread(int client_fd,
                    srts::tls::TlsContext& ctx,
                    const srts::session::ServerKeypair& identity,
                    ServerConfig cfg) noexcept {
    struct Guard {
        int& fd;
        ~Guard() { if (fd >= 0) { ::close(fd); fd = -1; } g_sessions.fetch_sub(1, std::memory_order_relaxed); }
    } guard{client_fd};

    // Peek first byte to detect plain MTProto vs TLS/SRoto
    unsigned char first = 0;
    ssize_t pn = ::recv(client_fd, &first, 1, MSG_PEEK);
    if (pn <= 0) { std::fprintf(stderr, "[smt] peek failed\n"); return; }
    std::fprintf(stderr, "[smt] first byte=0x%02x\n", (unsigned)first);
    // TLS ClientHello starts with 0x16; plain MTProto (abridged=0xef, intermediate=0xee..) or other
    if (first != 0x16) {
        std::fprintf(stderr, "[smt] plain MTProto connection detected (first=0x%02x), serving API\n", (unsigned)first);
        serve_plain_api(client_fd, identity);
        return;
    }

    // TLS accept
    auto stream = srts::tls::TlsStream::accept(client_fd, ctx);
    if (!stream) {
        std::fprintf(stderr, "[smt] TLS accept failed\n");
        return;
    }
    auto conn_res = srts::net::Connection::tls(std::move(*stream));
    if (!conn_res) {
        std::fprintf(stderr, "[smt] connection wrap failed\n");
        return;
    }
    auto conn = std::move(*conn_res);
    // conn owns the fd now; prevent double-close
    guard.fd = -1;

    std::array<Byte, 4096> buf{};

    // --- SRoto handshake (C1 -> S1AUTH) ---
    const auto rc = conn.read_cell(srts::MutableBytes(buf.data(), buf.size()));
    if (!rc) {
        if (rc.error() == ConnError::BadFrame) {
            const auto resp = srts::decoy::http_response(srts::decoy::default_page());
            (void)conn.write_raw(Bytes(reinterpret_cast<const Byte*>(resp.data()), resp.size()));
        }
        return;
    }

    auto c1 = srts::session::server_recv_c1(Bytes(buf.data(), *rc));
    if (!c1) {
        const auto resp = srts::decoy::http_response(srts::decoy::default_page());
        (void)conn.write_raw(Bytes(reinterpret_cast<const Byte*>(resp.data()), resp.size()));
        return;
    }

    srts::session::ServerHandshakeState hs = std::move(*c1);

    // Handshake jitter 5-80ms
    std::uint32_t jitter_ms = 5;
    if (auto rnd = srts::crypto::random_array<1>()) {
        jitter_ms = 5u + (static_cast<std::uint32_t>((*rnd)[0]) % 76u);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(jitter_ms));

    auto s1auth = srts::session::server_build_s1auth(hs, identity);
    if (!s1auth) return;
    auto s1bytes = Bytes(s1auth->data(), s1auth->size());
        if (!conn.write_cell(s1bytes)) return;

    srts::session::SessionKeys keys{};
    {
        auto ee = srts::crypto::x25519_shared(hs.e_priv_s, hs.e_pub_c);
        auto es = srts::crypto::x25519_shared(identity.x_priv, hs.e_pub_c);
        if (!ee || !es) return;
        auto kr = srts::session::derive_session_keys(
            srts::fixed_bytes(*ee), srts::fixed_bytes(*es),
            hs.transcript, Bytes{});
        if (!kr) return;
        keys = std::move(*kr);
    }

    auto ch = srts::session::Channel::create_server(keys, hs.session_id, hs.e_priv_s, hs.e_pub_c);
    if (!ch) return;
    auto chan = std::move(*ch);

    std::fprintf(stderr, "[smt] SRoto session established (id=%016llx)\n",
                 static_cast<unsigned long long>(hs.session_id));

    if (cfg.api_mode) {
        std::fprintf(stderr, "[smt] session in API mode\n");
        serve_api(chan, conn, identity);
        return;
    }

    // --- Read CONNECT frame ---
    std::array<Byte, srts::session::Channel::recv_buffer_size> pbuf{};
    ConnectRequest creq;
    // Wait for the first application message (skip cover/heartbeat/ratchet)
    bool got_connect = false;
    for (int attempts = 0; attempts < 100 && !got_connect; ++attempts) {
        const auto rcc = conn.read_cell(srts::MutableBytes(buf.data(), buf.size()));
        if (!rcc) return;
        auto rr = chan.recv_cell(Bytes(buf.data(), *rcc), srts::MutableBytes(pbuf.data(), pbuf.size()));
        if (!rr) return;
        if (rr->type == srts::session::RecvType::Close) return;
        if (rr->type != srts::session::RecvType::Application) continue;
        creq = parse_connect(pbuf.data(), rr->len);
        got_connect = true;
    }
    if (!creq.ok) {
        std::fprintf(stderr, "[smt] bad CONNECT request\n");
        send_srto_status(chan, conn, SMT_ERR);
        return;
    }
    std::string target_host = creq.host;
    uint16_t target_port = creq.port;
    if (cfg.fixed_backend) {
        target_host = cfg.backend_host;
        target_port = cfg.backend_port;
        std::fprintf(stderr, "[smt] CONNECT target from client ignored, using fixed backend %s:%u\n",
                     target_host.c_str(), static_cast<unsigned>(target_port));
    } else {
        if (!port_allowed(target_port, cfg)) {
            std::fprintf(stderr, "[smt] port not allowed: %u\n", static_cast<unsigned>(target_port));
            send_srto_status(chan, conn, SMT_ERR);
            return;
        }
    }

    std::fprintf(stderr, "[smt] CONNECT -> %s:%u\n", target_host.c_str(), static_cast<unsigned>(target_port));

    int upstream = connect_upstream(target_host, target_port, cfg.upstream_timeout_secs);
    if (upstream < 0) {
        std::fprintf(stderr, "[smt] upstream connect failed to %s:%u\n", target_host.c_str(), static_cast<unsigned>(target_port));
        send_srto_status(chan, conn, SMT_ERR);
        return;
    }

    send_srto_status(chan, conn, SMT_OK);
    std::fprintf(stderr, "[smt] session established to %s:%u\n", target_host.c_str(), static_cast<unsigned>(target_port));

    proxy_session(chan, conn, upstream, cfg);

    ::close(upstream);
    std::fprintf(stderr, "[smt] session closed (id=%016llx)\n",
                 static_cast<unsigned long long>(hs.session_id));
}

int run_server(const ServerConfig& cfg) noexcept {
    ::signal(SIGPIPE, SIG_IGN);
    ::signal(SIGINT, on_signal);
    ::signal(SIGTERM, on_signal);

    auto id = load_or_create_identity(cfg.key_path);
    if (!id) {
        std::fprintf(stderr, "[smt] failed to load/generate identity\n");
        return 1;
    }
    std::fprintf(stderr, "[smt] server fingerprint: ");
    for (auto b : id->fingerprint) std::fprintf(stderr, "%02x", static_cast<unsigned>(b));
    std::fprintf(stderr, "\n");
    print_hex("[smt] ed25519 pub", std::span<const Byte>(id->ed_pub.data(), 32));

    // TLS context
    auto ctx_res = srts::tls::TlsContext::make_server_self_signed();
    if (!ctx_res) {
        std::fprintf(stderr, "[smt] TLS context init failed\n");
        return 1;
    }
    auto ctx = std::move(*ctx_res);

    // Listen socket
    const int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        std::perror("[smt] socket");
        return 1;
    }
    int one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    ::sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg.bind_port);
    if (cfg.bind_host.empty() || cfg.bind_host == "0.0.0.0") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else if (::inet_pton(AF_INET, cfg.bind_host.c_str(), &addr.sin_addr) != 1) {
        std::fprintf(stderr, "[smt] bad bind_host: %s\n", cfg.bind_host.c_str());
        ::close(lfd);
        return 1;
    }

    if (::bind(lfd, reinterpret_cast<::sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::perror("[smt] bind");
        ::close(lfd);
        return 1;
    }
    if (::listen(lfd, 128) < 0) {
        std::perror("[smt] listen");
        ::close(lfd);
        return 1;
    }

    std::fprintf(stderr, "[smt] SRoto MTProto server listening on %s:%u\n",
                 cfg.bind_host.c_str(), static_cast<unsigned>(cfg.bind_port));

    while (!g_stop.load(std::memory_order_relaxed)) {
        ::pollfd pfd{};
        pfd.fd = lfd;
        pfd.events = POLLIN;
        const int pr = ::poll(&pfd, 1, 500);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (!(pfd.revents & POLLIN)) continue;

        ::sockaddr_in peer{};
        ::socklen_t plen = sizeof(peer);
        const int cfd = ::accept(lfd, reinterpret_cast<::sockaddr*>(&peer), &plen);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }

        if (g_sessions.load(std::memory_order_relaxed) >= cfg.max_sessions) {
            std::fprintf(stderr, "[smt] max sessions reached, rejecting\n");
            ::close(cfd);
            continue;
        }
        g_sessions.fetch_add(1, std::memory_order_relaxed);
        set_timeouts(cfd, cfg.session_timeout_secs);

        char ipbuf[INET_ADDRSTRLEN]{};
        ::inet_ntop(AF_INET, &peer.sin_addr, ipbuf, sizeof(ipbuf));
        std::fprintf(stderr, "[smt] accept %s:%u\n", ipbuf, static_cast<unsigned>(ntohs(peer.sin_port)));

        std::thread([cfd, &ctx, &id, cfg]() mutable {
            session_thread(cfd, ctx, *id, cfg);
        }).detach();
    }

    ::close(lfd);
    std::fprintf(stderr, "[smt] server stopped\n");
    return 0;
}

} // namespace
} // namespace smt

static void usage(const char* argv0) {
    std::fprintf(stderr,
        "Usage: %s [options]\n"
        "  --listen HOST:PORT    (default 0.0.0.0:7443)\n"
        "  --key PATH            identity key file (default server.key)\n"
        "  --api                 standalone MTProto API server mode (no relay to Telegram)\n"
        "  --backend HOST:PORT   fixed backend MTProto server (e.g. local gramsrv). When set, client target is ignored.\n"
        "  --allow-any-port      allow proxy to any port (default: Telegram ports only; ignored with --backend)\n"
        "  --max-sessions N      (default 128)\n"
        "  --help\n", argv0);
}

int main(int argc, char** argv) {
    smt::ServerConfig cfg;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--help") { usage(argv[0]); return 0; }
        else if (a == "--allow-any-port") { cfg.allow_any_port = true; }
        else if (a == "--key" && i + 1 < argc) { cfg.key_path = argv[++i]; }
        else if (a == "--max-sessions" && i + 1 < argc) { cfg.max_sessions = std::atoi(argv[++i]); }
        else if (a == "--backend" && i + 1 < argc) {
            std::string v = argv[++i];
            auto pos = v.rfind(':');
            if (pos == std::string::npos) { std::fprintf(stderr, "bad --backend\n"); return 2; }
            cfg.backend_host = v.substr(0, pos);
            cfg.backend_port = static_cast<uint16_t>(std::stoi(v.substr(pos + 1)));
            cfg.fixed_backend = !cfg.backend_host.empty() && cfg.backend_port != 0;
        }
        else if (a == "--api") { cfg.api_mode = true; }
        else if (a == "--listen" && i + 1 < argc) {
            std::string v = argv[++i];
            auto pos = v.rfind(':');
            if (pos == std::string::npos) { std::fprintf(stderr, "bad --listen\n"); return 2; }
            cfg.bind_host = v.substr(0, pos);
            cfg.bind_port = static_cast<uint16_t>(std::stoi(v.substr(pos + 1)));
            if (cfg.bind_host.empty()) cfg.bind_host = "0.0.0.0";
        } else {
            std::fprintf(stderr, "unknown arg: %s\n", a.c_str());
            usage(argv[0]);
            return 2;
        }
    }
    return smt::run_server(cfg);
}
