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

static void serve_api(srts::session::Channel& chan, srts::net::Connection& conn, const srts::session::ServerKeypair& identity) {
    smt::mtproto::Handshake hs(identity);
    smt::mtproto::Transport transport;
    smt::mtproto::RpcDispatcher rpc;
    smt::mtproto::SessionState ss;
    ss.server_salt = 0x123456789abcdef0ULL;
    (void)rpc; (void)ss;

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
            if (plen >= 20) {
                uint64_t auth_key_id = 0; std::memcpy(&auth_key_id, payload, 8);
                if (auth_key_id == 0) {
                    auto replies = hs.handle_unencrypted(payload, plen);
                    for (auto &r : replies) {
                        auto enc = transport.encode(r.data(), r.size());
                        send_app_bytes(chan, conn, enc);
                    }
                    return;
                }
                std::fprintf(stderr, "[api] encrypted msg len=%zu (encrypted RPC dispatch TODO - needs session auth_key storage)\n", plen);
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
