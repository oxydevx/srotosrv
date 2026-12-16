#include "srts/app/server.h"
#include "srts/crypto/random.h"
#include "srts/net/connection.h"
#include "srts/net/event_loop.h"
#include "srts/session/channel.h"
#include "srts/session/handshake.h"
#include "srts/session/keypair.h"
#include "srts/transport/decoy.h"
#include "srts/transport/scheduler.h"
#include "srts/transport/tls_context.h"
#include "srts/transport/tls_stream.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <csignal>
#include <functional>
#include <span>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace srts::app {
namespace {

using srts::Byte;
using srts::Bytes;
using srts::net::ConnError;
using srts::net::EventLoop;
using srts::net::EventMask;

// Глобальный указатель на текущий EventLoop (для обработчика SIGINT).
std::atomic<EventLoop*> g_loop{nullptr};

// Ограничение одновременных сессий (защита от исчерпания ресурсов).
constexpr int kMaxSessions = 64;
std::atomic<int> g_sessions{0};

void set_socket_timeouts(int fd, int timeout_secs) noexcept {
#ifdef _WIN32
    const DWORD tv = static_cast<DWORD>(timeout_secs) * 1000u;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                 reinterpret_cast<const char*>(&tv), sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                 reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    ::timeval tv{};
    tv.tv_sec = timeout_secs;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

void on_signal(int) noexcept {
    if (auto* loop = g_loop.load(std::memory_order_relaxed)) {
        loop->stop();
    }
}

void print_hex(const char* label, std::span<const Byte, 32> d) noexcept {
    std::fprintf(stderr, "%s: ", label);
    for (const auto b : d) {
        std::fprintf(stderr, "%02x", static_cast<unsigned>(b));
    }
    std::fprintf(stderr, "\n");
}

void close_fd(int fd) noexcept {
#ifdef _WIN32
    ::closesocket(fd);
#else
    ::close(fd);
#endif
}

void send_decoy(srts::net::Connection& conn) noexcept {
    const auto resp = decoy::http_response(decoy::default_page());
    (void)conn.write_raw(
        Bytes(reinterpret_cast<const Byte*>(resp.data()), resp.size()));
}

// Отправить массив ячеек (SendResult) через Connection; false при ошибке.
bool write_cells(srts::net::Connection& conn,
                 const session::SendResult& sr) noexcept {
    for (std::size_t i = 0; i < sr.count; ++i) {
        const Bytes cell(sr.cells[i].bytes.data(), sr.cells[i].size);
        if (!conn.write_cell(cell)) return false;
    }
    return true;
}

// -------------------------------------------------------------------------
// Сессионный поток: TLS → C1 → jitter 5-80 ms → S1AUTH → канал → echo+cover
// -------------------------------------------------------------------------
void session_thread(int fd, tls::TlsContext& ctx,
                    const session::ServerKeypair& identity) noexcept {

    auto stream = tls::TlsStream::accept(fd, ctx);
    if (!stream) { close_fd(fd); return; }

    auto conn_res = srts::net::Connection::tls(std::move(*stream));
    if (!conn_res) { close_fd(fd); return; }
    auto conn = std::move(*conn_res);
    const int cfd = conn.fd();

    std::array<Byte, 4096> buf{};

    // ---- C1 → S1AUTH ----------------------------------------------------
    {
        const auto rc = conn.read_cell(mutable_bytes(buf));
        if (!rc) {
            if (rc.error() == ConnError::BadFrame) send_decoy(conn);
            return;
        }

        auto c1 = session::server_recv_c1(Bytes(buf.data(), *rc));
        if (!c1) {
            send_decoy(conn);
            return;
        }

        session::ServerHandshakeState hs = std::move(*c1);

        // Handshake-джиттер (§5): перед S1AUTH ждём 5-80 ms.
        std::uint32_t jitter_ms = 5;
        if (auto rnd = crypto::random_array<1>()) {
            jitter_ms = 5u + (static_cast<std::uint32_t>((*rnd)[0]) % 76u);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(jitter_ms));

        auto s1auth = session::server_build_s1auth(hs, identity);
        if (!s1auth) return;
        if (!conn.write_cell(fixed_bytes(*s1auth))) return;

        session::SessionKeys keys{};
        {
            auto ee = srts::crypto::x25519_shared(hs.e_priv_s, hs.e_pub_c);
            auto es = srts::crypto::x25519_shared(identity.x_priv, hs.e_pub_c);
            if (!ee || !es) return;
            auto kr = session::derive_session_keys(
                fixed_bytes(*ee), fixed_bytes(*es),
                hs.transcript, Bytes{});
            if (!kr) return;
            keys = std::move(*kr);
        }

        auto ch = session::Channel::create_server(
            keys, hs.session_id, hs.e_priv_s, hs.e_pub_c);
        if (!ch) return;
        auto chan = std::move(*ch);

        // ---- echo + cover ------------------------------------------------
        std::array<Byte, session::Channel::recv_buffer_size> pbuf{};
        bool closed = false;

        srts::net::Scheduler sched;

        // Cover: каждые 160 ms ± 20 % джиттера, если сессия активна.
        sched.schedule_every(160, 0.20, [&] {
            if (closed) return;
            std::size_t ridx = 0;
            if (auto r = crypto::random_array<8>())
                ridx = static_cast<std::size_t>((*r)[0]) & 3u;
            auto cr = chan.send_cover(ridx);
            if (cr) write_cells(conn, *cr);
        });

        for (;;) {
            int timeout_ms = 1000;
            if (auto dl = sched.next_deadline(); dl) {
                const auto now = std::chrono::steady_clock::now();
                if (*dl <= now) {
                    timeout_ms = 0;
                } else {
                    const auto d = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       *dl - now)
                                       .count();
                    timeout_ms = static_cast<int>(std::min<long long>(d, 1000));
                }
            }

            ::pollfd pfd{};
            pfd.fd = cfd;
            pfd.events = POLLIN;
            const int pr = ::poll(&pfd, 1, timeout_ms);

            sched.tick(std::chrono::steady_clock::now());

            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) continue;  // таймаут — cover обработан в tick

            if (!(pfd.revents & POLLIN)) break;  // HUP / ERR

            const auto rc = conn.read_cell(mutable_bytes(buf));
            if (!rc) break;

            auto rr = chan.recv_cell(Bytes(buf.data(), *rc), mutable_bytes(pbuf));
            if (!rr) break;

            if (rr->type == session::RecvType::Close) {
                closed = true;
                break;
            }
            if (rr->type != session::RecvType::Application) continue;

            std::size_t ridx = 0;
            if (auto r = crypto::random_array<8>())
                ridx = static_cast<std::size_t>((*r)[0]) & 3u;
            auto sr = chan.send_application(Bytes(pbuf.data(), rr->len), ridx);
            if (!sr || !write_cells(conn, *sr)) break;
        }
    }
}

// -------------------------------------------------------------------------
// accept: EventLoop колбэк на listen_fd, принимает клиентов до EAGAIN.
// -------------------------------------------------------------------------
void accept_clients(int lfd, tls::TlsContext& ctx,
                    const session::ServerKeypair& identity) noexcept {
    for (;;) {
        ::sockaddr_storage peer{};
        ::socklen_t plen = sizeof(peer);
        const int cfd = ::accept(lfd, reinterpret_cast<::sockaddr*>(&peer), &plen);
        if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
        }

        if (g_sessions.load(std::memory_order_relaxed) >= kMaxSessions) {
            close_fd(cfd);
            continue;
        }
        g_sessions.fetch_add(1, std::memory_order_relaxed);

        set_socket_timeouts(cfd, /*timeout_secs=*/60);

        std::thread([&] {
            session_thread(cfd, ctx, identity);
            g_sessions.fetch_sub(1, std::memory_order_relaxed);
        }).detach();
    }
}

} // namespace

// -------------------------------------------------------------------------
// Public entry point (вызывается из server_main).
// -------------------------------------------------------------------------
int run_srt_server(const ServerConfig& cfg,
                   const session::ServerKeypair& identity) noexcept {

    print_hex("ed_pub", fixed_bytes(identity.ed_pub));
    print_hex("x_pub",  fixed_bytes(identity.x_pub));
    std::fprintf(stderr, "fingerprint: ");
    for (const auto b : identity.fingerprint) {
        std::fprintf(stderr, "%02x", static_cast<unsigned>(b));
    }
    std::fprintf(stderr, "\n");
    std::fflush(stderr);

    // TLS-контекст создаётся один раз на весь процесс.
    auto ctx_res = cfg.cert_path.empty()
        ? tls::TlsContext::make_server_self_signed()
        : tls::TlsContext::make_server_from_pem(cfg.cert_path, cfg.key_path);
    if (!ctx_res) {
        std::fprintf(stderr, "[server] TLS init failed\n");
        return 1;
    }
    auto ctx = std::move(*ctx_res);

    // Listen socket (non-blocking для EventLoop).
    const int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        std::fprintf(stderr, "[server] socket() failed\n");
        return 1;
    }

    const int opt = 1;
#ifdef _WIN32
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR,
                 reinterpret_cast<const char*>(&opt), sizeof(opt));
#else
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    const int flags = ::fcntl(lfd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(lfd, F_SETFL, flags | O_NONBLOCK);
#endif

    ::sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(cfg.port);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (::bind(lfd, reinterpret_cast<::sockaddr*>(&addr), sizeof(addr)) < 0) {
        close_fd(lfd);
        std::fprintf(stderr, "[server] bind failed\n");
        return 1;
    }
    if (::listen(lfd, cfg.backlog) < 0) {
        close_fd(lfd);
        std::fprintf(stderr, "[server] listen failed\n");
        return 1;
    }

    std::fprintf(stderr, "[server] listening on :%u\n", cfg.port);
    std::fflush(stderr);

    // SIGINT → graceful stop.
    struct sigaction sa{};
    sa.sa_handler = on_signal;
    ::sigaction(SIGINT,  &sa, nullptr);
    ::sigaction(SIGTERM, &sa, nullptr);

    // EventLoop: watch listen_fd.
    EventLoop loop;
    if (!loop.init()) {
        std::fprintf(stderr, "[server] epoll init failed\n");
        close_fd(lfd);
        return 1;
    }

    loop.add_io(lfd, EventMask::Read,
                [&](EventMask m) {
                    if (has_flag(m, EventMask::Read))
                        accept_clients(lfd, ctx, identity);
                });

    g_loop.store(&loop, std::memory_order_relaxed);
    net::Scheduler empty_sched;
    loop.run(empty_sched);

    g_loop.store(nullptr, std::memory_order_relaxed);
    close_fd(lfd);
    std::fprintf(stderr, "[server] stopped\n");
    std::fflush(stderr);
    return 0;
}

} // namespace srts::app