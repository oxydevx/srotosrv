// SRoto — SRT-1 echo server (lab, raw mode).
//
// Демонстрирует полный цикл: приём C1 -> S1AUTH (подпись) -> derive keys ->
// Channel (шифрование/ratchet) -> эхо прикладных сообщений.
//
// КРИТИЧНО: это debug-сервер БЕЗ TLS-камуфляжа. Только с -DSRTS_RAW=ON
// и только в лаборатории. Production-сервер строится в net/transport слое.

#include "srts/crypto/random.h"
#include "srts/crypto/x25519.h"
#include "srts/session/channel.h"
#include "srts/session/handshake.h"
#include "srts/session/keypair.h"
#include "srts/session/keyschedule.h"

#ifdef SRTS_HAVE_EPOLL
#include "srts/app/server.h"
#endif

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

#ifdef _WIN32
#error "Debug mains assume a POSIX platform (OpenSSL is Linux-target anyway)."
#endif

namespace {

using srts::Byte;
using srts::Bytes;
using srts::MutableBytes;
using srts::fixed_bytes;
using srts::mutable_bytes;

constexpr std::size_t MAX_BUF = 4096;

// ---------------------------------------------------------------- hex/print

int hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void print_hex(const char* label, Bytes b) noexcept {
    std::fprintf(stderr, "%s: ", label);
    for (Byte x : b) {
        std::fprintf(stderr, "%02x", static_cast<int>(x));
    }
    std::fprintf(stderr, "\n");
}

bool parse_hex_seed(std::string_view s, MutableBytes out) noexcept {
    if (s.size() != out.size() * 2) return false;
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = hex_value(s[i * 2]);
        const int lo = hex_value(s[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<Byte>((hi << 4) | lo);
    }
    return true;
}

// ---------------------------------------------------------------- sockets

int tcp_listen(uint16_t port) noexcept {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        std::fprintf(stderr, "socket: %s\n", std::strerror(errno));
        return -1;
    }
    int yes = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) != 0) {
        std::fprintf(stderr, "setsockopt: %s\n", std::strerror(errno));
        ::close(fd);
        return -1;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::fprintf(stderr, "bind: %s\n", std::strerror(errno));
        ::close(fd);
        return -1;
    }
    if (::listen(fd, 4) != 0) {
        std::fprintf(stderr, "listen: %s\n", std::strerror(errno));
        ::close(fd);
        return -1;
    }
    return fd;
}

bool send_all(int fd, Bytes data) noexcept {
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::send(fd, data.data() + off, data.size() - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

bool recv_full(int fd, MutableBytes buf) noexcept {
    std::size_t off = 0;
    while (off < buf.size()) {
        const ssize_t n = ::recv(fd, buf.data() + off, buf.size() - off, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false; // EOF
        off += static_cast<std::size_t>(n);
    }
    return true;
}

// Кадр: u16 size (BE) || cell (size байт).
bool send_frame(int fd, Bytes cell) noexcept {
    const std::size_t len = cell.size();
    if (len > MAX_BUF) return false;
    const Byte hdr[2] = {
        static_cast<Byte>((len >> 8) & 0xFF),
        static_cast<Byte>(len & 0xFF),
    };
    if (!send_all(fd, Bytes(hdr, 2))) return false;
    return send_all(fd, cell);
}

bool recv_frame(int fd, MutableBytes buf, std::size_t& cell_len) noexcept {
    Byte hdr[2]{};
    if (!recv_full(fd, MutableBytes(hdr, 2))) return false;

    const std::size_t len =
        (static_cast<std::size_t>(static_cast<int>(hdr[0])) << 8) |
        static_cast<std::size_t>(static_cast<int>(hdr[1]));

    if (len < srts::proto::CELL_MIN_SIZE || len > MAX_BUF ||
        (len % srts::proto::CELL_MIN_SIZE) != 0) {
        return false;
    }
    if (buf.size() < len) return false;

    if (!recv_full(fd, buf.subspan(0, len))) return false;
    cell_len = len;
    return true;
}

// ---------------------------------------------------------------- session

void send_close_quietly(int fd, srts::session::Channel& chan) noexcept {
    auto cl = chan.send_close();
    if (cl && cl->count > 0) {
        (void)send_frame(fd, Bytes(cl->cells[0].bytes.data(), cl->cells[0].size));
    }
}

bool handle_session(int fd, const srts::session::ServerKeypair& id) noexcept {
    std::array<Byte, MAX_BUF> cell{};
    std::array<Byte, MAX_BUF> plain{};
    std::size_t len = 0;

    // 1. Принять C1.
    if (!recv_frame(fd, mutable_bytes(cell), len)) {
        std::fprintf(stderr, "recv C1 failed\n");
        return false;
    }
    auto st = srts::session::server_recv_c1(Bytes(cell.data(), len));
    if (!st) {
        std::fprintf(stderr, "C1 invalid, ignoring\n");
        return false;
    }

    // 2. Отправить S1AUTH.
    auto s1auth = srts::session::server_build_s1auth(*st, id);
    if (!s1auth) {
        std::fprintf(stderr, "s1auth build failed\n");
        return false;
    }
    std::fprintf(stderr, "session %llx accepting, sending S1AUTH\n",
                 static_cast<unsigned long long>(st->session_id));
    if (!send_frame(fd, Bytes(*s1auth))) return false;

    // 3. Derive keys and build channel.
    auto ee = srts::crypto::x25519_shared(st->e_priv_s, st->e_pub_c);
    auto es = srts::crypto::x25519_shared(id.x_priv, st->e_pub_c);
    if (!ee || !es) {
        std::fprintf(stderr, "dh failed\n");
        return false;
    }
    auto keys = srts::session::derive_session_keys(
        Bytes(*ee), Bytes(*es), fixed_bytes<32>(st->transcript), Bytes{});
    if (!keys) {
        std::fprintf(stderr, "key schedule failed\n");
        return false;
    }
    auto chan = srts::session::Channel::create_server(
        std::move(*keys), st->session_id, st->e_priv_s, st->e_pub_c);
    if (!chan) {
        std::fprintf(stderr, "channel create failed\n");
        return false;
    }

    // 4. Эхо-цикл.
    while (true) {
        if (!recv_frame(fd, mutable_bytes(cell), len)) {
            std::fprintf(stderr, "recv frame failed, closing session\n");
            return false;
        }

        auto rr = chan->recv_cell(Bytes(cell.data(), len), mutable_bytes(plain));
        if (!rr) {
            std::fprintf(stderr, "channel error %.*s -> silent CLOSE\n",
                         static_cast<int>(srts::session::channel_error_name(rr.error()).size()),
                         srts::session::channel_error_name(rr.error()).data());
            send_close_quietly(fd, *chan);
            return true;
        }

        switch (rr->type) {
            case srts::session::RecvType::Application: {
                auto idx = srts::crypto::random_array<8>();
                auto sr = chan->send_application(
                    Bytes(plain.data(), rr->len),
                    idx ? (static_cast<std::size_t>((*idx)[0]) & 3u) : 0u);
                if (!sr) {
                    send_close_quietly(fd, *chan);
                    return true;
                }
                for (std::size_t i = 0; i < sr->count; ++i) {
                    if (!send_frame(fd, Bytes(sr->cells[i].bytes.data(), sr->cells[i].size))) {
                        return false;
                    }
                }
                break;
            }
            case srts::session::RecvType::Ratchet:
            case srts::session::RecvType::Cover:
            case srts::session::RecvType::Heartbeat:
                break; // прозрачно
            case srts::session::RecvType::Close:
                std::fprintf(stderr, "peer closed session\n");
                return true;
        }
    }
}

} // namespace

int main(int argc, char** argv) {
    uint16_t port = 31337;
    std::array<Byte, 32> ed_seed{};
    std::array<Byte, 32> x_priv{};
    bool have_seeds = false;
    bool use_tls = false;
    std::string cert_path, key_path;

    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        if (a == "--port" && i + 1 < argc) {
            port = static_cast<uint16_t>(std::atoi(argv[++i]));
        } else if (a == "--ed-seed" && i + 1 < argc) {
            have_seeds = true;
            if (!parse_hex_seed(argv[++i], mutable_bytes(ed_seed))) {
                std::fprintf(stderr, "bad --ed-seed (want 64 hex chars)\n");
                return 1;
            }
        } else if (a == "--x-seed" && i + 1 < argc) {
            if (!parse_hex_seed(argv[++i], mutable_bytes(x_priv))) {
                std::fprintf(stderr, "bad --x-seed (want 64 hex chars)\n");
                return 1;
            }
#ifdef SRTS_HAVE_EPOLL
        } else if (a == "--tls") {
            use_tls = true;
        } else if (a == "--cert" && i + 1 < argc) {
            cert_path = argv[++i];
        } else if (a == "--key" && i + 1 < argc) {
            key_path = argv[++i];
#endif
        } else {
            std::fprintf(stderr,
                         "usage: srtserver [--port N] [--ed-seed HEX64] [--x-seed HEX64]"
#ifdef SRTS_HAVE_EPOLL
                         " [--tls] [--cert FILE] [--key FILE]"
#endif
                         "\n");
            return 1;
        }
    }

    auto identity = have_seeds
        ? srts::session::ServerKeypair::load(fixed_bytes<32>(ed_seed), fixed_bytes<32>(x_priv))
        : srts::session::ServerKeypair::generate();
    if (!identity) {
        std::fprintf(stderr, "keypair generation failed\n");
        return 1;
    }

#ifdef SRTS_HAVE_EPOLL
    if (use_tls) {
        srts::app::ServerConfig tls_cfg;
        tls_cfg.port     = port;
        tls_cfg.cert_path = cert_path;
        tls_cfg.key_path  = key_path;
        return srts::app::run_srt_server(tls_cfg, *identity);
    }
#endif

    print_hex("ed_pub", Bytes(identity->ed_pub));
    print_hex("x_pub", Bytes(identity->x_pub));
    print_hex("fingerprint (OOB-pin)", Bytes(identity->fingerprint));

    int listen_fd = tcp_listen(port);
    if (listen_fd < 0) return 1;
    std::fprintf(stderr, "listening on %u (raw lab mode)\n",
                 static_cast<unsigned>(port));

    for (;;) {
        sockaddr_in peer{};
        socklen_t plen = sizeof(peer);
        int cfd = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            std::fprintf(stderr, "accept: %s\n", std::strerror(errno));
            break;
        }
        std::fprintf(stderr, "connection from %s\n", inet_ntoa(peer.sin_addr));
        (void)handle_session(cfd, *identity);
        ::close(cfd);
    }

    ::close(listen_fd);
    return 0;
}