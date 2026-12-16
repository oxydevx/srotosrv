// SRoto — SRT-1 echo client (lab, raw mode).
//
// Использование:
//   srtclient --ed ED_PUB_HEX64 --x X_PUB_HEX64 [--host H] [--port N]
//
// ed_pub / x_pub берутся из вывода srtserver (OOB-pin в лаборатории).
// Читает строки из stdin, отправляет их шифрованными ячейками и печатает эхо.

#include "srts/crypto/random.h"
#include "srts/crypto/x25519.h"
#include "srts/session/channel.h"
#include "srts/session/handshake.h"
#include "srts/session/keyschedule.h"

#ifdef SRTS_HAVE_EPOLL
#include "srts/app/client.h"
#endif

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <string>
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

int hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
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

int tcp_connect(const char* host, uint16_t port) noexcept {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        std::fprintf(stderr, "socket: %s\n", std::strerror(errno));
        return -1;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        std::fprintf(stderr, "bad address: %s\n", host);
        ::close(fd);
        return -1;
    }
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::fprintf(stderr, "connect %s:%u: %s\n", host, static_cast<unsigned>(port),
                     std::strerror(errno));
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

} // namespace

int main(int argc, char** argv) {
    std::string host = "127.0.0.1";
    uint16_t port = 31337;
    std::string ed_hex;
    std::string x_hex;
    bool use_tls = false;

    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        if (a == "--host" && i + 1 < argc) {
            host = argv[++i];
        } else if (a == "--port" && i + 1 < argc) {
            port = static_cast<uint16_t>(std::atoi(argv[++i]));
        } else if (a == "--ed" && i + 1 < argc) {
            ed_hex = argv[++i];
        } else if (a == "--x" && i + 1 < argc) {
            x_hex = argv[++i];
#ifdef SRTS_HAVE_EPOLL
        } else if (a == "--tls") {
            use_tls = true;
#endif
        } else {
            std::fprintf(stderr,
                         "usage: srtclient --ed ED_PUB_HEX64 --x X_PUB_HEX64 "
                         "[--host H] [--port N]"
#ifdef SRTS_HAVE_EPOLL
                         " [--tls]"
#endif
                         "\n");
            return 1;
        }
    }

    std::array<Byte, 32> pinned_ed{};
    std::array<Byte, 32> pinned_x{};
    if (!parse_hex_seed(ed_hex, mutable_bytes(pinned_ed)) ||
        !parse_hex_seed(x_hex, mutable_bytes(pinned_x))) {
        std::fprintf(stderr, "bad pin hex (want 64 hex chars each)\n");
        return 1;
    }

#ifdef SRTS_HAVE_EPOLL
    if (use_tls) {
        srts::app::ClientConfig tls_cfg;
        tls_cfg.host = host;
        tls_cfg.port = port;
        tls_cfg.pinned_ed_pub = pinned_ed;
        return srts::app::run_srt_client(tls_cfg);
    }
#endif

    const int fd = tcp_connect(host.c_str(), port);
    if (fd < 0) return 1;

    // 1. C1.
    auto st = srts::session::client_init();
    if (!st) {
        std::fprintf(stderr, "client_init failed\n");
        return 1;
    }
    auto c1 = srts::session::client_build_c1(*st);
    if (!c1) {
        std::fprintf(stderr, "c1 build failed\n");
        return 1;
    }
    if (!send_frame(fd, Bytes(*c1))) {
        std::fprintf(stderr, "send C1 failed\n");
        return 1;
    }

    // 2. S1AUTH + verify по OOB-pin.
    std::array<Byte, MAX_BUF> recvbuf{};
    std::size_t clen = 0;
    if (!recv_frame(fd, mutable_bytes(recvbuf), clen)) {
        std::fprintf(stderr, "recv S1AUTH failed\n");
        return 1;
    }
    auto ok = srts::session::client_verify_s1auth(
        *st, fixed_bytes<32>(pinned_ed), Bytes(recvbuf.data(), clen));
    if (!ok) {
        std::fprintf(stderr, "S1AUTH verification failed: %.*s\n",
                     static_cast<int>(srts::crypto::crypto_error_name(ok.error()).size()),
                     srts::crypto::crypto_error_name(ok.error()).data());
        return 1;
    }
    std::fprintf(stderr, "S1AUTH ok, session %llx\n",
                 static_cast<unsigned long long>(st->session_id));

    // 3. Derive keys and build channel.
    auto ee = srts::crypto::x25519_shared(st->e_priv_c, st->e_pub_s);
    auto es = srts::crypto::x25519_shared(st->e_priv_c, pinned_x);
    if (!ee || !es) {
        std::fprintf(stderr, "dh failed\n");
        return 1;
    }
    auto keys = srts::session::derive_session_keys(
        Bytes(*ee), Bytes(*es), fixed_bytes<32>(st->transcript), Bytes{});
    if (!keys) {
        std::fprintf(stderr, "key schedule failed\n");
        return 1;
    }
    auto chan = srts::session::Channel::create_client(
        std::move(*keys), st->session_id, st->e_priv_c, st->e_pub_s);
    if (!chan) {
        std::fprintf(stderr, "channel create failed\n");
        return 1;
    }

    // 4. Loop: read line -> send -> await echo.
    std::array<Byte, MAX_BUF> plain{};
    std::string line;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        if (line.size() > srts::session::Channel::max_plaintext_size) {
            std::fprintf(stderr, "line too long, skipping\n");
            continue;
        }

        auto idx = srts::crypto::random_array<8>();
        auto sr = chan->send_application(
            Bytes(reinterpret_cast<const Byte*>(line.data()), line.size()),
            idx ? (static_cast<std::size_t>((*idx)[0]) & 3u) : 0u);
        if (!sr) {
            std::fprintf(stderr, "send failed\n");
            return 1;
        }
        for (std::size_t i = 0; i < sr->count; ++i) {
            if (!send_frame(fd, Bytes(sr->cells[i].bytes.data(), sr->cells[i].size))) {
                std::fprintf(stderr, "send frame failed\n");
                return 1;
            }
        }

        bool got_echo = false;
        for (int tries = 0; tries < 8; ++tries) {
            if (!recv_frame(fd, mutable_bytes(recvbuf), clen)) {
                std::fprintf(stderr, "recv frame failed\n");
                return 1;
            }
            auto rr = chan->recv_cell(Bytes(recvbuf.data(), clen), mutable_bytes(plain));
            if (!rr) {
                std::fprintf(stderr, "channel error %.*s\n",
                             static_cast<int>(srts::session::channel_error_name(rr.error()).size()),
                             srts::session::channel_error_name(rr.error()).data());
                return 1;
            }
            if (rr->type == srts::session::RecvType::Application) {
                std::fwrite(plain.data(), 1, rr->len, stdout);
                std::fputc('\n', stdout);
                std::fflush(stdout);
                got_echo = true;
                break;
            }
            // Ratchet / Cover / Heartbeat — прозрачно.
        }
        if (!got_echo) {
            std::fprintf(stderr, "no echo in time for request\n");
        }
    }

    auto cl = chan->send_close();
    if (cl && cl->count > 0) {
        (void)send_frame(fd, Bytes(cl->cells[0].bytes.data(), cl->cells[0].size));
    }
    ::close(fd);
    return 0;
}