#include "srts/app/client.h"
#include "srts/crypto/errors.h"
#include "srts/crypto/random.h"
#include "srts/net/connection.h"
#include "srts/session/channel.h"
#include "srts/session/handshake.h"
#include "srts/transport/tls_context.h"
#include "srts/transport/tls_stream.h"

#include <array>
#include <cstdio>
#include <iostream>
#include <string>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace srts::app {
namespace {

using srts::Byte;
using srts::Bytes;

[[nodiscard]] int close_fd(int fd) noexcept {
#ifdef _WIN32
    return ::closesocket(fd);
#else
    return ::close(fd);
#endif
}

} // namespace

int run_srt_client(const ClientConfig& cfg) noexcept {
    // --- TCP + TLS -----------------------------------------------------------
    ::sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(cfg.port);
    if (::inet_pton(AF_INET, cfg.host.c_str(), &addr.sin_addr) != 1) {
        std::fprintf(stderr, "[client] bad host\n");
        return 1;
    }

    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        std::fprintf(stderr, "[client] socket failed\n");
        return 1;
    }
    if (::connect(fd, reinterpret_cast<::sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::fprintf(stderr, "[client] connect failed\n");
        close_fd(fd);
        return 1;
    }

    auto ctx_res = tls::TlsContext::make_client();
    if (!ctx_res) {
        std::fprintf(stderr, "[client] TLS init failed\n");
        close_fd(fd);
        return 1;
    }
    auto ctx = std::move(*ctx_res);

    auto stream = tls::TlsStream::connect(fd, ctx, cfg.host);
    if (!stream) {
        std::fprintf(stderr, "[client] TLS handshake failed\n");
        close_fd(fd);
        return 1;
    }
    auto conn = net::Connection::tls(std::move(*stream));

    // --- SRT-1 handshake -----------------------------------------------------
    auto init = session::client_init();
    if (!init) {
        std::fprintf(stderr, "[client] client_init failed\n");
        return 1;
    }

    auto c1_cell = session::client_build_c1(*init);
    if (!c1_cell) {
        std::fprintf(stderr, "[client] C1 build failed\n");
        return 1;
    }
    {
        const auto w = conn->write_cell(fixed_bytes(*c1_cell));
        if (!w) {
            std::fprintf(stderr, "[client] send C1 failed\n");
            return 1;
        }
    }

    std::array<Byte, 4096> buf{};
    const auto s1_read = conn->read_cell(mutable_bytes(buf));
    if (!s1_read) {
        std::fprintf(stderr, "[client] read S1AUTH failed\n");
        return 1;
    }

    const auto verify = session::client_verify_s1auth(
        *init,
        fixed_bytes(cfg.pinned_ed_pub),
        Bytes(buf.data(), *s1_read));
    if (!verify) {
        std::fprintf(stderr, "[client] S1AUTH verify failed: %s\n",
                     std::string(crypto::crypto_error_name(verify.error())).c_str());
        return 1;
    }

    // --- Ключи ---------------------------------------------------------------
    session::SessionKeys keys{};
    {
        const auto ee = srts::crypto::x25519_shared(init->e_priv_c, init->e_pub_s);
        const auto es = srts::crypto::x25519_shared(init->e_priv_c, init->x_pub_s);
        if (!ee || !es) {
            std::fprintf(stderr, "[client] DH failed\n");
            return 1;
        }
        const auto kr = session::derive_session_keys(
            fixed_bytes(*ee), fixed_bytes(*es),
            init->transcript, Bytes{});
        if (!kr) {
            std::fprintf(stderr, "[client] key derivation failed\n");
            return 1;
        }
        keys = std::move(*kr);
    }

    // --- Канал ---------------------------------------------------------------
    auto ch = session::Channel::create_client(
        keys, init->session_id, init->e_priv_c, init->e_pub_s);
    if (!ch) {
        std::fprintf(stderr, "[client] channel failed\n");
        return 1;
    }
    auto chan = std::move(*ch);

    // --- Echo-цикл (stdin → send → recv → stdout) ----------------------------
    std::array<Byte, session::Channel::recv_buffer_size> pbuf{};
    std::string line;

    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;

        const Bytes msg(reinterpret_cast<const Byte*>(line.data()), line.size());
        auto ridx = srts::crypto::random_array<8>();
        if (!ridx) return 1;
        const std::size_t random_index = static_cast<std::size_t>((*ridx)[0]) & 3u;
        auto send_res = chan.send_application(msg, random_index);
        if (!send_res) {
            std::fprintf(stderr, "[client] send failed\n");
            return 1;
        }

        for (std::size_t c = 0; c < send_res->count; ++c) {
            const Bytes cell(send_res->cells[c].bytes.data(),
                             send_res->cells[c].size);
            const auto w = conn->write_cell(cell);
            if (!w) {
                std::fprintf(stderr, "[client] write failed\n");
                return 1;
            }
        }

        // Приём ответа (ожидаем Application, пропуская RATCHET/cover/heartbeat).
        for (;;) {
            const auto rc = conn->read_cell(mutable_bytes(buf));
            if (!rc) {
                std::fprintf(stderr, "[client] read echo failed\n");
                return 1;
            }
            auto rr = chan.recv_cell(Bytes(buf.data(), *rc), mutable_bytes(pbuf));
            if (!rr) {
                std::fprintf(stderr, "[client] recv error: %s\n",
                             std::string(session::channel_error_name(rr.error())).c_str());
                return 1;
            }
            if (rr->type == session::RecvType::Close) {
                std::fprintf(stderr, "[client] server closed\n");
                return 1;
            }
            if (rr->type == session::RecvType::Application) {
                std::fwrite(pbuf.data(), 1, rr->len, stdout);
                std::fputc('\n', stdout);
                std::fflush(stdout);
                break;
            }
            // RATCHET / cover / heartbeat — просто потребляем и продолжаем.
        }
    }

    // --- Завершение ----------------------------------------------------------
    {
        auto sc = chan.send_close();
        if (sc && sc->count > 0) {
            for (std::size_t c = 0; c < sc->count; ++c) {
                const Bytes cell(sc->cells[c].bytes.data(), sc->cells[c].size);
                (void)conn->write_cell(cell);
            }
        }
    }

    return 0;
}

} // namespace srts::app