#include "srts/transport/tls_stream.h"

#include <string>

namespace srts::tls {
namespace {

// Возвращает true, если нужно продолжить после WANT_READ/WANT_WRITE.
bool continue_after(const SSL* ssl, int ret) noexcept {
    const int e = SSL_get_error(ssl, ret);
    return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE;
}

} // namespace

Result<TlsStream, TlsError> TlsStream::accept(int fd, TlsContext& ctx) noexcept {
    SSL* ssl = SSL_new(ctx.get());
    if (!ssl) return TlsError::Init;
    SSL_set_fd(ssl, fd);
    SSL_set_accept_state(ssl);

    for (;;) {
        const int r = SSL_accept(ssl);
        if (r == 1) break;
        if (continue_after(ssl, r)) continue;
        SSL_free(ssl);
        return TlsError::Handshake;
    }
    return Result<TlsStream, TlsError>(TlsStream(ssl, fd));
}

Result<TlsStream, TlsError> TlsStream::connect(
    int fd, TlsContext& ctx, std::string_view hostname) noexcept
{
    SSL* ssl = SSL_new(ctx.get());
    if (!ssl) return TlsError::Init;

    const std::string host(hostname.empty() ? "localhost" : hostname);
    SSL_set_fd(ssl, fd);
    SSL_set_connect_state(ssl);
    SSL_set_tlsext_host_name(ssl, host.c_str());

    for (;;) {
        const int r = SSL_connect(ssl);
        if (r == 1) break;
        if (continue_after(ssl, r)) continue;
        SSL_free(ssl);
        return TlsError::Handshake;
    }
    return Result<TlsStream, TlsError>(TlsStream(ssl, fd));
}

TlsStream::TlsStream(TlsStream&& o) noexcept
    : ssl_(o.ssl_), fd_(o.fd_) {
    o.ssl_ = nullptr;
    o.fd_ = -1;
}

TlsStream& TlsStream::operator=(TlsStream&& o) noexcept {
    if (this != &o) {
        if (ssl_) SSL_free(ssl_);
        ssl_ = o.ssl_;
        fd_ = o.fd_;
        o.ssl_ = nullptr;
        o.fd_ = -1;
    }
    return *this;
}

TlsStream::~TlsStream() {
    if (ssl_) SSL_free(ssl_);
}

Result<void, TlsError> TlsStream::read_exact(MutableBytes out) noexcept {
    std::size_t off = 0;
    while (off < out.size()) {
        const int n = SSL_read(ssl_, out.data() + off,
                               static_cast<int>(out.size() - off));
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        const int e = SSL_get_error(ssl_, n);
        if (e == SSL_ERROR_ZERO_RETURN) return TlsError::PeerClosed;
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) continue;
        return TlsError::Io;
    }
    return {};
}

Result<void, TlsError> TlsStream::write_all(Bytes in) noexcept {
    std::size_t off = 0;
    while (off < in.size()) {
        const int n = SSL_write(ssl_, in.data() + off,
                                static_cast<int>(in.size() - off));
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        const int e = SSL_get_error(ssl_, n);
        if (e == SSL_ERROR_ZERO_RETURN) return TlsError::PeerClosed;
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) continue;
        return TlsError::Io;
    }
    return {};
}

} // namespace srts::tls