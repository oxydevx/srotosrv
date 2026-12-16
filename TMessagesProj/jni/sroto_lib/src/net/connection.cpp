#include "srts/net/connection.h"

#include "srts/transport/tls_context.h" // tls_error_name (для конверсии ошибки)

#include <cerrno>
#include <cstdint>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace srts::net {
namespace {

constexpr std::size_t kMinCell = 512;
constexpr std::size_t kMaxCell = 4096;

#ifdef _WIN32
using Ssize = int;
#else
using Ssize = ssize_t;
#endif

} // namespace

std::string_view conn_error_name(ConnError e) noexcept {
    switch (e) {
        case ConnError::Io: return "ConnIo";
        case ConnError::PeerClosed: return "ConnPeerClosed";
        case ConnError::BadFrame: return "ConnBadFrame";
        case ConnError::Tls: return "ConnTls";
    }
    return "?";
}

Result<Connection, ConnError> Connection::raw(int fd) noexcept {
    Connection c;
    c.raw_fd_ = fd;
    return Result<Connection, ConnError>(std::move(c));
}

Result<Connection, ConnError> Connection::tls(tls::TlsStream stream) noexcept {
    Connection c;
    c.tls_.emplace(std::move(stream));
    return Result<Connection, ConnError>(std::move(c));
}

Connection::Connection(Connection&& o) noexcept
    : tls_(std::move(o.tls_)), raw_fd_(o.raw_fd_) {
    o.raw_fd_ = -1;
}

Connection& Connection::operator=(Connection&& o) noexcept {
    if (this != &o) {
        tls_.reset();
        if (raw_fd_ != -1) {
#ifdef _WIN32
            ::closesocket(static_cast<SOCKET>(raw_fd_));
#else
            ::close(raw_fd_);
#endif
        }
        tls_ = std::move(o.tls_);
        raw_fd_ = o.raw_fd_;
        o.raw_fd_ = -1;
    }
    return *this;
}

Connection::~Connection() {
    if (tls_) {
        const int fd = tls_->fd();
        if (fd != -1) {
#ifdef _WIN32
            ::closesocket(static_cast<SOCKET>(fd));
#else
            ::close(fd);
#endif
        }
    }
    if (raw_fd_ != -1) {
#ifdef _WIN32
        ::closesocket(static_cast<SOCKET>(raw_fd_));
#else
        ::close(raw_fd_);
#endif
    }
}

Result<void, ConnError> Connection::read_exact(MutableBytes out) noexcept {
    if (tls_) {
        auto r = tls_->read_exact(out);
        if (!r) {
            if (r.error() == tls::TlsError::PeerClosed) return ConnError::PeerClosed;
            return ConnError::Tls;
        }
        return {};
    }

    std::size_t off = 0;
    while (off < out.size()) {
        const Ssize n = ::recv(raw_fd_,
                               reinterpret_cast<char*>(out.data() + off),
                               static_cast<int>(out.size() - off), 0);
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        if (n == 0) return ConnError::PeerClosed;
        if (errno == EINTR) continue;
        return ConnError::Io;
    }
    return {};
}

Result<void, ConnError> Connection::write_all(Bytes in) noexcept {
    if (tls_) {
        auto r = tls_->write_all(in);
        if (!r) {
            if (r.error() == tls::TlsError::PeerClosed) return ConnError::PeerClosed;
            return ConnError::Tls;
        }
        return {};
    }

    std::size_t off = 0;
    while (off < in.size()) {
        const Ssize n = ::send(raw_fd_,
                               reinterpret_cast<const char*>(in.data() + off),
                               static_cast<int>(in.size() - off), 0);
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return ConnError::Io;
    }
    return {};
}

Result<std::size_t, ConnError> Connection::read_cell(MutableBytes buffer) noexcept {
    if (buffer.size() < kMaxCell) {
        return ConnError::Io;
    }

    std::array<Byte, 2> hdr{};
    {
        auto r = read_exact(mutable_bytes(hdr));
        if (!r) return r.error();
    }
    const std::uint16_t len =
        static_cast<std::uint16_t>((static_cast<std::uint16_t>(hdr[0]) << 8) |
                                   static_cast<std::uint16_t>(hdr[1]));
    if (len < kMinCell || len > kMaxCell || (len % kMinCell) != 0) {
        return ConnError::BadFrame;
    }

    {
        auto r = read_exact(MutableBytes(buffer.data(), len));
        if (!r) return r.error();
    }
    return Result<std::size_t, ConnError>(static_cast<std::size_t>(len));
}

Result<void, ConnError> Connection::write_cell(Bytes cell) noexcept {
    if (cell.size() < kMinCell || cell.size() > kMaxCell || (cell.size() % kMinCell) != 0) {
        return ConnError::BadFrame;
    }

    const std::uint16_t len = static_cast<std::uint16_t>(cell.size());
    const std::array<Byte, 2> hdr{
        static_cast<Byte>((len >> 8) & 0xFF),
        static_cast<Byte>(len & 0xFF),
    };
    {
        auto r = write_all(fixed_bytes(hdr));
        if (!r) return r.error();
    }
    return write_all(cell);
}

Result<void, ConnError> Connection::write_raw(Bytes data) noexcept {
    return write_all(data);
}

int Connection::fd() const noexcept {
    if (tls_) return tls_->fd();
    return raw_fd_;
}

} // namespace srts::net