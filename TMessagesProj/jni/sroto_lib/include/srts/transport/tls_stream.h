#pragma once

// TLS 1.3 поток поверх установленного TCP-сокета (OpenSSL).
// Блокирующие операции: read_exact() читает ровно out.size() байт,
// write_all() записывает весь буфер. Поток НЕ владеет fd (закрывает вызвающий).

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/transport/tls_context.h"

#include <string_view>

namespace srts::tls {

class TlsStream {
public:
    // Серверная сторона: выполняет accept-рукопожатие на fd.
    static Result<TlsStream, TlsError> accept(int fd, TlsContext& ctx) noexcept;
    // Клиентская сторона: connect-рукопожатие; hostname — для SNI.
    static Result<TlsStream, TlsError> connect(
        int fd, TlsContext& ctx, std::string_view hostname) noexcept;

    TlsStream(TlsStream&& o) noexcept;
    TlsStream& operator=(TlsStream&& o) noexcept;
    TlsStream(const TlsStream&) = delete;
    TlsStream& operator=(const TlsStream&) = delete;
    ~TlsStream();

    [[nodiscard]] Result<void, TlsError> read_exact(MutableBytes out) noexcept;
    [[nodiscard]] Result<void, TlsError> write_all(Bytes in) noexcept;

    [[nodiscard]] int fd() const noexcept { return fd_; }

private:
    explicit TlsStream(SSL* ssl, int fd) noexcept : ssl_(ssl), fd_(fd) {}

    SSL* ssl_ = nullptr;
    int fd_ = -1;
};

} // namespace srts::tls