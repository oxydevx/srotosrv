#pragma once

// TLS 1.3 транспортный контекст (OpenSSL 3).
//
// Сервер: self-signed сертификат для лаборатории (создаётся в памяти) либо
// загрузка PEM-файлов. Клиент: verify = NONE — аутентичность обеспечивает
// слой SRT-1 (pinning Ed25519 по OOB), позволяя работать за корпоративной CA.
// ALPN "http/1.1" — имитация обычного HTTPS для пассивного наблюдателя.

#include "srts/common/result.h"

#include <openssl/ssl.h>

#include <string_view>

namespace srts::tls {

enum class TlsError {
    Init,     // создание контекста/ключей/сертификата
    Param,    // неверные аргументы (размеры, пути)
    Handshake,// TLS-рукопожатие не удалось
    Io,       // сбой SSL_read/write
    PeerClosed, // SSL_ERROR_ZERO_RETURN (сосед закрыл)
};

[[nodiscard]] constexpr std::string_view tls_error_name(TlsError e) noexcept {
    switch (e) {
        case TlsError::Init: return "TlsInit";
        case TlsError::Param: return "TlsParam";
        case TlsError::Handshake: return "TlsHandshake";
        case TlsError::Io: return "TlsIo";
        case TlsError::PeerClosed: return "TlsPeerClosed";
    }
    return "?";
}

// RAII-обёртка над SSL_CTX. Каноничное использование:
//   TlsContext ctx = make_server_self_signed() | make_client()
class TlsContext {
public:
    static Result<TlsContext, TlsError> make_server_self_signed() noexcept;
    static Result<TlsContext, TlsError> make_server_from_pem(
        std::string_view cert_path, std::string_view key_path) noexcept;
    static Result<TlsContext, TlsError> make_client() noexcept;

    TlsContext(TlsContext&& o) noexcept;
    TlsContext& operator=(TlsContext&& o) noexcept;
    TlsContext(const TlsContext&) = delete;
    TlsContext& operator=(const TlsContext&) = delete;
    ~TlsContext();

    [[nodiscard]] SSL_CTX* get() const noexcept { return handle_; }

private:
    explicit TlsContext(SSL_CTX* ctx) noexcept : handle_(ctx) {}
    SSL_CTX* handle_ = nullptr;
};

} // namespace srts::tls