#pragma once

// Блокирующий фрейминг SRT-ячеек поверх TLS-потока или raw TCP.
// Кадр: u16 (BE) длина + тело ячейки (512..4096, кратное 512).
// Connection владеет fd (и TLS-потоком) и закрывает их в деструкторе.

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/transport/tls_stream.h"

#include <optional>
#include <string_view>

namespace srts::net {

enum class ConnError {
    Io,        // сбой read/write/recv/send
    PeerClosed,// сосед закрыл соединение
    BadFrame,  // некорректный заголовок кадра или размер ячейки
    Tls,       // ошибка нижележащего TLS-потока
};

[[nodiscard]] std::string_view conn_error_name(ConnError e) noexcept;

class Connection {
public:
    static Result<Connection, ConnError> raw(int fd) noexcept;
    static Result<Connection, ConnError> tls(tls::TlsStream stream) noexcept;

    Connection(Connection&& o) noexcept;
    Connection& operator=(Connection&& o) noexcept;
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    ~Connection();

    // Читает один кадр в buffer (должен вмещать до 4096 байт), возвращает длину.
    [[nodiscard]] Result<std::size_t, ConnError> read_cell(MutableBytes buffer) noexcept;
    [[nodiscard]] Result<void, ConnError> write_cell(Bytes cell) noexcept;
    // Запись «сырых» байт без 2-байтового фрейм-префикса (для decoy HTTP).
    [[nodiscard]] Result<void, ConnError> write_raw(Bytes data) noexcept;

    // Низкоуровневые примитивы чтения/записи ровно N байт (публичные: нужны
    // тестам и «сырым» трафикам вроде decoy).
    [[nodiscard]] Result<void, ConnError> read_exact(MutableBytes out) noexcept;
    [[nodiscard]] Result<void, ConnError> write_all(Bytes in) noexcept;

    // Нижележащий fd (для ::poll/::select в цикле с таймерами покрытия).
    [[nodiscard]] int fd() const noexcept;

private:
    Connection() noexcept = default;

    std::optional<tls::TlsStream> tls_{};
    int raw_fd_ = -1;
};

} // namespace srts::net