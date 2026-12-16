#pragma once

#include "srts/common/bytes.h"
#include "srts/common/result.h"
#include "srts/crypto/errors.h"
#include "srts/crypto/x25519.h"
#include "srts/protocol/padding.h"
#include "srts/protocol/types.h"
#include "srts/session/keyschedule.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace srts::session {

// ---------------------------------------------------------------------------
// ChannelError — ошибки канала данных. Подробности/байты в лог не выводятся
// (см. политику логгера), для диагностики доступно только имя.
// ---------------------------------------------------------------------------

enum class ChannelError {
    TooLarge,        // out-полезная нагрузка больше max_plaintext_size
    BadHeader,       // заголовок ячейки не десериализуется / байты повреждены
    Version,         // version != PROTOCOL_VERSION
    SessionMismatch, // session_id в ячейке не совпадает с нашей
    CounterReplay,   // counter не строго последовательный (повтор/пропуск)
    Decrypt,         // AEAD-расшифровка не прошла (тег не совпал)
    Malformed,       // структурно некорректная ячейка (размер/тип/полезная нагрузка)
    RatchetFailed,   // RATCHET в неверный момент или слабый ключ ратчета
    Internal,        // сбой криптослоя (не должно происходить)
};

[[nodiscard]] constexpr std::string_view channel_error_name(ChannelError e) noexcept {
    switch (e) {
        case ChannelError::TooLarge: return "TooLarge";
        case ChannelError::BadHeader: return "BadHeader";
        case ChannelError::Version: return "Version";
        case ChannelError::SessionMismatch: return "SessionMismatch";
        case ChannelError::CounterReplay: return "CounterReplay";
        case ChannelError::Decrypt: return "Decrypt";
        case ChannelError::Malformed: return "Malformed";
        case ChannelError::RatchetFailed: return "RatchetFailed";
        case ChannelError::Internal: return "Internal";
    }
    return "?";
}

// Как часто (в APP-ячейках) срабатывает асимметричный DH-ратчет
// в одном направлении.
inline constexpr uint32_t RATCHET_N = 16;

// Содержимое RATCHET-ячейки (payload): e_pub_new(32) || nonce_r(32) || reserved(16).
inline constexpr std::size_t RATCHET_PAYLOAD_SIZE = 80;

// ---------------------------------------------------------------------------
// RecvType / RecvResult — результат приёма одной ячейки.
// ---------------------------------------------------------------------------

enum class RecvType : uint8_t {
    Application, // plaintext_out содержит данные (len байт)
    Ratchet,     // прозрачный ратчет: состояние поменялось, данных нет
    Cover,       // decoy-заполнение
    Heartbeat,   // keepalive
    Close,       // сигнал завершения сессии
};

struct RecvResult {
    RecvType type = RecvType::Close;
    std::size_t len = 0; // для Application — размер полезной нагрузки
};

// ---------------------------------------------------------------------------
// SendCell / SendResult — результат отправки: 1 или 2 ячейки.
// count==2 означает, что cells[0] — RATCHET (512 B), cells[1] — данные.
// ---------------------------------------------------------------------------

struct SendCell {
    std::array<Byte, proto::MAX_CELL_SIZE> bytes{};
    std::size_t size = 0; // фактический размер ячейки (валидный размер SRT-1)
};

struct SendResult {
    std::size_t count = 0;
    SendCell cells[2]{};
};

// ---------------------------------------------------------------------------
// Channel — шифрование/дешифрование сообщений поверх handshake.
//
// Роль (client/server) определяет, какие цепочки являются send/recv:
// клиентская send == серверная recv и наоборот (фабрики переставляют поля
// SessionKeys автоматически).
//
// Поток rw: НЕ потокобезопасен. send_* и recv_cell вызываются из одного
// обработчика соединения.
//
// Буфер приёма (plaintext_out): можно выделять std::array<Byte, 4096>
// и передавать subspan(0, inner_len(4096)); либо использовать
// recv_buffer_size().
// ---------------------------------------------------------------------------

class Channel {
public:
    // Максимальная полезная нагрузка одного сообщения: 4096 - 52 = 4044.
    static constexpr std::size_t max_plaintext_size =
        proto::MAX_CELL_SIZE - proto::CELL_OVERHEAD;

    // Требуемый размер буфера приёма.
    static constexpr std::size_t recv_buffer_size =
        proto::inner_len(proto::MAX_CELL_SIZE); // 4096 - 48 = 4048

    // Создание канала сообщений после успешного handshake.
    // session_eph_priv — собственный эфемерный ключ из C1/S1AUTH
    // (нужен для приёма чужих RATCHET-ячеек).
    // peer_eph_pub — эфемерный ключ пира из handshake (нужен для наших
    // send-ратчетов).
    [[nodiscard]] static Result<Channel, ChannelError> create_client(
        SessionKeys keys,
        uint64_t session_id,
        crypto::X25519Private session_eph_priv,
        crypto::X25519Public peer_eph_pub) noexcept;

    [[nodiscard]] static Result<Channel, ChannelError> create_server(
        SessionKeys keys,
        uint64_t session_id,
        crypto::X25519Private session_eph_priv,
        crypto::X25519Public peer_eph_pub) noexcept;

    Channel(Channel&&) noexcept;
    Channel& operator=(Channel&&) noexcept;
    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;
    ~Channel();

    // Отправка прикладного сообщения. random_index — случайный индекс для
    // выбора размера ячейки (pick_cell_size). Может вернуть 2 ячейки
    // (RATCHET + APP), если наступил момент DH-ратчета.
    [[nodiscard]] Result<SendResult, ChannelError> send_application(
        Bytes msg, std::size_t random_index) noexcept;

    // Пустая ячейка-заполнитель для защиты трафика (anti-DPI).
    [[nodiscard]] Result<SendResult, ChannelError> send_cover(
        std::size_t random_index) noexcept;

    [[nodiscard]] Result<SendResult, ChannelError> send_heartbeat() noexcept;

    [[nodiscard]] Result<SendResult, ChannelError> send_close() noexcept;

    // Приём одной ячейки из транспортного потока.
    [[nodiscard]] Result<RecvResult, ChannelError> recv_cell(
        Bytes cell, MutableBytes plaintext_out) noexcept;

private:
    // Общая логика фабрик; as_client задаёт, чьи цепочки становятся send/recv.
    [[nodiscard]] static Result<Channel, ChannelError> create(
        bool as_client,
        SessionKeys keys,
        uint64_t session_id,
        crypto::X25519Private session_eph_priv,
        crypto::X25519Public peer_eph_pub) noexcept;

    struct Dir {
        Secret chain{};
        Secret root{};
        Secret4 ns{};
        uint64_t counter = 0;      // следующий counter ячейки в этом направлении
        uint32_t ratchet_count = 0; // APP-ячеек под текущей chain
    };

    Channel(uint64_t session_id,
            crypto::X25519Private session_eph_priv,
            crypto::X25519Public peer_eph_pub) noexcept;

    // Зашифровать payload в ячейку текущими send-ключами; counter берётся
    // из send_.counter, инкремент counter — обязанность вызывающего.
    [[nodiscard]] Result<std::size_t, ChannelError> build_cell(
        proto::CellType type, Bytes payload, std::size_t cell_size,
        SendCell& out) noexcept;

    // Сформировать RATCHET-ячейку (512B) старым ключом, затем применить
    // DH-ратчет к send-направлению. Инкрементирует send_.counter.
    [[nodiscard]] Result<void, ChannelError> emit_ratchet(SendCell& out) noexcept;

    void wipe() noexcept;

    Dir send_{};
    Dir recv_{};
    uint64_t session_id_ = 0;
    // Собственный эфемерный PRIVATE ключ (фиксирован весь сеанс): нужен для
    // RATCHET, присланных пиром. Пиру он уже известен как e_pub из handshake.
    crypto::X25519Private session_eph_priv_{};
    // Эфемерный PUB пира из handshake (используется нашими send-ратчетами).
    crypto::X25519Public peer_eph_pub_{};
};

} // namespace srts::session