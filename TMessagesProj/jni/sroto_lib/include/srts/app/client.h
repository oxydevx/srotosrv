#pragma once

// Конфигурация и точка входа TLS-getCell клиента (лабораторный echo).
// Клиент подключается: TCP → TLS → SRT-1 handshake (C1 → S1AUTH, проверка
// Ed25519-пина) → echo-канал: строки из stdin → зашифровка → расшифровка
// ответа сервера → stdout.

#include "srts/common/bytes.h"

#include <cstdint>
#include <string>

namespace srts::app {

struct ClientConfig {
    std::string host     = "127.0.0.1";
    uint16_t    port     = 31338;
    std::array<Byte, 32> pinned_ed_pub{}; // OOB-pinned Ed25519 pubkey сервера
};

[[nodiscard]] int run_srt_client(const ClientConfig& cfg) noexcept;

} // namespace srts::app