#pragma once

// Конфигурация и точка входа TLS-getCell сервера (однопоточный, lab).
// Сервер принимает одно соединение: TLS → SRT-1 handshake → echo-канал.
// При первых байтах, не похожих на C1-фрейм, сервер отвечает decoy HTTP и
// закрывает соединение — выглядит как обычный HTTPS-сайт.

#include "srts/session/keypair.h"

#include <cstdint>
#include <string>

namespace srts::app {

struct ServerConfig {
    uint16_t port       = 31338;
    int      backlog    = 4;
    std::string cert_path;   // пусто → self-signed (lab)
    std::string key_path;
};

// Запуск сервера в бесконечном цикле (accept → TLS → SRT-1 → echo).
// Возвращает код завершения (0 — normal).
[[nodiscard]] int run_srt_server(
    const ServerConfig& cfg,
    const session::ServerKeypair& identity) noexcept;

} // namespace srts::app