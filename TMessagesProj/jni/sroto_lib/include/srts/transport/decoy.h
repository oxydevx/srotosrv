#pragma once

// Decoy: трафик, не похожий на SRT-1 (например, браузер или сканер),
// получает обычный HTTP-ответ — сервер выглядит как обычный HTTPS-сайт.

#include <string>
#include <string_view>

namespace srts::decoy {

[[nodiscard]] std::string_view default_page() noexcept;

// Формирует HTTP/1.1 200 OK с заданным телом, Connection: close.
[[nodiscard]] std::string http_response(std::string_view body) noexcept;

} // namespace srts::decoy