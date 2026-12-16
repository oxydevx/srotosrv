#pragma once

#include <string_view>

namespace srts::log {

// Политика безопасности логгера: логгер НЕ принимает и НЕ хранит секреты.
// Никакой код не должен передавать ключи, nonce, plaintext или производные
// от них значения в write(). Для диагностики — только тип/имя ошибки.
enum class Level : int {
    Trace = 0,
    Debug,
    Info,
    Warn,
    Error,
    None,
};

void set_level(Level lv) noexcept;
Level level() noexcept;
void write(Level lv, std::string_view msg) noexcept;

inline void trace(std::string_view msg) noexcept { write(Level::Trace, msg); }
inline void debug(std::string_view msg) noexcept { write(Level::Debug, msg); }
inline void info(std::string_view msg) noexcept { write(Level::Info, msg); }
inline void warn(std::string_view msg) noexcept { write(Level::Warn, msg); }
inline void error(std::string_view msg) noexcept { write(Level::Error, msg); }

} // namespace srts::log