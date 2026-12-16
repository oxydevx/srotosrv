#pragma once

#include "srts/common/bytes.h"

#include <cstddef>
#include <cstdint>

namespace srts::proto {

// Big-endian (de)serialization helpers.
// Все функции сдвигают span вперёд (consumes bytes) при успехе.
// При нехватке данных возвращают false, span не модифицируется.

bool write_u8(MutableBytes& buf, uint8_t v) noexcept;
bool write_u16(MutableBytes& buf, uint16_t v) noexcept;
bool write_u64(MutableBytes& buf, uint64_t v) noexcept;

bool read_u8(Bytes& buf, uint8_t& v) noexcept;
bool read_u16(Bytes& buf, uint16_t& v) noexcept;
bool read_u64(Bytes& buf, uint64_t& v) noexcept;

// Пропустить n байт: для записи — заполняет нулями; для чтения — просто сдвигает.
bool skip(MutableBytes& buf, std::size_t n) noexcept;
bool skip(Bytes& buf, std::size_t n) noexcept;

// Срез буфера с offset и длиной len (без сдвига исходного span).
[[nodiscard]] Bytes slice(Bytes buf, std::size_t offset, std::size_t len) noexcept;
[[nodiscard]] MutableBytes slice(MutableBytes buf, std::size_t offset, std::size_t len) noexcept;

} // namespace srts::proto