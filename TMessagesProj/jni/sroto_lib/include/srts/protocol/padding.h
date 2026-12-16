#pragma once

#include "srts/protocol/types.h"

#include <cstddef>

namespace srts::proto {

// Минимальный overhead: header(32) + len4(4) + tag(16) = 52.
inline constexpr std::size_t CELL_OVERHEAD = 52;

// Минимальный размер ячейки для заданного размера payload.
[[nodiscard]] std::size_t min_cell_size(std::size_t app_len) noexcept;

// Выбор размера ячейки >= min с использованием random_index ∈ [0,4).
// Кандидаты: {512, 1024, 2048, 4096}; random_index определяет «сдвиг»
// от первого подходящего размера (весомое распределение).
[[nodiscard]] std::size_t pick_cell_size(std::size_t app_len,
                                         std::size_t random_index) noexcept;

// inner_len: размер AEAD-plaintext области (= L - HEADER_SIZE - TAG_SIZE).
[[nodiscard]] constexpr std::size_t inner_len(std::size_t cell_size) noexcept {
    return cell_size - HEADER_SIZE - TAG_SIZE;
}

} // namespace srts::proto