#include "srts/protocol/padding.h"

namespace {

constexpr std::size_t VALID_SIZES[] = {512, 1024, 2048, 4096};
constexpr std::size_t NUM_VALID = 4;

} // namespace

namespace srts::proto {

std::size_t min_cell_size(std::size_t app_len) noexcept {
    const std::size_t min = app_len + CELL_OVERHEAD;
    for (std::size_t s : VALID_SIZES) {
        if (s >= min) return s;
    }
    return VALID_SIZES[NUM_VALID - 1];
}

std::size_t pick_cell_size(std::size_t app_len, std::size_t random_index) noexcept {
    const std::size_t min = app_len + CELL_OVERHEAD;
    const std::size_t ri = random_index % NUM_VALID;

    for (std::size_t i = 0; i < NUM_VALID; ++i) {
        if (VALID_SIZES[i] >= min) {
            std::size_t pick = i + ri;
            if (pick >= NUM_VALID) pick = NUM_VALID - 1;
            return VALID_SIZES[pick];
        }
    }
    return VALID_SIZES[NUM_VALID - 1];
}

} // namespace srts::proto