#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace srts::proto {

inline constexpr uint8_t PROTOCOL_VERSION = 1;
inline constexpr std::size_t HEADER_SIZE = 32;
inline constexpr std::size_t TAG_SIZE = 16;
inline constexpr std::size_t CELL_MIN_SIZE = 512;
inline constexpr std::size_t MAX_CELL_SIZE = 4096;

enum class CellType : uint8_t {
    HS_CLIENT_HELLO = 0x01,
    HS_SERVER_AUTH  = 0x02,
    APP             = 0x03,
    COVER           = 0x04,
    RATCHET         = 0x05,
    HEARTBEAT       = 0x06,
    CLOSE           = 0x07,
};

enum class CellFlags : uint16_t {
    NONE = 0x0000,
    PCS  = 0x0001,
};

} // namespace srts::proto