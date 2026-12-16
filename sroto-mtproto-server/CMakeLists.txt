cmake_minimum_required(VERSION 3.20)

project(sroto-mtproto-server
        VERSION 0.1.0
        DESCRIPTION "MTProto-over-SRoto relay server (SRoto transport gateway for Telegram)"
        LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Build SRoto as a subproject (expects SRoto source at ../SRoto or SRTO_DIR)
if(NOT DEFINED SRTO_DIR)
    set(SRTO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../SRoto" CACHE PATH "Path to SRoto source")
endif()

if(NOT EXISTS "${SRTO_DIR}/CMakeLists.txt")
    message(FATAL_ERROR "SRoto source not found at ${SRTO_DIR}. Set SRTO_DIR.")
endif()

# We only need the core+net library; tests/pybind not required.
set(SRTS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SRTS_BUILD_PYBIND OFF CACHE BOOL "" FORCE)
add_subdirectory("${SRTO_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/srto")

add_executable(sroto-mtproto-server
    src/main.cpp
    src/mtproto/transport.cpp
    src/mtproto/handshake.cpp
    src/mtproto/rpc.cpp
    src/mtproto/crypto.cpp
)

target_include_directories(sroto-mtproto-server PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${SRTO_DIR}/include
)

target_link_libraries(sroto-mtproto-server PRIVATE srts-core)

target_compile_options(sroto-mtproto-server PRIVATE
    $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra -Wpedantic>)

install(TARGETS sroto-mtproto-server RUNTIME DESTINATION bin)
