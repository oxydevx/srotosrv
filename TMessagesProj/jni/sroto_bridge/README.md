# SRoto MTProto bridge

Native JNI bridge used by `org.telegram.messenger.SrotoBridge`.

It connects to `sroto-mtproto-server` (SRoto protocol) and tunnels raw MTProto
bytes for a selected Telegram DC.

## Build integration (NDK)

1. Vendor SRoto sources into the build (git submodule, or copy next to repo).
2. In `TMessagesProj/jni/CMakeLists.txt`, add:

```cmake
set(SRTS_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SRTS_BUILD_PYBIND OFF CACHE BOOL "" FORCE)
add_subdirectory(${CMAKE_SOURCE_DIR}/../../SRoto ${CMAKE_BINARY_DIR}/srto EXCLUDE_FROM_ALL)

add_library(sroto_mtproto_bridge STATIC sroto_bridge/sroto_mtproto_bridge.cpp)
target_include_directories(sroto_mtproto_bridge PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/../../SRoto/include)
target_compile_definitions(sroto_mtproto_bridge PRIVATE SROTO_BRIDGE_ENABLED=1)
target_link_libraries(sroto_mtproto_bridge PRIVATE srts-core log)

target_link_libraries(${NATIVE_LIB} PRIVATE sroto_mtproto_bridge)
```

3. Rebuild. The Java side calls `SrotoBridge.nativeConnect(...)` when a SRoto
   proxy is selected.

## Protocol

See `/sroto-mtproto-server/README.md` (SMT1 framing).
