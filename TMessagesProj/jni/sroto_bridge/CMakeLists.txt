# SRoto MTProto bridge (optional)
#
# To integrate into the main owpengram native build:
#   1. Set SRTO_DIR to the SRoto source (e.g. add_subdirectory or FetchContent)
#   2. add_subdirectory(sroto_bridge)
#   3. Link sroto_mtproto_bridge into the main tmessages.* target
#
# Example:
#   set(SRTO_DIR "${CMAKE_SOURCE_DIR}/../../../SRoto" CACHE PATH "")
#   add_subdirectory(${SRTO_DIR} ${CMAKE_BINARY_DIR}/srto EXCLUDE_FROM_ALL)
#   add_library(sroto_mtproto_bridge STATIC sroto_bridge/sroto_mtproto_bridge.cpp)
#   target_include_directories(sroto_mtproto_bridge PRIVATE ${SRTO_DIR}/include ${CMAKE_SOURCE_DIR})
#   target_compile_definitions(sroto_mtproto_bridge PRIVATE SROTO_BRIDGE_ENABLED=1)
#   target_link_libraries(sroto_mtproto_bridge PUBLIC srts-core log)
#   target_link_libraries(${NATIVE_LIB} PRIVATE sroto_mtproto_bridge)

cmake_minimum_required(VERSION 3.20)

add_library(sroto_mtproto_bridge STATIC sroto_mtproto_bridge.cpp)
target_include_directories(sroto_mtproto_bridge PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(sroto_mtproto_bridge PUBLIC cxx_std_20)

# When SRoto is bundled, enable the real implementation:
#   target_compile_definitions(sroto_mtproto_bridge PRIVATE SROTO_BRIDGE_ENABLED=1)
#   target_link_libraries(sroto_mtproto_bridge PRIVATE srts-core log)
#
# By default compiles as a no-op stub (safe to include without SRoto sources).
find_library(log-lib log)
if(log-lib)
  target_link_libraries(sroto_mtproto_bridge PRIVATE ${log-lib})
endif()
