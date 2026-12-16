#include "srts/common/log.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <mutex>
#include <string_view>

namespace {

constexpr const char* level_name(srts::log::Level lv) noexcept {
    switch (lv) {
        case srts::log::Level::Trace: return "TRACE";
        case srts::log::Level::Debug: return "DEBUG";
        case srts::log::Level::Info: return "INFO";
        case srts::log::Level::Warn: return "WARN";
        case srts::log::Level::Error: return "ERROR";
        case srts::log::Level::None: return "NONE";
    }
    return "?";
}

constexpr const char* ts_format(const std::tm&) noexcept { return "%Y-%m-%dT%H:%M:%SZ"; }

std::atomic<srts::log::Level> g_level{srts::log::Level::Info};
std::mutex g_mutex;

} // namespace

namespace srts::log {

void set_level(Level lv) noexcept {
    g_level.store(lv, std::memory_order_relaxed);
}

Level level() noexcept {
    return g_level.load(std::memory_order_relaxed);
}

void write(Level lv, std::string_view msg) noexcept {
    if (lv == Level::None) {
        return;
    }
    if (static_cast<int>(lv) < static_cast<int>(g_level.load(std::memory_order_relaxed))) {
        return;
    }

    const auto now = std::chrono::system_clock::now();
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tmv{};
#if defined(_WIN32)
    gmtime_s(&tmv, &tt);
#else
    gmtime_r(&tt, &tmv);
#endif
    char ts[32] = {};
    std::strftime(ts, sizeof(ts), ts_format(tmv), &tmv);

    std::lock_guard<std::mutex> lk(g_mutex);
    std::fprintf(stderr, "[%s] %-5s %.*s\n", ts, level_name(lv),
                 static_cast<int>(msg.size()), msg.data());
}

} // namespace srts::log