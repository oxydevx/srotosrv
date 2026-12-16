#pragma once

// Однопоточный epoll-реактор (Linux).
//
//   lo.init();
//   lo.add_io(fd, EventMask::Read, [&](EventMask m){ if (has_flag(m, EventMask::Read)) ... });
//   lo.run(scheduler);   // timeout epoll_wait берётся из scheduler.next_deadline()
//   lo.stop();           // разбудит epoll_wait через wake-pipe и выйдет из run()
//
// Регистрация одного fd один раз (add_io → modify_io → remove_io).
// Callback'и вызываются из потока run(); сам EventLoop не потокобезопасен
// (stop() — исключение: можно из другого потока).
//
// Слабые наблюдения (уровень, а не край). Код портируем; Linux-специфика
// (epoll, pipe) живёт только в event_loop.cpp.

#include "srts/common/result.h"
#include "srts/transport/scheduler.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string_view>
#include <unordered_map>

namespace srts::net {

enum class LoopError {
    Init,   // epoll/pipe создать не удалось (или не-Linux)
    Io,     // epoll_wait вернул ошибку
    Stopped,// run() прерван stop()
};

[[nodiscard]] std::string_view loop_error_name(LoopError e) noexcept;

enum class EventMask : std::uint32_t {
    None  = 0u,
    Read  = 1u << 0,
    Write = 1u << 1,
    Error = 1u << 2,
};

[[nodiscard]] constexpr EventMask operator|(EventMask a, EventMask b) noexcept {
    return static_cast<EventMask>(static_cast<std::uint32_t>(a) |
                                  static_cast<std::uint32_t>(b));
}

[[nodiscard]] constexpr bool has_flag(EventMask m, EventMask f) noexcept {
    return (static_cast<std::uint32_t>(m) & static_cast<std::uint32_t>(f)) != 0;
}

class EventLoop {
public:
    using Callback = std::function<void(EventMask)>;

    EventLoop() = default;
    ~EventLoop();
    EventLoop(const EventLoop&) = delete;
    EventLoop& operator=(const EventLoop&) = delete;

    // epoll_create1 + wake-pipe. Повторный вызов до деструкции — ошибка Init.
    [[nodiscard]] Result<void, LoopError> init() noexcept;

    // Регистрация интереса. fd уже зарегистрирован → false.
    [[nodiscard]] bool add_io(int fd, EventMask mask, Callback cb) noexcept;
    void modify_io(int fd, EventMask mask) noexcept;
    [[nodiscard]] bool remove_io(int fd) noexcept;

    // Один раунд epoll_wait(timeout_ms). Возвращает число диспетчеризованных
    // fd (0 — просто таймаут). timeout < 0 — блокировать без лимита.
    [[nodiscard]] Result<int, LoopError> poll(int timeout_ms) noexcept;

    // Бесконечный цикл; timeout из scheduler. Выход по stop() → Stopped.
    [[nodiscard]] Result<void, LoopError> run(Scheduler& sched) noexcept;

    void stop() noexcept;
    [[nodiscard]] bool valid() const noexcept { return epfd_ >= 0; }

private:
    int epfd_ = -1;
    int wake_read_ = -1;
    int wake_write_ = -1;
    std::atomic<bool> running_{false};

    struct Watch {
        EventMask mask_ = EventMask::None;
        Callback cb_;
    };
    std::unordered_map<int, Watch> watches_;
};

} // namespace srts::net