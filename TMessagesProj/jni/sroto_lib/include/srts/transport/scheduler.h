#pragma once

// Планировщик событий тайминга (простейшая min-heap по дедлайнам).
//
// Использование из event_loop:
//   auto dl  = sched.next_deadline();   // timeout для epoll_wait
//   ... epoll_wait(...) ...
//   sched.tick(steady_clock::now());    // выполнить наступившие события
//
// Покрывает §8 протокола: базовый тик 160 ms, cover-генерация при простое,
// jitter ±20%. Пример cover-цели:
//   sched.schedule_every(160, 0.20, [&]{ send_cover(...); });
//
// Потокобезопасность: НЕ потокобезопасен. Единственный поток — реактор.

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <queue>
#include <utility>
#include <vector>

namespace srts::net {

using TimePoint = std::chrono::steady_clock::time_point;

class Scheduler {
public:
    using Callback = std::function<void()>;
    using Id = std::uint64_t;

    Scheduler() = default;

    // Одноразовое событие через delay_ms.
    Id schedule_in(std::chrono::milliseconds delay, Callback fn);

    // Периодическое: интервал base_ms с равномерным джиттером
    // ±jitter_fraction (0.0..0.5; 0.20 по спецификации). Первый вызов тоже
    // через джиттерированный интервал. base_ms==0 → сработает один раз.
    Id schedule_every(std::uint32_t base_ms, double jitter_fraction, Callback fn);

    // Выполнить как можно скорее (следующий тик).
    void post(Callback fn) { (void)schedule_in(std::chrono::milliseconds(0), std::move(fn)); }

    // Выполнить все события, чей дедлайн наступил (when <= now).
    void tick(TimePoint now);

    // Ближайший дедлайн; nullopt — очередь пуста.
    [[nodiscard]] std::optional<TimePoint> next_deadline() const noexcept {
        return heap_.empty() ? std::optional<TimePoint>{}
                             : std::optional<TimePoint>(heap_.top().when);
    }

    [[nodiscard]] bool empty() const noexcept { return heap_.empty(); }

private:
    struct Job {
        TimePoint when;
        Id id;
        Callback fn;
        std::uint32_t base_ms = 0;
        double jitter = 0.0;
        bool periodic = false;
    };

    // min-heap по when (при равенстве — по id).
    struct Compare {
        bool operator()(const Job& a, const Job& b) const noexcept {
            return a.when > b.when || (a.when == b.when && a.id > b.id);
        }
    };

    Id next_id_ = 1;
    std::priority_queue<Job, std::vector<Job>, Compare> heap_;
};

// Текущее время в терминах Scheduler.
[[nodiscard]] inline TimePoint scheduler_now() noexcept {
    return std::chrono::steady_clock::now();
}

} // namespace srts::net