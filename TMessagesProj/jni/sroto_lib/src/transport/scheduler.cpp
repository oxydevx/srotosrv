#include "srts/transport/scheduler.h"

#include <algorithm>

namespace srts::net {
namespace {

std::uint64_t rng_state = [] {
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    return static_cast<std::uint64_t>(now) | 1u;
}();

// Xorshift64* — простой локальный PRNG для джиттера (без внешних зависимостей).
double unit_random() noexcept {
    rng_state ^= rng_state >> 12u;
    rng_state ^= rng_state << 25u;
    rng_state ^= rng_state >> 27u;
    const std::uint64_t r = rng_state * 0x2545F4914F6CDD1DULL;
    return static_cast<double>(r >> 11u) * (1.0 / 9007199254740992.0);
}

std::uint32_t jittered_delay(std::uint32_t base_ms, double jitter) noexcept {
    if (base_ms == 0) return 0;
    jitter = std::clamp(jitter, 0.0, 0.5);
    const double f = (1.0 - jitter) + 2.0 * jitter * unit_random();
    std::uint32_t d =
        static_cast<std::uint32_t>(static_cast<double>(base_ms) * f);
    return d == 0 ? 1u : d;
}

} // namespace

Scheduler::Id Scheduler::schedule_in(std::chrono::milliseconds delay, Callback fn) {
    const Id id = next_id_++;
    const auto when = scheduler_now() + delay;
    heap_.push(Job{when, id, std::move(fn), 0, 0.0, false});
    return id;
}

Scheduler::Id Scheduler::schedule_every(std::uint32_t base_ms, double jitter_fraction, Callback fn) {
    const Id id = next_id_++;
    const std::uint32_t delay = jittered_delay(base_ms, jitter_fraction);
    const auto when = scheduler_now() + std::chrono::milliseconds(delay);
    // base_ms==0 → не периодический (одноразовый почти сразу).
    heap_.push(Job{when, id, std::move(fn), base_ms, jitter_fraction, base_ms != 0});
    return id;
}

void Scheduler::tick(TimePoint now) {
    while (!heap_.empty() && heap_.top().when <= now) {
        Job job = heap_.top();
        heap_.pop();
        if (job.fn) job.fn();
        if (job.periodic) {
            job.id = next_id_++;
            job.when =
                now + std::chrono::milliseconds(jittered_delay(job.base_ms, job.jitter));
            heap_.push(std::move(job));
        }
    }
}

} // namespace srts::net