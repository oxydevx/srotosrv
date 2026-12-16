#include "srts/net/event_loop.h"

#include <array>
#include <cerrno>

#ifdef __linux__
#include <fcntl.h>
#include <sys/epoll.h>
#include <unistd.h>
#endif

namespace srts::net {
namespace {

#ifdef __linux__
constexpr int kMaxEvents = 64;

std::uint32_t to_epoll(EventMask mask) noexcept {
    std::uint32_t e = EPOLLERR | EPOLLHUP; // ошибки наблюдаем всегда
    if (has_flag(mask, EventMask::Read)) e |= EPOLLIN;
    if (has_flag(mask, EventMask::Write)) e |= EPOLLOUT;
    return e;
}

EventMask from_epoll(std::uint32_t e) noexcept {
    EventMask m = EventMask::None;
    if ((e & EPOLLIN) != 0) m = m | EventMask::Read;
    if ((e & EPOLLOUT) != 0) m = m | EventMask::Write;
    if ((e & (EPOLLERR | EPOLLHUP)) != 0) m = m | EventMask::Error;
    return m;
}
#endif

} // namespace

std::string_view loop_error_name(LoopError e) noexcept {
    switch (e) {
        case LoopError::Init: return "LoopInit";
        case LoopError::Io: return "LoopIo";
        case LoopError::Stopped: return "LoopStopped";
    }
    return "?";
}

#ifdef __linux__

EventLoop::~EventLoop() {
    if (wake_read_ >= 0) ::close(wake_read_);
    if (wake_write_ >= 0) ::close(wake_write_);
    if (epfd_ >= 0) ::close(epfd_);
}

Result<void, LoopError> EventLoop::init() noexcept {
    if (epfd_ >= 0) return LoopError::Init;

    epfd_ = ::epoll_create1(EPOLL_CLOEXEC);
    if (epfd_ < 0) return LoopError::Init;

    int fds[2] = {-1, -1};
    if (::pipe(fds) != 0) {
        ::close(epfd_);
        epfd_ = -1;
        return LoopError::Init;
    }
    wake_read_ = fds[0];
    wake_write_ = fds[1];

    const int flags = ::fcntl(wake_read_, F_GETFL);
    (void)::fcntl(wake_read_, F_SETFL, (flags < 0 ? 0 : flags) | O_NONBLOCK);

    epoll_event ev{};
    ev.events = EPOLLIN;
    ev.data.fd = wake_read_;
    if (::epoll_ctl(epfd_, EPOLL_CTL_ADD, wake_read_, &ev) != 0) {
        ::close(wake_read_);
        ::close(wake_write_);
        ::close(epfd_);
        wake_read_ = wake_write_ = -1;
        epfd_ = -1;
        return LoopError::Init;
    }
    watches_.emplace(wake_read_, Watch{EventMask::Read, {}});
    return {};
}

bool EventLoop::add_io(int fd, EventMask mask, Callback cb) noexcept {
    if (epfd_ < 0 || fd < 0) return false;
    if (watches_.count(fd) != 0) return false;

    epoll_event ev{};
    ev.events = to_epoll(mask);
    ev.data.fd = fd;
    if (::epoll_ctl(epfd_, EPOLL_CTL_ADD, fd, &ev) != 0) return false;
    watches_.emplace(fd, Watch{mask, std::move(cb)});
    return true;
}

void EventLoop::modify_io(int fd, EventMask mask) noexcept {
    if (epfd_ < 0 || fd < 0) return;
    const auto it = watches_.find(fd);
    if (it == watches_.end()) return;
    it->second.mask_ = mask;
    epoll_event ev{};
    ev.events = to_epoll(mask);
    ev.data.fd = fd;
    (void)::epoll_ctl(epfd_, EPOLL_CTL_MOD, fd, &ev);
}

bool EventLoop::remove_io(int fd) noexcept {
    if (epfd_ < 0 || fd < 0) return false;
    if (watches_.erase(fd) == 0) return false;
    (void)::epoll_ctl(epfd_, EPOLL_CTL_DEL, fd, nullptr);
    return true;
}

Result<int, LoopError> EventLoop::poll(int timeout_ms) noexcept {
    if (epfd_ < 0) return LoopError::Init;

    std::array<epoll_event, kMaxEvents> evs{};
    int n = 0;
    do {
        n = ::epoll_wait(epfd_, evs.data(), kMaxEvents, timeout_ms);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return LoopError::Io;

    int handled = 0;
    for (int i = 0; i < n; ++i) {
        const int fd = evs[i].data.fd;
        if (fd == wake_read_) {
            std::array<char, 64> junk{};
            while (::read(wake_read_, junk.data(), junk.size()) > 0) {}
            continue;
        }
        const auto it = watches_.find(fd);
        if (it == watches_.end()) continue; // удалён до диспетчеризации
        if (it->second.cb_) it->second.cb_(from_epoll(evs[i].events));
        ++handled;
    }
    return Result<int, LoopError>(handled);
}

Result<void, LoopError> EventLoop::run(Scheduler& sched) noexcept {
    if (epfd_ < 0) return LoopError::Init;

    running_ = true;
    while (running_) {
        const auto dl = sched.next_deadline();
        int timeout = 1000; // потолок, чтобы run() был отзывчив к stop()
        if (dl) {
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                *dl - std::chrono::steady_clock::now())
                                .count();
            if (ms <= 0) {
                timeout = 0;
            } else if (ms > 1000) {
                timeout = 1000;
            } else {
                timeout = static_cast<int>(ms);
            }
        }

        auto pres = poll(timeout);
        if (!pres) return pres.error();
        sched.tick(std::chrono::steady_clock::now());
    }
    return LoopError::Stopped;
}

void EventLoop::stop() noexcept {
    running_ = false;
    if (wake_write_ >= 0) {
        (void)::write(wake_write_, "S", 1); // разбудить epoll_wait
    }
}

#else // !__linux__

EventLoop::~EventLoop() = default;

Result<void, LoopError> EventLoop::init() noexcept { return LoopError::Init; }

bool EventLoop::add_io(int, EventMask, Callback) noexcept { return false; }
void EventLoop::modify_io(int, EventMask) noexcept {}
bool EventLoop::remove_io(int) noexcept { return false; }

Result<int, LoopError> EventLoop::poll(int) noexcept { return LoopError::Io; }
Result<void, LoopError> EventLoop::run(Scheduler&) noexcept {
    return LoopError::Init;
}
void EventLoop::stop() noexcept {}

#endif // __linux__

} // namespace srts::net