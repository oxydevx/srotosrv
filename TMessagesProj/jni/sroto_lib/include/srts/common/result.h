#pragma once

#include <optional>
#include <type_traits>
#include <variant>

namespace srts {

// Первичный шаблон (объявлен раньше частичной специализации Result<void,E>).
template <class T, class E>
class Result;

// ---------------------------------------------------------------------------
// Result<T, E>: T | E, без исключений.
// Сконструирован из T (value) или из E (error). Вызов value() на error-состоянии
// и error() на value-состоянии — UB; проверяй has_value()/operator bool.
// ---------------------------------------------------------------------------
template <class T, class E>
class Result {
    static_assert(!std::is_same_v<T, E>, "T and E must differ");

public:
    Result(T value) : st_(std::move(value)) {}
    Result(E error) : st_(std::move(error)) {}

    Result(const Result&) = default;
    Result(Result&&) noexcept = default;
    Result& operator=(const Result&) = default;
    Result& operator=(Result&&) noexcept = default;

    [[nodiscard]] bool has_value() const noexcept { return std::holds_alternative<T>(st_); }
    [[nodiscard]] bool has_error() const noexcept { return !has_value(); }
    [[nodiscard]] explicit operator bool() const noexcept { return has_value(); }

    [[nodiscard]] T& value() & { return std::get<T>(st_); }
    [[nodiscard]] const T& value() const& { return std::get<T>(st_); }
    [[nodiscard]] T&& value() && { return std::get<T>(std::move(st_)); }

    // Доступ к значению. Вызов на error-состоянии — UB (как value()).
    [[nodiscard]] T& operator*() & { return std::get<T>(st_); }
    [[nodiscard]] const T& operator*() const& { return std::get<T>(st_); }
    [[nodiscard]] T* operator->() & { return &std::get<T>(st_); }
    [[nodiscard]] const T* operator->() const& { return &std::get<T>(st_); }

    [[nodiscard]] E& error() & { return std::get<E>(st_); }
    [[nodiscard]] const E& error() const& { return std::get<E>(st_); }

private:
    std::variant<T, E> st_;
};

// ---------------------------------------------------------------------------
// Result<void, E>
// ---------------------------------------------------------------------------
template <class E>
class Result<void, E> {
public:
    Result() = default;
    Result(E error) : err_(error) {}

    [[nodiscard]] bool has_value() const noexcept { return !err_.has_value(); }
    [[nodiscard]] bool has_error() const noexcept { return err_.has_value(); }
    [[nodiscard]] explicit operator bool() const noexcept { return has_value(); }

    [[nodiscard]] E& error() & { return *err_; }
    [[nodiscard]] const E& error() const& { return *err_; }

private:
    std::optional<E> err_;
};

} // namespace srts