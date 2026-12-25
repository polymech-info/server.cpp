#pragma once

// A value or the reason there is none. Success and failure cannot both be
// set, which the older `bool` + `err` + out-parameter shape allowed.
//
// The baseline is C++20, so this is a small stand-in for `std::expected`.
// Exported entry points that keep the older shape convert with `settle`.

#include <string>
#include <utility>
#include <variant>

namespace pm::node {

/// Why an operation produced no value. The message is what the owner reads;
/// it never holds a token, a pair link, or file bytes.
struct Error {
    std::string message;
    std::string code{};
    std::string consent_id{};
};

[[nodiscard]] inline Error fail(std::string message, std::string code = {}, std::string consent_id = {})
{
    return Error{std::move(message), std::move(code), std::move(consent_id)};
}

template <class T>
class [[nodiscard]] Result {
public:
    Result(T value) : state_(std::in_place_index<0>, std::move(value)) {}
    Result(Error error) : state_(std::in_place_index<1>, std::move(error)) {}

    explicit operator bool() const noexcept { return state_.index() == 0; }

    [[nodiscard]] T& operator*() & { return std::get<0>(state_); }
    [[nodiscard]] const T& operator*() const& { return std::get<0>(state_); }
    [[nodiscard]] T&& operator*() && { return std::get<0>(std::move(state_)); }
    [[nodiscard]] T* operator->() { return &std::get<0>(state_); }
    [[nodiscard]] const T* operator->() const { return &std::get<0>(state_); }

    /// Only after the result tested false.
    [[nodiscard]] const Error& error() const { return std::get<1>(state_); }

private:
    std::variant<T, Error> state_;
};

template <>
class [[nodiscard]] Result<void> {
public:
    Result() = default;
    Result(Error error) : failed_(true), error_(std::move(error)) {}

    explicit operator bool() const noexcept { return !failed_; }

    /// Only after the result tested false.
    [[nodiscard]] const Error& error() const { return error_; }

private:
    bool failed_ = false;
    Error error_;
};

/// The older shape for a refusal: writes @p err and returns false.
inline bool settle(const Error& error, std::string& err)
{
    err = error.message;
    return false;
}

/// The older shape, for an exported entry point: false and @p err on failure.
inline bool settle(const Result<void>& result, std::string& err)
{
    if (result)
        return true;
    err = result.error().message;
    return false;
}

/// The older shape with an out value. @p out is written only on success.
template <class T>
bool settle(Result<T>&& result, T& out, std::string& err)
{
    if (!result) {
        err = result.error().message;
        return false;
    }
    out = *std::move(result);
    return true;
}

} // namespace pm::node
