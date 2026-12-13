/**
 * @file Mailer.h
 * @brief SMTP submission plugin for Drogon.
 */

#pragma once

#include <drogon/plugins/Plugin.h>
#include <drogon/utils/coroutine.h>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace mailer
{
enum class Format
{
    text,
    html
};

struct Message
{
    std::string to;
    std::string subject;
    std::string body;
    Format format{Format::text};
};

enum class Status
{
    accepted,
    invalidMessage,
    overloaded,
    stopped,
    timeout,
    tlsError,
    authenticationFailed,
    temporaryFailure,
    permanentFailure,
    transportError,
    internalError
};

struct Result
{
    Status status{Status::internalError};
    long smtpCode{};
    std::string messageId{};

    /// True once the SMTP server accepts the message after DATA.
    [[nodiscard]] bool accepted() const noexcept
    {
        return status == Status::accepted;
    }
};

/**
 * @brief Sends UTF-8 mail over STARTTLS or implicit TLS.
 *
 * Register "mailer::Mailer" in the plugins array of config.json.
 * @code
 * auto *mail = drogon::app().getPlugin<mailer::Mailer>();
 * mailer::Message msg{"user@example.org", "Hello", "Test message"};
 * auto result = co_await mail->send(std::move(msg));
 * @endcode
 */
class Mailer final : public drogon::Plugin<Mailer>
{
  public:
    using Completion = std::function<void(Result)>;

    Mailer() = default;
    ~Mailer() override;

    void initAndStart(const Json::Value &config) override;
    void shutdown() override;

    /// Post the result to the calling Drogon event loop.
    void send(Message message, Completion callback) const;

    /// Resume the calling coroutine on its original event loop.
    [[nodiscard]] drogon::Task<Result> send(Message message) const;

  private:
    struct State;
    std::shared_ptr<State> currentState() const;

    mutable std::mutex stateMutex_;
    std::shared_ptr<State> state_;
};
}  // namespace mailer
