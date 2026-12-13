/**
 * @file Mailer.cc
 */

#include "Mailer.h"

#include <drogon/HttpAppFramework.h>
#include <drogon/utils/Utilities.h>
#include <trantor/net/EventLoopThread.h>
#include <trantor/net/Resolver.h>
#include <trantor/net/TcpClient.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <mutex>
#include <ranges>
#include <stdexcept>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace mailer;

namespace mailer::detail
{

struct Settings
{
    std::string host;
    std::uint16_t port{};
    bool implicitTls{};
    std::string from;
    std::string username;
    std::string password;
    std::string caFile;
    std::size_t concurrency;
    std::size_t capacity;
    std::size_t maxBodyBytes;
    std::chrono::milliseconds timeout;
};

using View = std::string_view;
constexpr std::size_t maxSubjectBytes = 512;
constexpr std::size_t encodedLineLength = 76;
constexpr std::size_t subjectChunk = 42;

bool alphaNumeric(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

bool domain(View name)
{
    if (name.empty() || name.size() > 253 || name.back() == '.')
    {
        return false;
    }
    return std::ranges::all_of(name | std::views::split('.'), [](auto label) {
        return !label.empty() && label.size() <= 63 && label.front() != '-' &&
               label.back() != '-' && std::ranges::all_of(label, [](char c) {
                   return alphaNumeric(c) || c == '-';
               });
    });
}

bool mailbox(View address)
{
    const auto at = address.find('@');
    if (address.size() > 254 || at == 0 || at > 64)
    {
        return false;
    }
    const auto local = address.substr(0, at);
    return local.front() != '.' && local.back() != '.' &&
           local.find("..") == View::npos &&
           std::ranges::all_of(local,
                               [](char c) {
                                   return alphaNumeric(c) ||
                                          View{"!#$%&'*+-/=?^_`{|}~."}.find(
                                              c) != View::npos;
                               }) &&
           domain(address.substr(at + 1));
}

bool controls(View text)
{
    return std::ranges::any_of(text, [](unsigned char c) {
        return c < 32 || c == 127;
    });
}

// Reject overlong sequences, UTF-16 surrogates and points above U+10FFFF.
bool utf8(View text)
{
    while (!text.empty())
    {
        const auto first = static_cast<unsigned char>(text.front());
        text.remove_prefix(1);
        if (first < 0x80)
        {
            continue;
        }
        if (first < 0xc2 || first > 0xf4)
        {
            return false;
        }
        const std::size_t count = first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3;
        if (text.size() < count)
        {
            return false;
        }
        const auto second = static_cast<unsigned char>(text.front());
        if ((first == 0xe0 && second < 0xa0) ||
            (first == 0xed && second >= 0xa0) ||
            (first == 0xf0 && second < 0x90) ||
            (first == 0xf4 && second >= 0x90))
        {
            return false;
        }
        if (!std::ranges::all_of(text.substr(0, count), [](unsigned char c) {
                return (c & 0xc0) == 0x80;
            }))
        {
            return false;
        }
        text.remove_prefix(count);
    }
    return true;
}

std::string encodeSubject(View text)
{
    std::string out;
    while (!text.empty())
    {
        auto n = std::min(subjectChunk, text.size());
        while (n < text.size() && (text[n] & 0xc0) == 0x80)
        {
            --n;
        }
        if (!out.empty())
        {
            out += "\r\n ";
        }
        out += "=?UTF-8?B?" + drogon::utils::base64Encode(text.substr(0, n)) +
               "?=";
        text.remove_prefix(n);
    }
    return out;
}

std::string canonicalBody(View body)
{
    std::string result;
    result.reserve(body.size());
    char previous{};
    for (char c : body)
    {
        if (c == '\r' || c == '\n')
        {
            if (c != '\n' || previous != '\r')
            {
                result += "\r\n";
            }
        }
        else
        {
            result += c;
        }
        previous = c;
    }
    return result;
}

Settings parseSettings(const Json::Value &config)
{
    if (!config.isObject())
    {
        throw std::invalid_argument("Mailer needs a JSON object");
    }
    constexpr std::array<View, 13> keys{"username",
                                        "password",
                                        "host",
                                        "port",
                                        "security",
                                        "from",
                                        "usernameEnv",
                                        "passwordEnv",
                                        "caFile",
                                        "concurrency",
                                        "capacity",
                                        "maxBodyBytes",
                                        "timeoutMs"};
    for (const auto &name : config.getMemberNames())
    {
        if (std::ranges::find(keys, name) == keys.end())
        {
            throw std::invalid_argument("Unknown Mailer setting");
        }
    }
    auto field = [&](const char *key) {
        if (!config[key].isString() || config[key].asString().empty() ||
            controls(config[key].asString()))
        {
            throw std::invalid_argument(std::string("Invalid Mailer setting ") +
                                        key);
        }
        return config[key].asString();
    };
    auto number = [&](const char *key, unsigned fallback, unsigned limit) {
        if (!config.isMember(key))
        {
            return fallback;
        }
        const auto &v = config[key];
        if ((v.type() != Json::intValue && v.type() != Json::uintValue) ||
            !v.isUInt() || !v.asUInt() || v.asUInt() > limit)
        {
            throw std::invalid_argument(std::string("Invalid Mailer setting ") +
                                        key);
        }
        return v.asUInt();
    };
    auto credential = [&](const char *key) {
        auto name = field(key);
        if (!std::ranges::all_of(name, [](char c) {
                return alphaNumeric(c) || c == '_';
            }))
        {
            throw std::invalid_argument(
                "Invalid SMTP environment variable name");
        }
        const auto *value = std::getenv(name.c_str());
        if (!value || !*value || controls(value))
        {
            throw std::invalid_argument(
                std::string("Missing or invalid credential for ") + key);
        }
        return std::string(value);
    };

    Settings s{};
    auto host = field("host");
    if (!domain(host))
    {
        throw std::invalid_argument("Invalid SMTP host");
    }
    const auto security = field("security");
    if (security != "starttls" && security != "smtps")
    {
        throw std::invalid_argument("Expected starttls or smtps");
    }
    const bool implicit = security == "smtps";
    const auto port = number("port", implicit ? 465 : 587, 65535);
    s.host = std::move(host);
    s.port = static_cast<std::uint16_t>(port);
    s.implicitTls = implicit;
    s.from = field("from");
    if (!mailbox(s.from))
    {
        throw std::invalid_argument("Invalid sender address");
    }
    if (config.isMember("caFile"))
    {
        s.caFile = field("caFile");
    }
    s.concurrency = number("concurrency", 4, 32);
    s.capacity = number("capacity", 128, 4096);
    if (s.concurrency > s.capacity)
    {
        throw std::invalid_argument("capacity must cover concurrency");
    }
    s.maxBodyBytes = number("maxBodyBytes", 64 * 1024, 1024 * 1024);
    s.timeout = std::chrono::milliseconds(number("timeoutMs", 15000, 120000));
    if (config.isMember("username") || config.isMember("password"))
    {
        if (config.isMember("usernameEnv") || config.isMember("passwordEnv"))
        {
            throw std::invalid_argument(
                "Do not mix SMTP credentials and environment keys");
        }
        s.username = field("username");
        s.password = field("password");
    }
    else
    {
        s.username = credential("usernameEnv");
        s.password = credential("passwordEnv");
    }
    return s;
}

bool validMessage(const Message &m, std::size_t limit)
{
    return mailbox(m.to) && !m.subject.empty() &&
           m.subject.size() <= maxSubjectBytes && !controls(m.subject) &&
           utf8(m.subject) && !m.body.empty() && m.body.size() <= limit &&
           m.body.find('\0') == View::npos && utf8(m.body) &&
           (m.format == Format::text || m.format == Format::html);
}

std::string render(const Message &m, View from, View messageId)
{
    std::string data = "Date: " + drogon::utils::getHttpFullDateStr() + "\r\n";
    data += "Message-ID: <";
    data += messageId;
    data += ">\r\nFrom: <";
    data += from;
    data += ">\r\nTo: <" + m.to + ">\r\nSubject: " + encodeSubject(m.subject);
    data += "\r\nMIME-Version: 1.0\r\nContent-Type: ";
    data += m.format == Format::html ? "text/html" : "text/plain";
    data += "; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n";
    const auto encoded = drogon::utils::base64Encode(canonicalBody(m.body));
    for (View rest = encoded; !rest.empty();)
    {
        auto line = rest.substr(0, encodedLineLength);
        data += line;
        data += "\r\n";
        rest.remove_prefix(line.size());
    }
    return data;
}

// Each session belongs to one Trantor loop. The dispatcher owns it until
// cleanup.
class SmtpSession final : public std::enable_shared_from_this<SmtpSession>
{
  public:
    using Clock = std::chrono::steady_clock;
    SmtpSession(trantor::EventLoop &loop,
                const Settings &settings,
                Message message,
                std::string id,
                Mailer::Completion done);
    void arm(Clock::time_point deadline);
    void connect(std::vector<trantor::InetAddress> addresses);
    void finish(Status status);
    void close();

  private:
    enum class Phase
    {
        greeting,
        hello,
        startTls,
        handshake,
        secureHello,
        plainChallenge,
        loginUser,
        loginPassword,
        authenticated,
        sender,
        recipient,
        data,
        receipt
    };
    void tryNextAddress();
    void receive(const trantor::TcpConnectionPtr &conn,
                 trantor::MsgBuffer &buffer);
    void reply(const trantor::TcpConnectionPtr &conn, int code);
    void capability(std::string_view text);
    void hello(const trantor::TcpConnectionPtr &conn);
    void upgrade(const trantor::TcpConnectionPtr &conn);
    void command(const trantor::TcpConnectionPtr &conn,
                 Phase next,
                 std::string line);
    trantor::TLSPolicyPtr policy() const;

    trantor::EventLoop &loop_;
    const Settings &settings_;
    Message message_;
    std::string id_;
    Mailer::Completion done_;
    std::vector<trantor::InetAddress> addresses_;
    std::size_t nextAddress_{};
    std::shared_ptr<trantor::TcpClient> client_;
    trantor::TimerId timer_{trantor::InvalidTimerId};
    Phase phase_{Phase::greeting};
    int lastCode_{};
    int multilineCode_{};
    std::size_t replyBytes_{};
    bool tlsReady_{};
    bool startTls_{};
    bool plain_{};
    bool login_{};
};

constexpr std::size_t maxLine = 512;
constexpr std::size_t maxReply = 32 * 1024;

std::string_view word(std::string_view &text)
{
    auto first = text.find_first_not_of(" \t=");
    if (first == std::string_view::npos)
    {
        text = {};
        return {};
    }
    text.remove_prefix(first);
    auto token = text.substr(0, text.find_first_of(" \t="));
    text.remove_prefix(token.size());
    return token;
}

int parseCode(std::string_view line)
{
    if (line.size() < 3 ||
        (line.size() > 3 && line[3] != '-' && line[3] != ' '))
    {
        return 0;
    }
    int code{};
    const auto *end = line.data() + 3;
    auto parsed = std::from_chars(line.data(), end, code);
    if (parsed.ec != std::errc{} || parsed.ptr != end || code < 200 ||
        code >= 600)
    {
        return 0;
    }
    return code;
}

SmtpSession::SmtpSession(trantor::EventLoop &loop,
                         const Settings &settings,
                         Message message,
                         std::string id,
                         Mailer::Completion done)
    : loop_(loop),
      settings_(settings),
      message_(std::move(message)),
      id_(std::move(id)),
      done_(std::move(done))
{
}

void SmtpSession::arm(Clock::time_point deadline)
{
    timer_ = loop_.runAfter(deadline - Clock::now(), [weak = weak_from_this()] {
        if (auto self = weak.lock())
        {
            self->finish(Status::timeout);
        }
    });
}

trantor::TLSPolicyPtr SmtpSession::policy() const
{
    auto tls = trantor::TLSPolicy::defaultClientPolicy(settings_.host);
    tls->setValidate(true).setAllowBrokenChain(false).setUseOldTLS(false);
    if (!settings_.caFile.empty())
    {
        tls->setCaPath(settings_.caFile);
    }
    return tls;
}

void SmtpSession::connect(std::vector<trantor::InetAddress> addresses)
{
    if (!done_ || client_)
    {
        return;
    }
    std::erase_if(addresses, [](const auto &ip) {
        return ip.isUnspecified() || ip.toIp() == "0.0.0.0" ||
               ip.toIp() == "::";
    });
    addresses_ = std::move(addresses);
    tryNextAddress();
}

void SmtpSession::tryNextAddress()
{
    if (!done_)
    {
        return;
    }
    if (nextAddress_ == addresses_.size())
    {
        return finish(Status::transportError);
    }
    const auto &address = addresses_[nextAddress_++];
    auto target =
        trantor::InetAddress(address.toIp(), settings_.port, address.isIpV6());
    client_ = std::make_shared<trantor::TcpClient>(&loop_, target, "Mailer");
    const auto weak = weak_from_this();
    client_->setConnectionErrorCallback([weak] {
        // Only a failed TCP connect can try another address. Never replay a
        // message.
        if (auto self = weak.lock())
        {
            self->loop_.queueInLoop([weak] {
                if (auto session = weak.lock())
                {
                    session->tryNextAddress();
                }
            });
        }
    });
    client_->setSSLErrorCallback([weak](trantor::SSLError) {
        if (auto self = weak.lock())
        {
            self->finish(Status::tlsError);
        }
    });
    client_->setConnectionCallback(
        [weak](const trantor::TcpConnectionPtr &conn) {
            auto self = weak.lock();
            if (!self || !self->done_)
            {
                return;
            }
            if (!conn->connected())
            {
                return self->finish(Status::transportError);
            }
            if (self->settings_.implicitTls)
            {
                if (!conn->isSSLConnection())
                {
                    return self->finish(Status::tlsError);
                }
                self->tlsReady_ = true;
            }
        });
    client_->setMessageCallback([weak](const trantor::TcpConnectionPtr &conn,
                                       trantor::MsgBuffer *input) {
        auto self = weak.lock();
        if (!self || !self->done_)
        {
            input->retrieveAll();
            return;
        }
        try
        {
            self->receive(conn, *input);
        }
        catch (const std::exception &)
        {
            self->finish(Status::internalError);
        }
    });
    if (settings_.implicitTls)
    {
        try
        {
            client_->enableSSL(policy());
        }
        catch (const std::exception &)
        {
            return finish(Status::tlsError);
        }
    }
    client_->connect();
}

void SmtpSession::finish(Status status)
{
    auto notify = std::exchange(done_, {});
    if (!notify)
    {
        return;
    }
    loop_.invalidateTimer(timer_);
    notify({status, lastCode_, std::move(id_)});
}

void SmtpSession::close()
{
    if (!client_)
    {
        return;
    }
    client_->stop();
    if (auto conn = client_->connection())
    {
        conn->forceClose();
    }
    client_.reset();
}

void SmtpSession::receive(const trantor::TcpConnectionPtr &conn,
                          trantor::MsgBuffer &input)
{
    // Trantor retains an incomplete line across read callbacks.
    while (const auto *end = input.findCRLF())
    {
        const std::string_view line(input.peek(),
                                    static_cast<std::size_t>(end -
                                                             input.peek()));
        replyBytes_ += line.size() + 2;
        const int code = parseCode(line);
        if (!code || line.size() + 2 > maxLine || replyBytes_ > maxReply ||
            line.find_first_of("\r\n") != std::string_view::npos ||
            line.find('\0') != std::string_view::npos ||
            (multilineCode_ && code != multilineCode_))
        {
            return finish(Status::transportError);
        }

        if ((phase_ == Phase::hello || phase_ == Phase::secureHello) &&
            code == 250 && line.size() > 4)
        {
            capability(line.substr(4));
        }

        const bool more = line.size() > 3 && line[3] == '-';
        input.retrieveUntil(end + 2);
        if (more)
        {
            multilineCode_ = code;
            continue;
        }

        multilineCode_ = 0;
        replyBytes_ = 0;
        lastCode_ = code;
        // We never pipeline. Never interpret extra plaintext as a response
        // after STARTTLS.
        if (input.readableBytes() != 0)
        {
            return finish(Status::transportError);
        }
        return reply(conn, code);
    }
    if (input.readableBytes() >= maxLine)
    {
        finish(Status::transportError);
    }
}

void SmtpSession::capability(std::string_view text)
{
    std::string upper(text);
    std::ranges::transform(upper, upper.begin(), [](char c) {
        return c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c;
    });
    std::string_view rest(upper);
    auto key = word(rest);
    if (key == "STARTTLS")
    {
        startTls_ = true;
    }
    if (key != "AUTH")
    {
        return;
    }
    while (!rest.empty())
    {
        auto scheme = word(rest);
        if (scheme == "PLAIN")
        {
            plain_ = true;
        }
        if (scheme == "LOGIN")
        {
            login_ = true;
        }
    }
}

void SmtpSession::command(const trantor::TcpConnectionPtr &conn,
                          Phase next,
                          std::string line)
{
    phase_ = next;
    line += "\r\n";
    conn->send(std::move(line));
}

void SmtpSession::hello(const trantor::TcpConnectionPtr &conn)
{
    startTls_ = plain_ = login_ = false;
    const auto &local = conn->localAddr();
    auto literal = (local.isIpV6() ? "[IPv6:" : "[") + local.toIp() + "]";
    command(conn,
            tlsReady_ ? Phase::secureHello : Phase::hello,
            "EHLO " + literal);
}

void SmtpSession::upgrade(const trantor::TcpConnectionPtr &conn)
{
    phase_ = Phase::handshake;
    try
    {
        conn->startEncryption(policy(),
                              false,
                              [weak = weak_from_this()](
                                  const trantor::TcpConnectionPtr &secure) {
                                  auto self = weak.lock();
                                  if (!self || !self->done_)
                                  {
                                      return;
                                  }
                                  if (!secure->isSSLConnection() ||
                                      self->phase_ != Phase::handshake)
                                  {
                                      return self->finish(Status::tlsError);
                                  }
                                  self->tlsReady_ = true;
                                  self->hello(secure);
                              });
    }
    catch (const std::exception &)
    {
        finish(Status::tlsError);
    }
}

void SmtpSession::reply(const trantor::TcpConnectionPtr &conn, int code)
{
    using drogon::utils::base64Encode;
    if (code >= 400 && code < 500)
    {
        return finish(Status::temporaryFailure);
    }
    if (code >= 500)
    {
        if (phase_ == Phase::startTls)
        {
            return finish(Status::tlsError);
        }
        if (phase_ == Phase::plainChallenge || phase_ == Phase::loginUser ||
            phase_ == Phase::loginPassword || phase_ == Phase::authenticated ||
            code == 530 || code == 535)
        {
            return finish(Status::authenticationFailed);
        }
        return finish(Status::permanentFailure);
    }

    switch (phase_)
    {
        case Phase::greeting:
            if (code == 220)
            {
                return hello(conn);
            }
            break;
        case Phase::hello:
            if (code != 250 || !startTls_)
            {
                return finish(Status::tlsError);
            }
            return command(conn, Phase::startTls, "STARTTLS");
        case Phase::startTls:
            if (code != 220)
            {
                return finish(Status::tlsError);
            }
            return upgrade(conn);
        case Phase::handshake:
            return finish(Status::tlsError);
        case Phase::secureHello:
            if (!tlsReady_ || !conn->isSSLConnection())
            {
                return finish(Status::tlsError);
            }
            if (code != 250)
            {
                break;
            }
            if (plain_)
            {
                return command(conn, Phase::plainChallenge, "AUTH PLAIN");
            }
            if (login_)
            {
                return command(conn, Phase::loginUser, "AUTH LOGIN");
            }
            return finish(Status::authenticationFailed);
        case Phase::plainChallenge:
            if (code == 334)
            {
                return command(conn,
                               Phase::authenticated,
                               base64Encode('\0' + settings_.username + '\0' +
                                            settings_.password));
            }
            break;
        case Phase::loginUser:
            if (code == 334)
            {
                return command(conn,
                               Phase::loginPassword,
                               base64Encode(settings_.username));
            }
            break;
        case Phase::loginPassword:
            if (code == 334)
            {
                return command(conn,
                               Phase::authenticated,
                               base64Encode(settings_.password));
            }
            break;
        case Phase::authenticated:
            if (code == 235)
            {
                return command(conn,
                               Phase::sender,
                               "MAIL FROM:<" + settings_.from + ">");
            }
            break;
        case Phase::sender:
            if (code == 250)
            {
                return command(conn,
                               Phase::recipient,
                               "RCPT TO:<" + message_.to + ">");
            }
            break;
        case Phase::recipient:
            if (code == 250 || code == 251 || code == 252)
            {
                return command(conn, Phase::data, "DATA");
            }
            break;
        case Phase::data:
            if (code == 354)
            {
                // render() ends in CRLF. MIME Base64 lines cannot start with a
                // dot.
                auto payload = render(message_, settings_.from, id_);
                message_ = {};
                payload += ".\r\n";
                phase_ = Phase::receipt;
                return conn->send(std::move(payload));
            }
            break;
        case Phase::receipt:
            if (code == 250)
            {
                // QUIT is best effort. A closing peer cannot revoke its
                // acceptance.
                finish(Status::accepted);
                return conn->send("QUIT\r\n");
            }
            break;
    }
    finish(Status::transportError);
}

}  // namespace mailer::detail

using namespace mailer::detail;

struct Mailer::State final : std::enable_shared_from_this<State>
{
    using Clock = SmtpSession::Clock;

    struct Job
    {
        Message message;
        Mailer::Completion complete;
        Clock::time_point deadline;
        std::string id;
    };

    explicit State(Settings config)
        : settings(std::move(config)),
          loop(*worker.getLoop()),
          resolver(drogon::app().getResolver())
    {
        if (!drogon::app().supportSSL())
        {
            throw std::runtime_error("Mailer requires TLS support in Drogon");
        }
        worker.run();
    }

    const Settings settings;
    trantor::EventLoopThread worker{"smtp"};
    trantor::EventLoop &loop;
    const std::shared_ptr<trantor::Resolver> resolver;

    // Admission and DNS callbacks can originate outside the SMTP loop.
    std::mutex mutex;
    bool stopped{};
    std::size_t outstanding{};
    std::deque<Job> pending;

    // Only the SMTP loop accesses these.
    std::uint64_t sequence{};
    std::unordered_map<std::uint64_t, std::shared_ptr<SmtpSession>> active;

    void submit(Message message, Mailer::Completion complete)
    {
        if (!validMessage(message, settings.maxBodyBytes))
        {
            complete({Status::invalidMessage});
            return;
        }
        auto id = drogon::utils::getUuid() +
                  settings.from.substr(settings.from.find('@'));
        std::unique_lock lock(mutex);
        if (stopped || outstanding >= settings.capacity)
        {
            const auto reason = stopped ? Status::stopped : Status::overloaded;
            lock.unlock();
            complete({reason});
            return;
        }
        pending.push_back({std::move(message),
                           std::move(complete),
                           Clock::now() + settings.timeout,
                           std::move(id)});
        ++outstanding;
        if (pending.size() == 1)
        {
            loop.queueInLoop([self = shared_from_this()] { self->pump(); });
        }
    }

    void pump()
    {
        while (active.size() < settings.concurrency)
        {
            std::unique_lock lock(mutex);
            if (stopped || pending.empty())
            {
                return;
            }
            auto job = std::move(pending.front());
            pending.pop_front();
            if (Clock::now() >= job.deadline)
            {
                --outstanding;
                lock.unlock();
                job.complete({Status::timeout, 0, std::move(job.id)});
                continue;
            }
            lock.unlock();
            start(std::move(job));
        }
    }

    void start(Job job)
    {
        const auto key = ++sequence;
        auto done = [this, key, complete = std::move(job.complete)](
                        Result result) mutable {
            // Let Trantor unwind its socket callbacks before destroying the
            // client.
            loop.queueInLoop([self = shared_from_this(),
                              key,
                              complete = std::move(complete),
                              result = std::move(result)]() mutable {
                auto entry = self->active.extract(key);
                entry.mapped()->close();
                {
                    std::lock_guard lock(self->mutex);
                    --self->outstanding;
                }
                complete(std::move(result));
                self->pump();
            });
        };
        auto session = std::make_shared<SmtpSession>(loop,
                                                     settings,
                                                     std::move(job.message),
                                                     std::move(job.id),
                                                     std::move(done));
        active.emplace(key, session);
        session->arm(job.deadline);
        try
        {
            resolver->resolve(
                settings.host,
                [weak = weak_from_this(),
                 key](const std::vector<trantor::InetAddress> &addresses) {
                    // A resolver may complete on a DNS thread after a timeout
                    // or shutdown.
                    if (auto self = weak.lock())
                    {
                        std::lock_guard lock(self->mutex);
                        if (self->stopped)
                        {
                            return;
                        }
                        self->loop.queueInLoop(
                            [self, key, addresses = addresses]() mutable {
                                auto it = self->active.find(key);
                                if (it != self->active.end())
                                {
                                    it->second->connect(std::move(addresses));
                                }
                            });
                    }
                });
        }
        catch (const std::exception &)
        {
            session->finish(Status::transportError);
        }
    }

    void stop()
    {
        {
            std::lock_guard lock(mutex);
            if (std::exchange(stopped, true))
            {
                return;
            }
            loop.queueInLoop([this] { cancel(); });
        }
        worker.wait();
    }

    void cancel()
    {
        std::deque<Job> waiting;
        {
            std::lock_guard lock(mutex);
            waiting.swap(pending);
            outstanding -= waiting.size();
        }
        for (auto &job : waiting)
        {
            job.complete({Status::stopped, 0, std::move(job.id)});
        }
        for (auto &[key, session] : active)
        {
            session->finish(Status::stopped);
        }
        // Deferred client cleanup runs before the loop exits.
        loop.queueInLoop([this] { loop.quit(); });
    }

    static void enqueue(const std::shared_ptr<State> &service,
                        Message message,
                        Mailer::Completion callback)
    {
        auto *loop = trantor::EventLoop::getEventLoopOfCurrentThread();
        if (!loop)
        {
            throw std::logic_error("Mailer requires a Trantor event loop");
        }
        if (!callback)
        {
            throw std::invalid_argument("Mailer needs a completion handler");
        }

        auto post = [loop,
                     callback = std::move(callback)](Result result) mutable {
            loop->queueInLoop([callback = std::move(callback),
                               result = std::move(result)]() mutable {
                try
                {
                    callback(std::move(result));
                }
                catch (...)
                {
                    LOG_ERROR << "Mailer completion handler threw an exception";
                }
            });
        };
        if (service)
        {
            service->submit(std::move(message), std::move(post));
        }
        else
        {
            post({Status::stopped});
        }
    }

    class SendAwaiter
    {
      public:
        SendAwaiter(std::shared_ptr<State> service, Message message)
            : service_(std::move(service)), message_(std::move(message))
        {
        }

        bool await_ready() const noexcept
        {
            return false;
        }

        void await_suspend(std::coroutine_handle<> continuation)
        {
            enqueue(service_,
                    std::move(message_),
                    [state = std::weak_ptr(result_),
                     continuation](Result value) {
                        if (auto result = state.lock())
                        {
                            *result = std::move(value);
                            continuation.resume();
                        }
                    });
        }

        Result await_resume()
        {
            return std::move(*result_);
        }

      private:
        std::shared_ptr<State> service_;
        Message message_;
        std::shared_ptr<Result> result_ =
            std::make_shared<Result>(Result{Status::internalError});
    };

    // Capture the state before creating a lazy task. A task may outlive
    // the plugin.
    static drogon::Task<Result> sendTask(std::shared_ptr<State> service,
                                         Message message)
    {
        co_return co_await SendAwaiter(std::move(service), std::move(message));
    }
};

Mailer::~Mailer()
{
    shutdown();
}

std::shared_ptr<Mailer::State> Mailer::currentState() const
{
    std::lock_guard lock(stateMutex_);
    return state_;
}

void Mailer::initAndStart(const Json::Value &config)
{
    auto state = std::make_shared<State>(parseSettings(config));
    {
        std::lock_guard lock(stateMutex_);
        if (!state_)
        {
            state_ = std::move(state);
            return;
        }
    }

    state->stop();
    throw std::logic_error("Mailer already running");
}

void Mailer::shutdown()
{
    std::shared_ptr<State> state;
    {
        std::lock_guard lock(stateMutex_);
        state = std::move(state_);
    }
    if (state)
    {
        state->stop();
    }
}

void Mailer::send(Message message, Completion callback) const
{
    State::enqueue(currentState(), std::move(message), std::move(callback));
}

drogon::Task<Result> Mailer::send(Message message) const
{
    return State::sendTask(currentState(), std::move(message));
}
