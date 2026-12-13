# drogon-smtp

An asynchronous SMTP plugin for [Drogon](https://github.com/drogonframework/drogon). Supports plain text, HTML, STARTTLS and SMTPS.

## Installation

Copy `Mailer.h` and `Mailer.cc` to `plugins/Mailer/` in your Drogon project. Use C++20 and a TLS-enabled build of Trantor 1.5.29 or later.

## Configuration

Add the following object to the `plugins` array in `config.json`.

```json
{
    "name": "mailer::Mailer",
    "config": {
        "host": "smtp.example.com",
        "port": 587,
        "security": "starttls",
        "from": "noreply@example.com",
        "username": "noreply@example.com",
        "password": "your-smtp-password"
    }
}
```

For implicit TLS, use `"security": "smtps"` and port `465`

## Usage

Call `send()` from a Drogon event loop.

```cpp
#include "Mailer/Mailer.h"
#include <drogon/HttpAppFramework.h>
#include <utility>

drogon::Task<mailer::Result> sendCode(std::string email, std::string code)
{
    auto *mail = drogon::app().getPlugin<mailer::Mailer>();
    if (!mail)
    {
        co_return mailer::Result{mailer::Status::stopped};
    }

    mailer::Message message{
        .to = std::move(email),
        .subject = "Verification code",
        .body = "Your code is " + code
    };

    co_return co_await mail->send(std::move(message));
}
```

To send HTML with a callback, set the message format to `mailer::Format::html`.

```cpp
void sendWelcome(mailer::Mailer &mail)
{
    mail.send(
        {
            .to = "user@example.com",
            .subject = "Welcome",
            .body = "<p>Your account is ready.</p>",
            .format = mailer::Format::html
        },
        [](mailer::Result result) {
            if (!result.accepted())
            {
                LOG_WARN << "Mail submission failed, SMTP code " << result.smtpCode;
            }
        });
}
```

`result.accepted()` means the SMTP server accepted the message. If submission fails, check `result.status` and `result.smtpCode`. A code of `0` means the server never sent a complete reply.

## License

[MIT](LICENSE). Based on [SMTPMail-drogon](https://github.com/ihmc3jn09hk/SMTPMail-drogon).