# github.com/ubgo/auth/contrib/smtpmail

An `email.Mailer` that sends the email plugin's mail (verification and reset links, sign-in codes, organization invitations) through any SMTP server: a mail provider's SMTP endpoint, a company relay, or a relay on the same machine.

## Install

```sh
go get github.com/ubgo/auth/contrib/smtpmail
```

Its own module, standard library only (`net/smtp`, `crypto/tls`, `mime`), so an app that sends mail through an API or a queue does not carry it.

## Wire it

From [`example_test.go`](example_test.go):

```go
mailer, err := smtpmail.New(smtpmail.Config{
	Host:     "smtp.example.com",
	Username: "apikey",
	Password: os.Getenv("SMTP_PASSWORD"),
	From:     "Acme <no-reply@acme.example.com>",
})
if err != nil {
	return err
}
a, err := auth.New(
	auth.WithDB(db, dialect),
	auth.WithBaseURL(baseURL),
	auth.WithPlugins(email.New(email.Login(), email.Recover(), email.WithMailer(mailer))),
)
```

## Settings

| Field | Default | What |
|---|---|---|
| `Host` | required | the server's name, also checked against its certificate |
| `Port` | 587, 465 or 25 by `Security` | the server's port |
| `Username`, `Password` | none | AUTH PLAIN, sent only over TLS (or to a loopback relay); empty `Username` sends without signing in. Read the password from the environment or a secret store, never from a file in the repository |
| `From` | required | the sender, `no-reply@acme.example.com` or `Acme <no-reply@acme.example.com>`; its domain also names the `Message-ID` |
| `Security` | `StartTLS` | `StartTLS` (plain connect, upgraded before anything is sent; a server without STARTTLS is refused), `ImplicitTLS` (TLS from the first byte, port 465), `None` (plain text, only to a loopback host) |
| `TLSConfig` | system roots, TLS 1.2 or later | for a server with a certificate of your own authority; its `ServerName` defaults to `Host` |
| `Timeout` | `DefaultTimeout` (30 s) | one `Send` end to end; the context given to `Send` can end it sooner |
| `LocalName` | `localhost` | the name given in `EHLO` |

`New` refuses a missing `Host` or `From`, a `From` that is no address, an unknown `Security`, a port out of range, a negative timeout, and `None` to a host that is not a loopback address (`errors.Is(err, smtpmail.ErrConfig)`). It does not connect: a wrong password shows at the first `Send`.

## What it sends

One connection per mail, so a `Mailer` is safe for concurrent use and a server restart costs nothing. The message is `text/plain; charset=utf-8` in quoted-printable, with `From`, `To`, an RFC 2047 `Subject`, `Date`, a random `Message-ID` on the sender's domain and `MIME-Version`. A recipient that is not an address, or a subject with a line break, is refused before anything is sent, so a value can never add a header of its own.

## Testing your app

In tests and development keep a mailer of your own that records or prints the mail (the examples' `logMailer`); this one talks to a real server. Its own tests run against a small SMTP server on loopback: STARTTLS with AUTH, implicit TLS, a plain loopback relay, a server without STARTTLS (refused before the password is sent), header injection and a server that never answers.
