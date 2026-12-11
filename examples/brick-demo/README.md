# brick-demo

A small brick app whose sign-in, sign-up, password reset, email verification, magic link, two-step verification, account, organization and invitation pages are the components of [clients/brick](../../clients/brick/). It runs on SQLite with the email, password, magic link, passkey, two-step (with security keys), last-login, organization (with verified domains) and API key plugins; mail is printed to the log and listed at `/outbox` so every link can be followed by hand.

Passkeys and security keys work in a browser on `localhost` (WebAuthn needs a secure origin, which `localhost` is). `DEV_SIGNIN=1` adds the OAuth development provider (`oauthdev`), which approves whoever clicks its consent page: the provider button on the sign-in page and the account's connected accounts can then be tried without registering a client anywhere. It is a development stand-in, so it is off unless the environment asks for it. `/setup-two-factor` is the page a session lands on when the app requires two-step enrolment (`twofactor.RequireEnrolment`); the demo does not require it, so the page is only reached by hand.

It needs brick, which is not released yet ([clients/brick/README.md](../../clients/brick/README.md)): it is its own module, outside the repository's `go.work`, CI and Taskfile loops.

```bash
export GOWORK=off GOPRIVATE=github.com/ubgo/brick
go run .                # http://localhost:8081 (PORT, BASE_URL and AUTH_SECRET override)
DEV_SIGNIN=1 go run .   # the same, with the OAuth development provider
go test .    # sign up, verify, sign out, reset, sign in, magic link, an organization, an invitation, an API key, without JavaScript
```

`scripts/shots.mjs` is the browser check and retakes the screenshots in `docs/assets/screenshots/brick-*.png`: with Playwright against a running demo (`DEV_SIGNIN=1`) on an empty database, it signs up, turns on two-step verification, adds a passkey through a virtual authenticator, links the development provider, signs out and back in with the passkey, adds a security key with a recovery code, creates an API key, creates two organizations, invites someone, adds a domain and opens the organization switcher, failing at the first step that does not land (`DEMO_URL=http://localhost:8081 OUT=../../docs/assets/screenshots node scripts/shots.mjs`, after `npm i playwright` in a scratch folder).
