# brick-demo

A small brick app whose sign-in, sign-up, password reset, email verification, magic link, two-step verification and account pages are the components of [clients/brick](../../clients/brick/). It runs on SQLite with the email, password, magic link and two-step plugins; mail is printed to the log and listed at `/outbox` so every link can be followed by hand.

It needs brick, which is not released yet ([clients/brick/README.md](../../clients/brick/README.md)): it is its own module, outside the repository's `go.work`, CI and Taskfile loops.

```bash
export GOWORK=off GOPRIVATE=github.com/ubgo/brick
go run .     # http://localhost:8095 (PORT, BASE_URL and AUTH_SECRET override)
go test .    # sign up, verify, sign out, reset, sign in, magic link, without JavaScript
```

`scripts/shots.mjs` retakes the screenshots in `docs/assets/screenshots/brick-*.png` with Playwright against a running demo on an empty database (`DEMO_URL=http://localhost:8095 OUT=../../docs/assets/screenshots node scripts/shots.mjs`, after `npm i playwright` in a scratch folder).
