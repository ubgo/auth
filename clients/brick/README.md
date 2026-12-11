# clients/brick

ubgo/auth's components for [brick](https://github.com/ubgo/brick) apps: sign-in, sign-up, password reset, email verification, magic link, two-step verification, a user menu and an account page, as server-rendered brick components that call this library's Go operations directly and work without JavaScript.

![The brick demo's account page: profile, password, two-step verification and sessions](../../docs/assets/screenshots/brick-account.png)

The guide: [docs/client/brick.md](../../docs/client/brick.md). The demo: [examples/brick-demo](../../examples/brick-demo/).

## It needs brick, which is not released yet

brick is a private repository with no release tag. This folder is therefore its own Go module (`github.com/ubgo/auth/clients/brick`), so the core and every other module never depend on brick, and it is left out of the repository's `go.work`, the CI workflow and the Taskfile loops until brick ships. It requires brick at a pseudo-version of brick's main branch, and two `replace` lines in `go.mod` point the `v0.1.0` that brick's contrib modules require at that same commit.

To build and test it you need read access to brick's repository:

```bash
cd clients/brick
export GOWORK=off GOPRIVATE=github.com/ubgo/brick
go vet . && go test .
```

To move to a newer brick commit, replace the pseudo-version in `go.mod` here and in `examples/brick-demo/go.mod` (all five occurrences each), then `go mod tidy` in both.

## Layout

| Path | Holds |
|---|---|
| `authbrick.go` | `New`, `Options`, `Paths`; `Apply` (library, kit, locale, session binding), `Handler` (the HTTP pipeline and the origin check), `Page` and `Handle` (GET render and the form post without JavaScript) |
| `globals.go`, `twofactor.go` | The `ubauth` script global: one function per operation |
| `texts.go` | The English text of every component, `DefaultTexts`, the lookup through `Options.Texts` |
| `lib/` | The brick library `ubgo-auth`: `brick-library.yaml` and the components |
| `*_test.go` | Every component through the real pipeline on SQLite: renders, actions as JSON and as plain form posts, the adversarial cases |
