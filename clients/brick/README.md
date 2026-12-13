# clients/brick

ubgo/auth's components for [brick](https://github.com/ubgo/brick) apps: sign-in (password, passkey, providers, magic link, phone code, email challenge, SSO, wallet), sign-up, password reset, email verification, two-step verification, a user menu, an account page, organizations and API keys, the admin screens and audit log, device approval and OAuth consent, as server-rendered brick components that call this library's Go operations directly and work without JavaScript.

![The brick demo's account page: profile, password, two-step verification and sessions](../../docs/assets/screenshots/brick-account.png)

The guide: [docs/client/brick.md](../../docs/client/brick.md). The demo: [examples/brick-demo](../../examples/brick-demo/).

## It needs brick, which is not released yet

brick is a private repository with no release tag. This folder is therefore its own Go module (`github.com/ubgo/auth/clients/brick`), so the core and every other module never depend on brick, and it is left out of the repository's `go.work`, the CI workflow and the Taskfile loops until brick ships. It is tagged like every other module (`clients/brick/vX.Y.Z`, from v0.1.0) and requires the core and the plugins at their tags, but brick at a pseudo-version of brick's main branch, and two `replace` lines in `go.mod` point the `v0.1.0` that brick's contrib modules require at that same commit. An app that requires a tag of this module needs read access to brick and the same two `replace` lines in its own `go.mod` (the guide's Step 1).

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
| `globals.go` | The `ubauth` script global: its table of functions, and the ones for sign-in, sign-up, reset and the account page |
| `twofactor.go`, `passkey.go`, `oauth.go`, `org.go`, `apikeys.go`, `admin.go`, `audit.go`, `identifiers.go`, `captcha.go`, `sso.go`, `siwe.go`, `device.go`, `consent.go`, `emailchallenge.go` | The functions for one plugin each (`identifiers.go`: phone, username and terms) |
| `verifyemail.go` | `VerifyEmailNotice`'s functions: the signed-in user's addresses and the resend of their verification link |
| `invites.go` | The invite plugin: the code `SignUpForm` passes on, and `InviteCodes`' functions and texts |
| `continue.go` | Sending the browser to another site after an action: brick's redirect to the host or native app's scheme the plugin chose (`awayTo`, allowed by `Apply`), or the drawn form where no redirect can (`ContinueStep`, SAML's POST binding) |
| `texts.go`, `texts_admin.go` | The English text of every component (`texts_admin.go`: batch 4's), `DefaultTexts`, the lookup through `Options.Texts` |
| `lib/` | The brick library `ubgo-auth`: `brick-library.yaml` and the components |
| `*_test.go` | Every component through the real pipeline on SQLite: renders, actions as JSON and as plain form posts, the adversarial cases |
