# Upgrading to v0.1.18

You will move an app from core v0.1.17 to v0.1.18. This is a small release: the follow-ups of the v0.1.17 review. Two rows change what an existing app sees and name the option that restores the old behaviour; the others need no action or only a call you add at start. There is no migration. The [CHANGELOG](../../CHANGELOG.md#v0118-and-every-changed-module-2026-12-07) has every change with its use case and tests; this page is the checklist.

Module versions: the core (`github.com/ubgo/auth`, which holds `authhttp`, `authtest` and the plugins without a `go.mod` of their own, `email`, `oauth` and `audit` among them) is v0.1.18. Three modules of their own changed and move to their next patch version, each requiring core v0.1.18, so upgrade them together: `plugin/oauthprovider` v0.1.14, `plugin/sso` v0.1.6 and `plugin/ldap` v0.1.2. `contrib/gin` v0.1.1 carries dependency updates only (`golang.org/x/crypto` v0.52.0, `golang.org/x/net` v0.55.0, `github.com/quic-go/quic-go` v0.59.1); they need Go 1.25, which `contrib/gin` already declared (`go 1.25.0`), so its minimum Go does not change. Every other module is unchanged and keeps its version.

## Before you start

- Go 1.24 or later for the core and `plugin/oauthprovider`; `plugin/sso`, `plugin/ldap` and `contrib/gin` need Go 1.25, as in v0.1.17.
- No schema change and no migration: `Migrate` finds nothing pending.

## Step 1 — Upgrade the modules

```sh
go get github.com/ubgo/auth@v0.1.18
go get github.com/ubgo/auth/plugin/oauthprovider@v0.1.14   # if you use it
go get github.com/ubgo/auth/plugin/sso@v0.1.6              # if you use it
go get github.com/ubgo/auth/plugin/ldap@v0.1.2             # if you use it
go get github.com/ubgo/auth/contrib/gin@v0.1.1             # if you use it
go mod tidy
```

## Step 2 — Go through what changed

| Plugin | What changed | What you notice | Opt back, or what to do | Guide |
|---|---|---|---|---|
| sso, ldap | Linking an SSO or directory account to an existing user sends the sign-in method notice, as oauth links did since v0.1.17 | A new mail or text, "A new way to sign in was added to your account", at the first SSO or `LinkByDirectoryEmail` sign-in that links | `auth.WithoutSignInMethodNotices()` (turns the notice off for every plugin) | [Sessions › Tell the user when a way to sign in is added](../concepts/sessions.md#tell-the-user-when-a-way-to-sign-in-is-added-on-by-default) |
| oauthprovider | `RevokeRefused` revokes only on `ErrNoAccess`; a rule's `ErrUndecided`, or any other error, rolls the batch back and stops the call | A rule that refuses with its own error (`errors.New("banned")`) makes `RevokeRefused` return an error wrapping `ErrUndecided` and revoke nothing; token checks still refuse as before | Return or wrap `oauthprovider.ErrNoAccess` to refuse, `oauthprovider.ErrUndecided` when a lookup fails; `oauthprovider.RevokeOnRuleError()` reads a plain error as a refusal again | [Protect MCP servers › The revoke loop](../integrations/mcp-servers.md#the-revoke-loop-and-the-stale-token-guard) |
| oauthprovider | A `ResourceGuard` without `Issuer` or `Audience` answers 500 (was 401 `invalid_token`) and logs the reason once | 500 at the resource server and an ERROR line `ResourceGuard refuses every request` | No opt-back (an empty value would accept any audience): set both, and call `guard.Validate()` where the guard is built so the server fails at start | [Protect MCP servers](../integrations/mcp-servers.md) |
| core, audit, oauthprovider | `auth.WithIPv6Prefix` now also sets the grouping of the audit anonymous-refusal bound, `ClientAuthFailureLimit` and `MaxUnusedRegistrationsPerSource` (through `a.RateAddressKey`) | Nothing without the option: every count is still by /64. With `WithIPv6Prefix(48)` or `(128)`, those counts follow it | None needed: the default is unchanged | [Rate limits](../concepts/rate-limits.md) |
| oauth | Logout's `id_token_hint` names the account the session signed in with (under `StoreTokens`) | With two accounts at one provider, the provider's logout gets the right hint | No action | [oauth › Sign out at the provider too](../plugins/oauth.md#step-9--sign-out-at-the-provider-too) |
| email | A verify link of an address already verified does not send the sign-in method notice again | One notice per address instead of one per link | No action | [Sessions › Tell the user when a way to sign in is added](../concepts/sessions.md#tell-the-user-when-a-way-to-sign-in-is-added-on-by-default) |

## Step 3 — Run your tests, then deploy

Run your suite on the new versions. A revoke loop whose rule refuses with its own errors shows as an error from `RevokeRefused` (Step 2, second row); a resource server built without its audience fails at start once it calls `Validate`. Then deploy as usual: there is nothing to migrate.

## Try it

Each row above has its test in the repository. Run them from a checkout (the integration ones on SQLite by default):

```sh
go test -v -run 'TestRateAddressKey_FollowsWithIPv6Prefix' .
go test -v -run 'TestAnonymousRefusals_FollowWithIPv6Prefix' ./plugin/audit
(cd plugin/oauthprovider && go test -v -run 'TestResourceGuard_FailsClosedWithoutIssuerAndAudience|TestResourceGuard_Validate' .)
cd integration && go test -v -run 'TestMethodNotice_SSOLink$|TestMethodNotice_LDAPLink$|TestMethodNotice_EmailOnce|TestOAuthLogout_HintIsTheSessionsOwnAccount|TestOAuthProvider_RevokeRefusedUndecided|TestOAuthProvider_RevokeOnRuleError|TestOAuthProvider_ClientAuthFailureLimitFollowsIPv6Prefix|TestRegistrationBudget_PerSourceFollowsIPv6Prefix' ./
```

```text
--- PASS: TestRateAddressKey_FollowsWithIPv6Prefix (0.00s)
ok  	github.com/ubgo/auth	0.004s
--- PASS: TestAnonymousRefusals_FollowWithIPv6Prefix (0.00s)
ok  	github.com/ubgo/auth/plugin/audit	0.005s
--- PASS: TestResourceGuard_FailsClosedWithoutIssuerAndAudience (0.00s)
--- PASS: TestResourceGuard_Validate (0.00s)
ok  	github.com/ubgo/auth/plugin/oauthprovider	0.007s
--- PASS: TestMethodNotice_EmailOnce (0.03s)
--- PASS: TestMethodNotice_SSOLink (0.17s)
--- PASS: TestMethodNotice_LDAPLink (0.03s)
--- PASS: TestOAuthLogout_HintIsTheSessionsOwnAccount (0.04s)
--- PASS: TestRegistrationBudget_PerSourceFollowsIPv6Prefix (0.06s)
--- PASS: TestOAuthProvider_RevokeRefusedUndecided (0.07s)
--- PASS: TestOAuthProvider_RevokeOnRuleError (0.04s)
--- PASS: TestOAuthProvider_ClientAuthFailureLimitFollowsIPv6Prefix (0.04s)
ok  	github.com/ubgo/auth/integration	0.549s
```

[`TestOAuthProvider_RevokeRefusedUndecided`](ds:block?id=testoauthprovider-revokerefusedundecided-7qn2wk4d&assert=true) shows a refusal followed by an undecided answer revoking nothing; [`TestOAuthProvider_RevokeOnRuleError`](ds:block?id=testoauthprovider-revokeonruleerror-3kw9nq2v&assert=true) shows the opt-back.

## What can go wrong

| Symptom | Cause | Fix |
|---|---|---|
| `RevokeRefused` returns an error wrapping `oauthprovider.ErrUndecided` and revokes nothing on every run | The rule refuses with an error of its own, or keeps failing for one token (the error names the client and the user) | Return or wrap `ErrNoAccess` for a refusal and fix the failing lookup; `oauthprovider.RevokeOnRuleError()` meanwhile |
| A resource server answers 500 to every call | Its `ResourceGuard` has no `Issuer` or `Audience` | Set both; [`guard.Validate()`](ds:block?id=resourceguard-validate-6kq2wn8v) at start reports it |
| Users get a "new way to sign in" message after an SSO or directory sign-in | The link notice, new for sso and ldap | Expected; add a template for `sign_in_method_added`, or `auth.WithoutSignInMethodNotices()` |
| `go get` of `contrib/gin` v0.1.1 asks for a newer Go | Its dependencies need Go 1.25 | Build with Go 1.25 or later |

## Next

- [Upgrading to v0.1.17](upgrading-to-v0.1.17.md): the release before, with every default it turned on.
- [Going to production](production.md): the checklist.
- [CHANGELOG](../../CHANGELOG.md): every change of this release with its use case and tests.
