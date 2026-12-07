# Upgrading to v0.1.17

You will move an app from core v0.1.16 to v0.1.17 and the plugin modules to their next releases. This release turns many protections on by default: each one changes what some existing app sees, so each is listed below with what you will notice and the option that restores the old behaviour by name. Read the table for the plugins you use, decide per row whether to adapt the app or opt back, and run your tests before you deploy. The [CHANGELOG](../../CHANGELOG.md) has every change with its use case and tests; this page is the checklist.

Module versions: the core (`github.com/ubgo/auth`, which holds `authhttp`, `authtest` and the plugins `email`, `phone`, `oauth`, `captcha`, `admin`, `invite`, `emailchallenge`, `audit`, `handoff`, `terms`, `anonymous`, `apikey`, `jwt` and the others without a `go.mod` of their own) is v0.1.17. Each module of its own that changed in this release moves to its next patch version, which requires core v0.1.17, so upgrade them together: `plugin/oauthprovider` v0.1.13, `plugin/organization` v0.1.14, `plugin/access` v0.1.5, `plugin/agentauth` v0.1.5, `plugin/deviceauth` v0.1.5, `plugin/passkey` v0.1.5, `plugin/password` v0.1.5, `plugin/referral` v0.1.5, `plugin/scim` v0.1.5, `plugin/siwe` v0.1.5, `plugin/sso` v0.1.5, `plugin/ldap` v0.1.1, `plugin/webhook` v0.1.1 and `authui` v0.1.1. The other modules (`oidcclient`, `authui/social`, `plugin/oauthproxy`, `plugin/samlidp`, `plugin/deviceauth/oauthdevice` and the `contrib/*` adapters) did not change and keep their versions.

## Before you start

- Go 1.24 or later for the core; `plugin/password` and `authui` need Go 1.25 (their `golang.org/x/crypto` does).
- The core and `plugin/organization` require `github.com/ubgo/sqlb` v0.1.10 and `github.com/ubgo/sqlb/contrib/migrate` v0.1.17; `go get` brings them.
- A test suite on `authtest` ([Test your app](testing.md)): it is the quickest way to see which rows below touch your app.

## Step 1 — Upgrade the modules

```sh
go get github.com/ubgo/auth@v0.1.17
go get github.com/ubgo/auth/plugin/oauthprovider@latest   # and every other plugin module you use
go mod tidy
```

## Step 2 — Migrate once

Tables are now declared once and migrated by sqlb's auto mode. The first `Migrate` (or `myapp auth migrate`) on a database an earlier release migrated adopts the old `auth_migrations` ledger owner by owner, checks each row against the migration as it ran, and runs nothing again; the ledger from then on is `sqlb_migrations` under your table prefix (`auth.WithMigrationLedger` names another). It takes the same lock earlier releases took, so a rolling deploy never migrates twice. Before the switch, `myapp auth migrate --dry-run`, `MigrationStatus`, `CheckSchema` and a start-up `RequireSchema` gate already find nothing pending. [Migrations and maintenance](../concepts/migrations-and-maintenance.md) has the details; an app that runs its own `migrate.Auto` copies `Auth.MigrateConfig()`'s `Legacy` entries into its config.

## Step 3 — Go through the new defaults

### Core and authhttp

| What changed | What you notice | Opt back, or what to set | Guide |
|---|---|---|---|
| A sign-in, sign-up or code or link verification that would set a session cookie is refused from an origin the app does not trust (login CSRF) | `403 auth.origin_not_trusted` and no `Set-Cookie` for a front end on another origin that signs in with cookies | List that origin in `auth.WithTrustedOrigins` (its later cookie calls already needed it); `auth.WithoutCSRFCheck()` turns the check off entirely | [Security › Step 1](../concepts/security.md#step-1--cross-site-requests-the-origin-check) |
| `ByIP` rate limits count an IPv6 caller by its /64 (`auth.DefaultIPv6Prefix`) | Rate-limit events and keys show `2001:db8:1:2::/64`; separate people sharing one /64 share a budget | `auth.WithIPv6Prefix(128)` counts each address again | [Rate limits](../concepts/rate-limits.md) |
| Verified addresses and numbers are told when a way to sign in is added | A new mail or text, "A new way to sign in was added to your account", in English unless you add a template for the purpose `sign_in_method_added` | `auth.WithoutSignInMethodNotices()` | [Fresh sign-in for adding sign-in methods](../concepts/fresh-sign-in-for-new-methods.md) |
| `authhttp.ErrorPage` no longer shows a link's `error_description` | The page shows the code's declared message only | `authhttp.ErrorPage(authhttp.ErrorPageOptions{ShowDescription: true})` | [Errors](../concepts/errors.md) |
| `authtest.New` opens its SQLite through `auth.PoolGuard` | A test whose hook reads its own `*sql.DB` inside the library's transaction fails with `auth.ErrSecondPoolConn` | Read through `auth.Conn(ctx)`; `authtest.WithoutPoolGuard()` for that test meanwhile | [The pool guard](../concepts/pool-guard.md) |

### Plugins in the core module

| Plugin | What changed | What you notice | Opt back, or what to set | Guide |
|---|---|---|---|---|
| email | `email.add` needs a fresh session | `403 auth.fresh_session_required` from an older session | Re-authenticate first; `email.AddWithoutFreshSignIn()` | [Fresh sign-in](../concepts/fresh-sign-in-for-new-methods.md) |
| email | Under `Multiple()`, at most 10 addresses per account | `409 email.too_many_addresses` | `email.MaxAddresses(n)`, or `email.MaxAddresses(email.NoAddressLimit)` | [email](../plugins/email.md) |
| phone | `phone.add` needs a fresh session | `403 auth.fresh_session_required` | `phone.AddWithoutFreshSignIn()` | [Fresh sign-in](../concepts/fresh-sign-in-for-new-methods.md) |
| oauth | Linking a provider account needs a fresh session of the user's own; the ID-token route links only with `"link": true` | A signed-in One Tap signs in to the token's user instead of linking | Send `link: true` from the link button; `oauth.LinkIDTokenWhenSignedIn()` restores the implicit link (still fresh-only) | [oauth](../plugins/oauth.md) |
| oauth | The native ID-token sign-in and re-authentication take only a nonce the server issued (`POST /auth/oauth/id-token-nonce`) | `401 oauth.nonce_required` or `oauth.nonce_invalid` | Ask the nonce route before each SDK call; `oauth.AllowClientNonces("google", …)` for an SDK that cannot take one | [oauth](../plugins/oauth.md) |
| oauth | `TrustedProviders` refuses a Microsoft preset on a multi-tenant alias (`common`, `organizations`, `consumers`) | `auth.New` fails with `oauth.ErrTrustedAnyTenant` | No opt-back: drop `"microsoft"` from `TrustedProviders`, or configure a single tenant | [oauth](../plugins/oauth.md) |
| captcha | `DefaultProtected` also guards `anonymous.sign-in`, `passkey.sign-up-begin`, `siwe.verify`, `emailchallenge.start` and `email.resend` | Those routes want `X-Captcha-Response` | Send the token (an invisible widget); `captcha.Unprotect("anonymous.sign-in", …)` takes ids off the list | [captcha](../plugins/captcha.md) |
| admin | `set-role` and `set-admin` are capped by the caller's own permissions | `403 admin.role_above_caller` | `admin.UncappedRoleGrants()`; `admin.RoleCeilingPermissions(perms)` adds your own resources to the ceiling | [admin](../plugins/admin.md) |
| invite | `Required()` without `CanCreate` fails at start | `auth.New` fails with `invite.ErrRequiredNeedsCanCreate` | Pass `CanCreate` with your rule; `invite.AnyMemberInvites()` keeps the old behaviour | [invite](../plugins/invite.md) |
| emailchallenge | A cross-device approval must repeat the two-digit number the asking page shows | A missing or wrong number cancels the challenge (`{"state":"cancelled"}`) | Ask for the number on the approval page; `emailchallenge.WithoutNumberMatch()` | [emailchallenge](../plugins/emailchallenge.md) |
| audit | Refused anonymous calls are recorded at most 30 per 10 minutes per operation, code and address | Fewer refusal rows under attack; a WARN line when the bound starts dropping | `audit.UnboundedAnonymousRefusals()`; `audit.AnonymousRefusals(limit, window)` for another bound | [audit](../plugins/audit.md) |

### Plugin modules

| Plugin | What changed | What you notice | Opt back, or what to set | Guide |
|---|---|---|---|---|
| oauthprovider | The owner client routes (`create-client`, `clients`, `client`, `update-client`, `rotate-secret`, `delete-client`) are closed | `404 oauthprovider.owner_clients_off` | `oauthprovider.OwnerClients()`, or `oauthprovider.ClientPrivileges(fn)` | [oauthprovider](../plugins/oauthprovider.md#step-2--register-clients) |
| oauthprovider | A `*jwt.Plugin` signer that still serves `jwt.token` or `jwt.template` is refused | `auth.New` fails with `oauthprovider.ErrSignerServesTokens` | Build the signer with `jwt.SignOnly()`; `oauthprovider.AllowSignerRoutes()` | [oauthprovider](../plugins/oauthprovider.md) |
| oauthprovider | Back-channel logout goes only to public addresses; registration refuses an http, `localhost` or literal private `backchannel_logout_uri` | Logout tokens stop reaching clients on your network; such registrations answer `invalid_client_metadata` | `oauthprovider.AllowPrivateBackchannel()`, or `oauthprovider.BackchannelHTTPClient(c)` | [The SSRF guard](../concepts/ssrf-guard.md) |
| oauthprovider | `ResourceGuard` with an empty `Issuer` or `Audience` refuses every token | `401 invalid_token` at the resource server | No opt-back: set both fields, as their doc always said | [Protect MCP servers](../integrations/mcp-servers.md) |
| oauthprovider | The token endpoint allows 300 requests a minute per address (was 20) | Fewer refusals for a server that refreshes for many users | `oauthprovider.RateLimit(oauthprovider.EndpointToken, 20, time.Minute)` for the old limit | [oauthprovider](../plugins/oauthprovider.md) |
| organization | A member who manages members gives only roles within their own permissions | `organization.forbidden` (or `organization.role_above_yours` under `PreciseRefusals`) | `organization.AllowGrantingStrongerRoles()` | [organization](../plugins/organization.md) |
| organization | `RequireRole` with a custom role requires that role itself | A member holding another role is refused | `RequireRole(…, RoleMember)` for "any member"; `RequirePermission` for a permission | [organization](../plugins/organization.md) |
| agentauth | CIBA (`/agent/ciba/authorize`) reaches only the host's owner or the agent's user | A `login_hint` naming anybody else reaches nobody | `agentauth.CIBAToAnyUser()` | [agentauth](../plugins/agentauth.md) |
| agentauth | A host's budget grants capabilities only to agents of the host's owner | Another user's agent on that host gets nothing from the budget | No opt-back: the old behaviour gave one user's budget to another | [agentauth](../plugins/agentauth.md) |
| agentauth | `create-host` links a host that exists without an owner only with proof of its key | `host_already_linked` without `host_jwt` | Have the host's runtime sign a host JWT (`agentclient` can) and send it as `host_jwt` | [agentauth](../plugins/agentauth.md) |
| agentauth | Only the agent's own host may start an autonomous agent's claim | `agent_not_found` from another host | `agentauth.ClaimByAnyHost()` | [agentauth](../plugins/agentauth.md) |
| sso | SP-initiated SAML sign-in is bound to the starting browser by a cookie | `sso.state_invalid` for a client that loses cookies across the IdP | `sso.SAMLUnboundFlows()` | [sso](../plugins/sso.md) |
| sso | Self-service provider registration is off (`DefaultProvidersLimit` is 0) | Registering a provider is refused | `sso.ProvidersLimit(n)` or `sso.WithProvidersLimit(fn)`, and in production `sso.WithDomainVerification` | [sso](../plugins/sso.md) |
| sso | Email-domain routing picks a registered provider only once its domain is verified | Sign-in by email no longer finds an unverified provider | `sso.RouteUnverifiedDomains()`, or turn on `WithDomainVerification` | [sso](../plugins/sso.md) |
| sso | `register` and `update` refuse `allowIdpInitiated`; a stored provider's flag no longer counts | IdP-initiated sign-in to a self-registered provider is refused | `sso.AllowSelfServiceIdPInitiated()` | [sso](../plugins/sso.md) |
| deviceauth | Approve and deny answer `device.invalid_user_code` for an unknown, unclaimed or other user's code, and are rate limited | A page that showed `device.not_claimed` or `device.not_owner` sees `device.invalid_user_code` | No opt-back: the distinct answers were an oracle; `WithVerifyLimit` sets the limits | [deviceauth](../plugins/deviceauth.md) |
| referral | A referral is recorded only for a self sign-up (no session, no key) | Users created by an admin or a signed-in flow are not referred | `referral.AttributeWhen(fn)` | [referral](../plugins/referral.md) |
| scim | `TrustEmails` applies only to static connections | A managed connection's addresses are stored unverified | `scim.TrustEmail(fn)`, true for the domains each tenant owns | [scim](../plugins/scim.md) |
| ldap | The default subject is the entry's immutable id (`entryUUID`, `objectGUID`, …), else the DN; DN links move once at the next sign-in | A DN reused for a new person no longer reaches the old account | `ldap.MapAttributes(ldap.AttributeMap{Subject: ldap.SubjectDN})` | [ldap](../plugins/ldap.md) |
| ldap | A first directory sign-in whose `mail` is an existing user's verified address is refused | `ldap.account_exists` instead of a link | `ldap.LinkByDirectoryEmail()`, for a directory whose users cannot change their own mail | [ldap](../plugins/ldap.md) |

An example of opting back, kept until the settings page re-authenticates first:

<!-- ds:block id=freshsignin-legacyplugins-7kd3wq5m -->
**legacyPlugins** · [`examples/fresh-sign-in/main.go:118-124`](../../examples/fresh-sign-in/main.go#L118-L124)

```go
func legacyPlugins(m email.Mailer, sms phone.SMSSender) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.Multiple(), email.WithMailer(m), email.AddWithoutFreshSignIn()),
		password.New(),
		phone.New(phone.WithSMS(sms), phone.AddWithoutFreshSignIn()),
	}
}
```
<!-- /ds:block hash=c15fc9 -->

## Step 4 — Run your tests, then deploy

Run your suite on the new versions: the harness now guards the pool, and every row above that touches your app shows as a refused call or a failed start. Decide per row, then deploy as usual: the first instance that starts migrates (Step 2), and the others find the work done.

## Try it

The opt-back above is [`TestFresh_LegacyOptionsRestoreTheOldRule`](ds:block?id=testfreshsignin-legacyoptions-8vm4kw2q&assert=true) in [examples/fresh-sign-in](../../examples/fresh-sign-in/):

```sh
cd examples
go test -v -run Legacy ./fresh-sign-in
```

```text
--- PASS: TestFresh_LegacyOptionsRestoreTheOldRule (0.17s)
PASS
ok  	github.com/ubgo/auth/examples/fresh-sign-in	0.250s
```

## What can go wrong

| Symptom | Cause | Fix |
|---|---|---|
| `auth.New` fails naming an option or a plugin | A default that refuses a configuration at start: `invite.ErrRequiredNeedsCanCreate`, `oauthprovider.ErrSignerServesTokens`, `oauth.ErrTrustedAnyTenant` | The row in Step 3 names what to set |
| `ErrChecksumMismatch` at the first `Migrate` | A recorded migration differs from the one this release ships as history (an edited old migration) | Restore the database's history, or ask in an issue with the owner and migration named |
| A front end on another origin cannot sign in any more | Login CSRF check | `auth.WithTrustedOrigins` with that origin |
| Tests fail with `auth.ErrSecondPoolConn` | The pool guard in `authtest` | [The pool guard](../concepts/pool-guard.md) |

## Next

- [Upgrading to v0.1.18](upgrading-to-v0.1.18.md): the release after this one, a short list of follow-ups.
- [Going to production](production.md): the checklist, updated for these defaults.
- [Security](../concepts/security.md): the escape hatches and what each opens.
- [CHANGELOG](../../CHANGELOG.md): every change of this release with its use case and tests.
