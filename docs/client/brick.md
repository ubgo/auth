# brick components

You will have sign-in, sign-up, password reset, email verification, magic link, two-step verification, a user menu and an account page in a [brick](#status-brick-is-not-released-yet) app, as server-rendered components that call this library's Go operations directly: no TypeScript client, no JSON API round trip from the browser, and every form works without JavaScript.

![The brick demo's sign-in page: a card with email, password, keep me signed in, forgot password, sign in, an email-me-a-link button and a create-one link, under a header with the user menu](../assets/screenshots/brick-sign-in.png)

## Status: brick is not released yet

brick (`github.com/ubgo/brick`) is not public and has no release yet, so this client is its own Go module, [`clients/brick`](../../clients/brick/), outside the repository's `go.work`, CI and Taskfile loops. It builds only with access to brick's repository. Everything else in this library is unaffected: the core never imports brick. When brick ships, the module gets tagged like every other one.

## What it is, and when you want it

| You have | Use |
|---|---|
| A brick app | This page: `clients/brick` |
| A Go app with server-rendered pages of its own (`html/template`, templ, …) | [authui](../integrations/ready-made-pages.md), the pages this library renders for any Go app |
| A React app | [React UI kit](react.md) |
| Any other frontend | [The TypeScript client](quickstart.md) |

The components are brick components in a library named `ubgo-auth`. Each one is a view made of brick's own kit pieces (`AuthCard`, `Field`, `Input`, `PasswordInput`, `QrCode`, `BackupCodes`, `SessionList`, `AccountMenu`…) and a script that calls the `ubauth` script global, whose functions run this library's operations with the request's context. A component whose plugin is not registered renders nothing, so you can drop every component on a page and only the ones your app supports appear.

| Component | What it does | Plugin |
|---|---|---|
| `SignInForm` | Email and password; under "or", the other ways in this app has (passkey, each OAuth provider, the magic link), with "Last used" on the one this browser used last (with the lastlogin plugin and `WithCookie`; add `WithResolver(lastlogin.ProviderResolver)` for the badge to name the provider); links to the reset and sign-up pages; lands on the two-step page when a second factor is pending, on the setup page when the session must set one up first | password |
| `PasskeySignInButton` | Sign in with a passkey (WebAuthn in the browser); in `SignInForm` already | passkey |
| `SocialButtons` | One "Continue with …" link per OAuth provider in use, with its icon; `providers` keeps only some; in `SignInForm` already | oauth |
| `SignUpForm` | Name, email and a new password with a strength hint; a terms box with the terms plugin | password |
| `ForgotPasswordForm` | Mails the reset link; answers the same whether the account exists or not | password |
| `ResetPasswordForm` | The page the reset link opens: the new password; only the POST spends the token | password |
| `VerifyEmail` | The page the verification link opens: one button confirms | email |
| `ConfirmEmailChange` | The page the change-of-address link opens: one button confirms | email |
| `MagicLinkForm` | Mails a sign-in link | magiclink |
| `MagicLinkCallback` | The page the sign-in link opens: one button signs in | magiclink |
| `TwoFactorChallenge` | The second step of a sign-in: an app code or a recovery code | twofactor |
| `TwoFactorSetup` | Turn two-step on (QR code drawn on the server, setup key, recovery codes shown once), new recovery codes, turn it off | twofactor |
| `SecurityKeys` | Hardware keys as a second factor: list, add (with a current code once two-step is on; the first key turns two-step on and shows the recovery codes once), remove with a code | twofactor `WithSecurityKeys` + passkey |
| `TaskSetupMFA` | The page a sign-in lands on when the session must set up a second factor (`twofactor.RequireEnrolment`): `TwoFactorSetup` and `SecurityKeys`, then Continue | twofactor |
| `WebAuthnButton` | The browser half of a WebAuthn ceremony, for your own components: calls a begin action, the browser's passkey prompt, then a finish action with the credential and the fields around it | (none) |
| `UserButton` | The avatar menu for a header, on the kit's `AccountMenu` (name and email as its header): account page and sign-out, plus your own items in its `items` block; `showName` (default on) writes the name beside the avatar; a sign-in button when signed out | (core) |
| `SignOutButton` | One button: sign out here, or everywhere | (core) |
| `AccountSettings` | The account page: the sections below, each also usable alone; a section whose plugin is missing does not appear | (core) |
| `AccountProfile` | The display name | (core) |
| `AccountPassword` | Change the password (needs the current one) | password |
| `AccountSessions` | Signed-in devices, revoke one, sign out everywhere | (core) |
| `PasskeyList` | The account's passkeys: rename, remove, add one (`add` hides the form) | passkey |
| `AccountConnections` | The OAuth accounts linked to this one (the provider, the address, since when), Disconnect with an inline confirm; a provider not linked yet is a Connect link that links it. Named so because the kit's `ConnectedAccounts`, which it fills, keeps that name | oauth |

| `ApiKeys` | The account's API keys (first characters, created, last used, expires), Revoke, and a form that creates one; the new secret is shown once, in the kit's `ApiKeyCard`, and never stored | apikey |
| `OrganizationSwitcher` | The active organization on a menu button for a header: the other organizations (choosing one is a form post), the organization page, the create page | organization |
| `CreateOrganizationForm` | Name and URL name of a new organization, which becomes the active one | organization |
| `OrganizationSettings` | The organization page: its name and the three sections below; a session with no active organization chooses one here | organization |
| `OrganizationMembers` | Members with their role and when they joined; change a role, remove a member, leave. What the viewer may do comes from the plugin (`MemberActions`) or from their role; the plugin checks every change. Addresses show with `organization.MemberEmails()` | organization |
| `OrganizationInvitations` | Invite by email with a role; the pending invitations with Resend and Cancel | organization |
| `OrganizationDomains` | The organization's email domains with the DNS TXT record that proves each, Verify, the enrollment mode (nothing, an invitation, a suggestion to ask to join, membership) and the role, and the requests to join with Approve and Reject. Needs `organization.Domains(...)` | organization |
| `UserInvitations` | The page invitation mails link to: the invitations waiting for the user, Accept (joins and opens the organization) and Decline, and the organizations at the user's email domain to join | organization |

The kit's `MembersTable` and `InviteMembers` are not used: their row actions and address chips need JavaScript, and these pages must work without it. The members and invitations sections draw the same things from the kit's smaller pieces with plain forms.

The admin screens come in a later batch (see [what is next](#what-is-next)).

| Sign in with an error | Sign up | Account |
|---|---|---|
| ![SignInForm after a wrong password: a red alert with the core's message above the fields, the email kept and the password empty](../assets/screenshots/brick-sign-in-error.png) | ![SignUpForm filled in with name, email and password](../assets/screenshots/brick-sign-up.png) | ![AccountSettings: profile, password, two-step verification and sessions sections](../assets/screenshots/brick-account.png) |

| Two-step setup | Recovery codes | User menu |
|---|---|---|
| ![TwoFactorSetup after Turn on: a QR code, the setup key and a code field](../assets/screenshots/brick-two-factor-setup.png) | ![TwoFactorSetup after confirming: the recovery codes shown once](../assets/screenshots/brick-two-factor-recovery-codes.png) | ![UserButton open: the user's name and email, Account and Sign out](../assets/screenshots/brick-user-button.png) |

| Every way in | Security keys |
|---|---|
| ![SignInForm with a passkey button, a provider button and the magic link under "or", and Last used on the password sign-in](../assets/screenshots/brick-sign-in-methods.png) | ![SecurityKeys with one key added: its name, when it was added, and Remove with a code field](../assets/screenshots/brick-security-keys.png) |

| Organization | Organization switcher |
|---|---|
| ![OrganizationSettings: the members with their role, an invitation form above bob's pending invitation with Resend and Cancel, and a domain not yet verified with its DNS TXT record, enrollment mode, role, Verify and Remove](../assets/screenshots/brick-organization.png) | ![OrganizationSwitcher open in the header: the other organization, organization settings and create organization](../assets/screenshots/brick-organization-switcher.png) |

| New organization | API keys |
|---|---|
| ![CreateOrganizationForm: a name and a URL name](../assets/screenshots/brick-create-organization.png) | ![ApiKeys right after creating a key: the secret shown once with a copy button, the key listed by its first characters, and the create form](../assets/screenshots/brick-api-keys.png) |

## Step 1 — Add the module

```bash
export GOPRIVATE=github.com/ubgo/brick   # brick is a private repository for now
go get github.com/ubgo/auth/clients/brick
```

brick's contrib modules require v0.1.0 of brick, which has no tag yet, so your `go.mod` needs the same two `replace` lines [`clients/brick/go.mod`](../../clients/brick/go.mod) carries, pointing them at the brick commit the client requires.

## Step 2 — Wire the engine

The client adds its library and the kit to brick's options, the `ubauth` script global to the scripting host, and wraps brick's action endpoint and every page in this library's HTTP pipeline, so an action can set and clear the session cookie. From [`examples/brick-demo/main.go`](../../examples/brick-demo/main.go):

```go
c := authbrick.New(a, authbrick.Options{AppName: "Acme", AfterSignIn: "/account", APIPrefix: authPrefix})
sc, err := scriptstarlark.New(c.WithGlobals(kitstarlark.WithKit(scriptstarlark.Options{}, kitstarlark.Options{})))
if err != nil {
	return nil, err
}
bo := brick.Options{FS: content, Scripting: sc, State: state.Options{Store: state.NewMemoryStore(0, 0)}}
c.Apply(&bo)
eng, err := brick.New(bo)
if err != nil {
	return nil, err
}
mux := http.NewServeMux()
mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
mux.Handle(brick.DefaultAssetBase+brick.ActionEndpoint, c.Handler(eng.ActionHandler()))
mux.Handle(brick.DefaultAssetBase, assetshttp.Handler(brick.DefaultAssetBase, func() assetshttp.Source { return eng }))
// one route per page: GET renders it, POST is the form post without JavaScript
mux.Handle("/sign-in", c.Handle(eng, "content/sign-in.brick"))
```

What each call does:

| Call | Does |
|---|---|
| `authbrick.New(a, opts)` | Looks the plugins up once; checks `AfterSignIn` and `AfterSignOut` are paths on this site. `APIPrefix` is where `authhttp.Handler` is mounted (the provider buttons link to its OAuth start routes); it must be a path on this site, else it is ignored |
| `c.WithGlobals(o)` | Adds the `ubauth` global; a global you already set under that name wins |
| `c.Apply(&bo)` | Adds the `ubgo-auth` library and brick's kit (when missing), the request's locale to every action, and a session binding so a component rendered for one user is "not found" for another (when you set no `Sessions` of your own) |
| `c.Handler(next)` | Attaches the request to this library (session, client address, cookies written before the first byte) and refuses a POST from an origin the library does not trust |
| `c.Handle(eng, page)` | `Handler` around `Page`: a GET renders the page, a POST runs the form's action without JavaScript |

A page is any brick page that places the components:

```html
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Sign in · Acme</title>{{ assets }}</head>
<body><SignInForm /></body>
</html>
```

## Step 3 — Put the pages where the mailed links go

The links in the verification, reset, magic-link and change-of-address mails open pages of your app. The components use these paths, and each is an option (`Options.Paths`):

| Path | Page | Component |
|---|---|---|
| `/sign-in` | Sign in | `SignInForm` |
| `/sign-up` | Sign up | `SignUpForm` |
| `/forgot-password` | Ask for a reset link | `ForgotPasswordForm` |
| `/reset-password` | The reset link | `ResetPasswordForm` |
| `/verify-email` | The verification link | `VerifyEmail` |
| `/magic-link-send` | Ask for a sign-in link | `MagicLinkForm` |
| `/magic-link` | The sign-in link | `MagicLinkCallback` |
| `/two-factor` | The second step | `TwoFactorChallenge` |
| `/setup-two-factor` | A second factor to set up before going on | `TaskSetupMFA` |
| `/organization` | The active organization | `OrganizationSettings` |
| `/create-organization` | A new organization | `CreateOrganizationForm` |
| `/invitations` | The invitation link (`organization.DefaultInvitePage`; with `organization.InviteLink` the page is yours to name) | `UserInvitations` |
| `/account` | The account page | `AccountSettings` |
| `/confirm-email-change` | The change-of-address link | `ConfirmEmailChange` |

The mails link to the paths the plugins are told; the defaults above match theirs.

The organization components work with `organization.New()` as it is. Three options make them fuller: `organization.MemberEmails()` shows members' and invitees' addresses (without it a member is shown by name), `organization.MemberActions()` lets the plugin say which role changes and removals each viewer may make (without it the page decides from the viewer's role, and the plugin still checks every change), and `organization.Domains(organization.DomainsConfig{})` turns on verified domains, without which `OrganizationDomains` and the domain suggestions on the invitations page render nothing. `apikey.New` needs its scopes (`apikey.Scopes(...)`); `ApiKeys` creates keys with the plugin's default scopes; a key lasts the number of days the user types, and left empty it follows the plugin (no expiry, unless `apikey.WithExpiry` sets a default or a maximum). A finished sign-in lands on `Options.AfterSignIn` (default `/`), sign-out on `Options.AfterSignOut` (default the sign-in page). Both are fixed when the client is built and never read from a request, so no link can turn a form into an open redirect.

## Step 4 — Without JavaScript

Every form is a plain `<form method="post">` to its own page, so the flows work with scripts off. `Page` answers a post the way a server-rendered site does:

- Success: `303` to the next page (POST-redirect-GET), the session cookie on that answer.
- Failure: the page again with status `422`, the core's message for the error code above the fields, what was typed kept, and the password never echoed back. A call the core rate-limited answers `429` with `Retry-After`, as the HTTP API does.
- Something to show once (a new authenticator's QR code, the recovery codes, a new API key's secret): the page itself with status `200`, because those are never stored anywhere a redirect could fetch them from.

These need a browser: the inline confirm on a session's revoke button and on Disconnect, the password field's show button, and everything WebAuthn (passkey sign-in, adding a passkey or a security key), which is a browser API. The WebAuthn buttons stay hidden until the browser has it, so a page without scripts shows only what works. Signing out every other device ("Sign out everywhere"), renaming and removing a passkey, and removing a security key are plain forms. The provider buttons are links.

## Step 5 — Words and languages

Every word the components show is a text key, `authbrick.<component>.<word>`; `authbrick.DefaultTexts()` lists them all with their English. `Options.Texts` takes any `auth.MessageCatalog` and looks each key up in the request's locale (the user's stored locale, else `Accept-Language`), falling back to English key by key:

```go
c := authbrick.New(a, authbrick.Options{Texts: auth.Messages{
	"de": {"authbrick.signIn.title": "Anmelden", "authbrick.signIn.submit": "Weiter"},
}})
```

One `auth.Messages` map can hold both these keys and the error codes, and be passed to `auth.WithMessages` too, so the errors the forms show are translated the same way.

## Security

- **Cross-site posts.** `Handler` refuses a POST whose `Origin` the library does not trust (`403`) before anything runs. A sign-in form has no session cookie for a CSRF check to rest on, so without this a hostile page could sign a visitor into the attacker's account. Pinned by `TestHandler_OriginCheckedBeforeNext`.
- **Redirects.** Every redirect goes to a path fixed at startup; nothing in a request names a destination.
- **Secrets.** Passwords, codes, the authenticator's setup key and recovery codes are form fields or one-request values: none is ever component state, so none sits in brick's state store or reappears on a reload. `TestTwoFactor` records every state the engine saves and fails if one holds the secret, a recovery code or a password.
- **Mailed links.** A link opens a page with one button; only the POST spends the token, so a mail scanner that follows links does not use them up.
- **Revoking sessions.** The session id comes from the page, which a caller can change; the library only ever revokes the caller's own sessions (`TestAccountSessions_Revoke` tries another user's).
- **Passkeys and security keys.** The ceremony (its challenge) is kept by the plugin and named by an id; the browser sends back only that id and the credential, which must be JSON before the plugin sees it. Removing a security key asks for a current code, as removing any factor does.
- **Provider links.** A provider button's link is the provider's start route with `returnTo` set to `AfterSignIn` (or the account page, when linking), both fixed at startup. `last_method` reads lastlogin's cookie, which is a hint for the badge and decides nothing.
- **Organizations.** Every organization call acts on the caller's active organization, and the plugin checks the caller's role on each, so an id a page posts (a member, an invitation, a domain) never reaches another organization; a forged change the page did not offer is refused (`TestOrganizations_CreateSwitchInviteAccept`, `TestOrganizationInvitations_CancelOnlyYourOwn`).
- **API keys.** A new key's secret is in the response that made it and nowhere else: not in component state, not on the next load (`TestAPIKeys_SecretShownOnce`, break-verified).
- **Disconnect.** The account id comes from the page; only the caller's own linked accounts are found, anything else is "not linked", and the plugin refuses to remove an account's only way in.
- **Rate limits and lockouts** are the library's own, on every path: the components call the same operations the HTTP API does.

## The `ubauth` script global

Write your own component with the same calls. Each function takes keyword arguments; an action function returns `{"ok": True, ...}` or `{"ok": False, "code": ..., "error": ..., "status": ...}`, the error being the core's message for the code in the request's locale.

| Function | Returns or does |
|---|---|
| `has(name)` | Whether the plugin named is registered |
| `session()` | `{signedIn, user: {id, name, email, image, initials}, tasks}`; `email` is the primary email address |
| `texts(group)`, `paths()`, `app()`, `locale()`, `notice()`, `token()`, `terms_version()` | The words of a component, the paths, the app name, the request's locale, the notice a redirect carried, the token a mailed link carried, the current terms version |
| `sign_in(identifier=, password=, remember=)` | Signs in; redirects to `AfterSignIn` or the two-step page |
| `sign_up(name=, identifier=, password=, terms=)` | Creates the account |
| `forgot(identifier=)`, `reset(token=, password=)` | The two halves of a reset |
| `verify_email(token=)`, `confirm_email_change(token=)` | The mailed confirmations |
| `magic_send(identifier=)`, `magic_sign_in(token=)` | The magic link |
| `two_factor_status()`, `two_factor_enroll()`, `two_factor_pending()`, `two_factor_confirm(code=)`, `two_factor_disable(code=)`, `two_factor_regenerate(code=)`, `two_factor_verify(code=)`, `recovery_codes()` | Two-step verification; `two_factor_pending` and `recovery_codes` answer only in the request that made them |
| `update_profile(name=)`, `change_password(current=, new=)` | The account page |
| `sessions()`, `revoke_session(id=)`, `sign_out()`, `sign_out_all()` | Sessions; each row's last activity is `lastSeconds`, which `SessionList` writes in the request's language (`AccountSessions` passes `locale()`) |
| `providers(only=)`, `last_method()` | The OAuth providers in use, `[{id, name, icon, href, last}]` (`only` keeps the ids listed); the method this browser signed in with last (`"password"`, `"passkey"`, `"oauth.github"`…, or `""`) |
| `connected_accounts()`, `unlink_account(id=)` | Linked accounts `{id, provider, label, handle, connectedSeconds}` and the providers not linked yet `{provider, label, href}`; unlink one |
| `passkey_login_begin()`, `passkey_login_finish(ceremony=, credential=)` | Passkey sign-in; begin gives `{ceremony, options}` (`options` is the WebAuthn JSON for the browser), finish redirects as `sign_in` does |
| `passkeys()`, `passkey_register_begin()`, `passkey_register_finish(ceremony=, credential=, name=)`, `passkey_rename(id=, name=)`, `passkey_remove(id=)` | The account's passkeys `{id, name, createdSeconds, lastUsedSeconds, synced}` |
| `security_keys()`, `security_key_begin()`, `security_key_finish(ceremony=, credential=, name=, code=)`, `security_key_remove(id=, code=)` | `{enabled, available, keys}`; `code` is a current app or recovery code, needed once two-step is on; the first key's recovery codes are then in `recovery_codes()` |

| `orgs()`, `org_set_active(id=)`, `org_create(name=, slug=)` | The caller's organizations `{orgs: [{id, name, slug, role, active}], active}`; switch; create (then to `/organization`) |
| `org_members()`, `org_set_role(user=, role=)`, `org_remove_member(user=)` | The active organization's members `{org, role, canManage, members: [{id, name, email, initials, role, you, roles, removable, joinedSeconds}]}` (`roles`: the roles the caller may give, the current one first; empty when they may not); removing yourself leaves and goes to the account page |
| `org_invite(email=, role=)`, `org_invitations()`, `org_resend_invitation(id=)`, `org_cancel_invitation(id=)` | Invitations of the active organization `{invitations: [{id, email, role, expiresSeconds}]}` |
| `my_invitations()`, `invitation_accept(id=)`, `invitation_reject(id=)` | The invitations waiting for the caller `{invitations: [{id, org, role, expiresSeconds}]}`; accepting joins, makes it active and goes to `/organization` |
| `org_domains()`, `org_add_domain(domain=, enrollment=, role=)`, `org_update_domain(id=, enrollment=, role=)`, `org_verify_domain(id=)`, `org_remove_domain(id=)`, `org_decide_request(id=, approve=)` | `{domains: [{id, domain, verified, recordName, recordValue, enrollment, role}], requests: [{id, name, domain}]}` |
| `domain_suggestions()`, `accept_suggestion(id=)` | Organizations at the caller's email domain `{suggestions: [{id, org, domain, requested}]}`; join or ask to join (`{joined}`: true when the domain adds members at once) |
| `api_keys()`, `api_key_create(name=, days=)`, `api_key_secret()`, `api_key_revoke(id=)` | `{keys: [{id, name, hint, createdSeconds, lastUsedSeconds, expiresSeconds, disabled}]}`; `api_key_secret()` gives the new key `{id, name, secret}` in the response that made it only |

A function for a part of a plugin the app did not turn on (organization's domains without `organization.Domains`) answers as unavailable, so its component renders nothing.

`WebAuthnButton` takes the names of two actions of the component around it: `begin` returns the begin function's result with `brick.reply(...)` and `brick.skip_render()`; `finish` gets one dict with `ceremony`, `credential` and every named field inside the nearest element marked `data-ab-fields`. A finish that calls `brick.reply({"ok": True})` when it succeeds has those fields emptied.

## Try it

[`examples/brick-demo`](../../examples/brick-demo/) is the whole set in a small app on SQLite, with an outbox page for the mails:

```bash
cd examples/brick-demo
GOPRIVATE=github.com/ubgo/brick go run .   # http://localhost:8081 (DEV_SIGNIN=1 adds a development OAuth provider)
GOPRIVATE=github.com/ubgo/brick go test .  # sign up, verify, reset, magic link, end to end
```

## What is next

| Batch | Components |
|---|---|
| 4 | Admin (`AdminUsersTable`, `AdminUserDetail`, `ImpersonationBanner`) and the remaining plugins |
