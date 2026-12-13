# brick components

You will have sign-in, sign-up, password reset, email verification, magic link, two-step verification, a user menu and an account page in a [brick](#status-brick-is-not-released-yet) app, as server-rendered components that call this library's Go operations directly: no TypeScript client, no JSON API round trip from the browser, and every form works without JavaScript.

![The brick demo's sign-in page: a card with email, password, keep me signed in, forgot password, sign in, an email-me-a-link button and a create-one link, under a header with the user menu](../assets/screenshots/brick-sign-in.png)

## Status: brick is not released yet

brick (`github.com/ubgo/brick`) is not public and has no release yet, so this client is its own Go module, [`clients/brick`](../../clients/brick/), outside the repository's `go.work`, CI and Taskfile loops. It builds only with access to brick's repository. Everything else in this library is unaffected: the core never imports brick. The module is tagged like every other one (`clients/brick/v0.1.0` is the first tag); until brick has tags of its own, an app that requires it also needs the two `replace` lines from Step 1.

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
| `SignUpForm` | Name, email and a new password with a strength hint; a terms box with the terms plugin; an invite code field with the invite plugin (filled from `?invite=`; `inviteRequired` marks it required, `:invite="false"` hides it) | password |
| `ForgotPasswordForm` | Mails the reset link; answers the same whether the account exists or not | password |
| `ResetPasswordForm` | The page the reset link opens: the new password; only the POST spends the token | password |
| `VerifyEmail` | The page the verification link opens: one button confirms; with no token, or one that no longer works, a signed-in visitor gets `VerifyEmailNotice` under the message | email |
| `VerifyEmailNotice` | The kit's `Alert` while the signed-in user's address is unverified, with "Send the link again": mails a new link to the user's own unverified addresses (never one from the form), works without JavaScript, answers "try again later" (`429`) past the core's three resends an hour per address; renders nothing signed out, verified or without the email plugin, so it can sit in a shell or dashboard as it is (`compact` puts it on one line, `title` replaces the title). `AccountSettings` shows it above the profile | email |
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
| `AccountSettings` | The account page: the kit's `PageHeader` (`heading=false` leaves the header to your page, `title` replaces its title), then the sections below as evenly spaced cards, each form's action at its card's foot, each section also usable alone (the first, `VerifyEmailNotice`, only while an address is unverified); a section whose plugin is missing does not appear | (core) |
| `AccountProfile` | The display name, and the email addresses each marked Verified or Not verified (with the email plugin) | (core) |
| `AccountPassword` | Change the password (needs the current one) | password |
| `AccountSessions` | Signed-in devices, revoke one, sign out everywhere | (core) |
| `PasskeyList` | The account's passkeys: rename, remove, add one (`add` hides the form) | passkey |
| `AccountConnections` | The OAuth accounts linked to this one (the provider, the address, since when), Disconnect with an inline confirm; a provider not linked yet is a Connect link that links it. Named so because the kit's `ConnectedAccounts`, which it fills, keeps that name | oauth |

| `ApiKeys` | The account's API keys (first characters, created, last used, expires), Revoke, and a form that creates one; the new secret is shown once, in the kit's `ApiKeyCard`, and never stored | apikey |
| `InviteCodes` | The signed-in user's sign-up invite codes (uses, created, expires, Cancel while open) and a form that creates one with a number of uses and days; the new code and its link are shown once and never stored. Someone signs up with the code in `SignUpForm` | invite |
| `OrganizationSwitcher` | The active organization on a menu button for a header: the other organizations (choosing one is a form post), the organization page, the create page | organization |
| `CreateOrganizationForm` | Name and URL name of a new organization, which becomes the active one; `heading=false` drops the card's own title for a page with its own `PageHeader` | organization |
| `OrganizationSettings` | The organization page: its name as the kit's `PageHeader` (`heading=false` leaves it to your page) and the three sections below; a session with no active organization chooses one here, someone in none is offered the create page (both the kit's `EmptyState`) | organization |
| `OrganizationMembers` | Members with their role and when they joined (the kit's `MembersTable` in forms mode): a role saves as soon as it is picked (a Change button appears only without JavaScript), Remove or Leave sits in the row's "⋯" menu and asks first in a confirm dialog (a strip above the table without JavaScript). What the viewer may do comes from the plugin (`MemberActions`) or from their role; the plugin checks every change. Addresses show with `organization.MemberEmails()` | organization |
| `OrganizationInvitations` | Invite a list of addresses in one post with a role, on one row (the kit's `InviteMembers`; `max`, default 20); the pending invitations as a list, each with its role, its expiry and Resend and Cancel in its "⋯" menu | organization |
| `OrganizationDomains` | The organization's email domains with the DNS TXT record that proves each, Verify, the enrollment mode (nothing, an invitation, a suggestion to ask to join, membership) and the role, and the requests to join with Approve and Reject. Needs `organization.Domains(...)` | organization |
| `UserInvitations` | The page invitation mails link to, under the kit's `PageHeader` (`heading=false` leaves it to your page): the invitations waiting for the user as a list, Decline and Accept (joins and opens the organization) on each row, the kit's `EmptyState` when there are none, and the organizations at the user's email domain to join | organization |
| `AdminUsersTable` | Every account: search by email or name, filter by role and status, sort, pages; each row opens `AdminUserDetail`. Shown to a caller whose role may list users | admin |
| `AdminUserDetail` | One account (`?id=`): details and role, sign-in identifiers, sessions (revoke one or all), two-step (pause, resume, reset), impersonate, ban (a reason, for some hours or until unbanned) and unban, set a password, delete with a confirm box. Each action shows only when the caller's role may do it, and the plugin checks it again | admin |
| `ImpersonationBanner` | A bar while an admin acts as someone else, with Stop impersonating (back to the users list) | admin |
| `AuditLog` | The caller's own history (`scope="mine"`), or everyone's (`scope="all"`, for a role that may list users; on the user page, that user's), with a filter by event and pages | audit |
| `PhoneSignIn` | Sign in with a code texted to a number: the number, then the code; a new number makes an account (the plugin's rule) | phone |
| `PhoneNumbers` | The account's numbers: add one (a texted code proves it), resend, make primary, remove | phone |
| `UsernameField` | Set or change the username; `username_available` tells a page of your own whether one is free | username |
| `TermsAccept` | For a user who signed up before the current terms: a box to accept them (`href` links the terms) | terms |
| `Captcha` | The captcha widget inside a form whose operation the captcha plugin guards (the kit's `CaptchaField`, with `Options.Captcha`'s provider and site key). Already in `SignInForm`, `SignUpForm`, `ForgotPasswordForm`, `MagicLinkForm`, `PhoneSignIn`, `SSOSignIn` and `EmailChallengeSignIn` | captcha |
| `SSOSignIn` | Single sign-on: a work email finds the provider by its domain (or `organization` or `provider` names one), then a redirect to the identity provider (SAML's POST binding: `ContinueStep`) | sso |
| `SIWESignIn` | Sign in with an Ethereum wallet (ERC-4361): the server writes the message, the wallet signs it; hidden until the browser has a wallet. In `SignInForm` already | siwe |
| `DeviceVerify` | The page a device's code is typed on (RFC 8628): the client and its scopes, shown to the signed-in person who claimed the code, with Approve and Deny | device |
| `OAuthConsent` | The consent page of your OAuth provider: the client (name, logo, terms and privacy links), its scopes, Allow or Deny, then a redirect back to the client (a web address, or a native app's own scheme such as `com.example.app:/cb`); `choose` lets the person untick scopes | oauthprovider |
| `EmailChallengeSignIn` | Passwordless sign-in that always signs in the browser that asked: the email, then the number to pick on the approval page, a box for the mailed code, and Continue once the link was approved on any device | emailchallenge |
| `EmailChallengeApprove` | The page the challenge mail links to: who asked and from where; approve with a post (with the number, from another device); opened in the asking browser it approves at once | emailchallenge |
| `ContinueStep` | Sends the browser on to another site after an action where a redirect cannot: a form posted to an identity provider (SAML's POST binding). Submitted at once with JavaScript, one button without. In `SSOSignIn` already | (core) |

The members and invitations sections are the kit's `MembersTable` and `InviteMembers` in their `forms` mode (plain forms, every word from this library's texts): what a viewer may do to each member (the roles they may give, Remove, Leave on their own row) comes from the plugin, and Remove asks first. A form that adds something (an invitation, a domain, an API key, a phone number) empties after it succeeds with brick's `brick:submit.reset`. The invitation box takes a list (new lines, commas or semicolons, up to `max`): every address is checked on the server first (`authkit.invites`), and when one is not an address, is already pending or is over `max`, nothing is sent and each is listed under the field with its reason, the text kept; an address the plugin then refuses (already a member) stays in the box with the plugin's message while the rest are sent.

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
| ![OrganizationSettings: its name and a line under it, the members with their role and a row menu, the invite on one row (addresses, role, button) above bob's and carol's pending invitations, each with a menu holding Resend and Cancel, and a domain not yet verified with its DNS TXT record, enrollment mode, role, Verify and Remove](../assets/screenshots/brick-organization.png) | ![OrganizationSwitcher open in the header: the other organization, organization settings and create organization](../assets/screenshots/brick-organization-switcher.png) |

| New organization | API keys |
|---|---|
| ![CreateOrganizationForm: a name and a URL name](../assets/screenshots/brick-create-organization.png) | ![ApiKeys right after creating a key: the secret shown once with a copy button, the key listed by its first characters, and the create form](../assets/screenshots/brick-api-keys.png) |

| Users | One user (admin) | Impersonating |
|---|---|---|
| ![AdminUsersTable: a search box, filters for field, role, status and sort, and two users with their status, role, created and last active](../assets/screenshots/brick-admin-users.png) | ![AdminUserDetail for bob: details and role, the sign-in identifiers, his session with Revoke, two-step not set up, and the actions to impersonate, ban, set a password and delete](../assets/screenshots/brick-admin-user.png) | ![ImpersonationBanner above bob's account page: you are acting as Bob Stone, with Stop impersonating](../assets/screenshots/brick-impersonation.png) |

| Activity | Username and phone | Phone sign-in |
|---|---|---|
| ![AuditLog: an event filter and the account's events, newest first, each with when, the browser and the address](../assets/screenshots/brick-activity.png) | ![UsernameField with alice_doe saved, and PhoneNumbers with one verified primary number and the add form](../assets/screenshots/brick-identity.png) | ![PhoneSignIn after the number: the code step](../assets/screenshots/brick-phone-sign-in.png) |

| Email challenge | Approving from another device | A device's code |
|---|---|---|
| ![EmailChallengeSignIn after the email: check your mail, the number to pick, and a box for the code](../assets/screenshots/brick-email-challenge.png) | ![EmailChallengeApprove in another browser: who asked, from which browser and address, when it expires, and the number the asking page shows](../assets/screenshots/brick-email-challenge-approve.png) | ![DeviceVerify: acme-tv asks to sign in, with its scopes and the code, and Deny and Approve](../assets/screenshots/brick-device.png) |

| Wallet | Address not verified yet |
|---|---|
| ![SignInForm with Sign in with Ethereum under "or", shown because the browser has a wallet](../assets/screenshots/brick-sign-in-wallet.png) | ![AccountSettings for an account whose address is not verified: VerifyEmailNotice (a warning Alert, "Verify your email address", the address, and Send the link again) above the profile, whose email row is marked Not verified](../assets/screenshots/brick-verify-email-notice.png) |

## Step 1 — Add the module

brick's contrib modules require v0.1.0 of brick, which has no tag yet, so first copy the two `replace` lines [`clients/brick/go.mod`](../../clients/brick/go.mod) carries at the tag you require into your `go.mod` (they point that v0.1.0 at the brick commit the client requires); without them `go get` stops at `github.com/ubgo/brick@v0.1.0: unknown revision`. Then:

```bash
export GOPRIVATE=github.com/ubgo/brick   # brick is a private repository for now
go get github.com/ubgo/auth/clients/brick@latest
```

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
| `c.Apply(&bo)` | Adds the `ubgo-auth` library and brick's kit (when missing), the request's locale to every action, a session binding so a component rendered for one user is "not found" for another (when you set no `Sessions` of your own), and an `AllowRedirectHost` that lets `SSOSignIn` and `OAuthConsent` redirect to the provider or client the plugin chose for that request (after yours, when you set one) |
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
| `/admin/users`, `/admin/user` | The users list and one user (`Paths.AdminUsers`, `Paths.AdminUser`) | `AdminUsersTable`, `AdminUserDetail` |
| `/email-challenge` | The challenge link (`emailchallenge.DefaultPage`; `emailchallenge.Links` names another) | `EmailChallengeApprove` |
| `/device` | Where a device sends its user (`deviceauth.DefaultVerificationURI`) | `DeviceVerify` |
| Yours to name | The OAuth provider's consent page (`oauthprovider.ConsentPage`) | `OAuthConsent` |

The mails link to the paths the plugins are told; the defaults above match theirs.

On brick's site layer a page `content/sign-in.brick` is served at the folder URL `/sign-in/`. Set `Options.TrailingSlash` and every default path ends in a slash (`/sign-in/`, `/account/`), so no link or redirect costs a `301`; paths you set in `Options.Paths` are kept as written. brick's folder redirect keeps the query, so a mailed `/reset-password?token=…` still reaches `/reset-password/?token=…`; point the plugins' links at the slashed pages (`email.Links`, `magiclink.Links`, `invite.Links`) to save that hop too.

The organization components work with `organization.New()` as it is. Three options make them fuller: `organization.MemberEmails()` shows members' and invitees' addresses (without it a member is shown by name), `organization.MemberActions()` lets the plugin say which role changes and removals each viewer may make (without it the page decides from the viewer's role, and the plugin still checks every change), and `organization.Domains(organization.DomainsConfig{})` turns on verified domains, without which `OrganizationDomains` and the domain suggestions on the invitations page render nothing. `apikey.New` needs its scopes (`apikey.Scopes(...)`); `ApiKeys` creates keys with the plugin's default scopes; a key lasts the number of days the user types, and left empty it follows the plugin (no expiry, unless `apikey.WithExpiry` sets a default or a maximum). A finished sign-in lands on `Options.AfterSignIn` (default `/`), sign-out on `Options.AfterSignOut` (default the sign-in page). Both are fixed when the client is built and never read from a request, so no link can turn a form into an open redirect.

The admin components need `admin.New` with who may do what: `admin.AdminEmails`, `admin.AdminIDs` or granted admins for the built-in roles, or `admin.WithAuthorizer` for your own. Each action is shown when the caller's roles grant its permission (`RolesOf` and `CheckRolePermission`, read on the page), and the plugin checks it again when it runs. `AuditLog` needs `audit.New()`. `PhoneSignIn` needs `phone.Login()` and `phone.SignInWithCode()`, and a texting service (`phone.WithSMS`). The captcha plugin keeps the secret and checks the token; `Options.Captcha` gives the widget its provider and site key, and the client copies the token the form posts into the header the plugin reads (`captcha.Plugin.Header`), so a brick form is checked like any HTTP call. `SSOSignIn` calls the sso plugin by its operation id, so `clients/brick` does not import `plugin/sso` and an app without SSO links none of its SAML packages. `OAuthConsent` needs the provider's `Handler` mounted (its authorize endpoint sends the browser to the consent page) and `auth.WithSecret`, which signs the page's query.

An identity provider and an OAuth client are other sites, registered while the app runs, so no fixed `Options.RedirectHosts` can list them. `c.Apply` sets brick's `Options.AllowRedirectHost` (your own check, when you set one, is kept and asked first): it allows the one host an action of the same request chose from the plugin's records, and no other. A `native` OAuth client's redirect URI is on the app's own scheme (`com.example.app:/cb`, RFC 8252); `c.Apply` sets brick's `Options.AllowRedirectScheme` the same way (your own check kept and asked first): it allows the one scheme an action of the same request chose from the client's registration, so you list no app's scheme yourself. `SSOSignIn` and `OAuthConsent` then end in brick's redirect effect, checked by brick's open-redirect lock like every other redirect (no user part, an ASCII host, a reverse-domain scheme that is never `javascript:` or `data:`); without JavaScript it is the form post's `303`, and the browser asks the operating system to open the app. One step is no redirect and stays `ContinueStep`: SAML's POST binding (a form posted to the provider).

### On brick's site layer

A site built with `site.New` gets the same with `c.ApplySite(&siteOpts)` instead of `c.Apply`: it applies the engine options, adds `RenderOptions` to every page (`site.Options.Request`) and answers forms posted without JavaScript as `Page` does (`site.Options.OnFormPost`, below). Wrap the site's handler in `c.Handler`, and mark each page that shows a signed-in user's data `brick: {per_request: true}`, so it is rendered per visitor:

```go
so := site.Options{FS: os.DirFS("web"), Engine: brick.Options{Scripting: sc}}
c := authbrick.New(a, authbrick.Options{TrailingSlash: true})
c.ApplySite(&so)
s, err := site.New(ctx, so)
mux.Handle("/", c.Handler(s.Handler()))
```

## Step 4 — Without JavaScript

Every form is a plain `<form method="post">` to its own page, so the flows work with scripts off. `Page` answers a post the way a server-rendered site does:

- Success: `303` to the next page (POST-redirect-GET), the session cookie on that answer.
- Failure: the page again with status `422`, the core's message for the error code above the fields, what was typed kept, and the password never echoed back. A call the core rate-limited answers `429` with `Retry-After`, as the HTTP API does.
- Something to show once (a new authenticator's QR code, the recovery codes, a new API key's secret, a new invite code): the page itself with status `200`, because those are never stored anywhere a redirect could fetch them from.

On the site layer `c.OnFormPost` gives brick these answers (`ApplySite` sets it, after your own hook: your `Status` wins).

These need a browser: the inline confirm on a session's revoke button and on Disconnect, the password field's show button, and everything WebAuthn (passkey sign-in, adding a passkey or a security key), which is a browser API. The WebAuthn buttons stay hidden until the browser has it, so a page without scripts shows only what works. Signing out every other device ("Sign out everywhere"), renaming and removing a passkey, and removing a security key are plain forms. The provider buttons are links. A wallet (`SIWESignIn`) and a captcha widget need scripts, as everywhere; the button and the widget appear only when they can work. `ContinueStep` follows itself with scripts and is one more click without.

## Step 5 — Words and languages

Every word the components show is a text key, `authbrick.<component>.<word>`; `authbrick.DefaultTexts()` lists them all with their English. `Options.Texts` takes any `auth.MessageCatalog` and looks each key up in the request's locale (the user's stored locale, else `Accept-Language`), falling back to English key by key:

```go
c := authbrick.New(a, authbrick.Options{Texts: auth.Messages{
	"de": {"authbrick.signIn.title": "Anmelden", "authbrick.signIn.submit": "Weiter"},
}})
```

One `auth.Messages` map can hold both these keys and the error codes, and be passed to `auth.WithMessages` too, so the errors the forms show are translated the same way.

A role's label, wherever a component shows one (members, invitations, domains, the invitations page), is the text `authbrick.roles.<role id>`. Owner, Admin and Member have English defaults; a role your app adds (`organization.WithRoles`) gets its label the same way, for any id and in every locale, and one nobody labelled shows as its id capitalised, `_` and `-` read as spaces (`viewer` is "Viewer", `billing_admin` "Billing admin"), never as the raw id:

```go
c := authbrick.New(a, authbrick.Options{Texts: auth.Messages{
	"en": {"authbrick.roles.viewer": "Read only"},
	"de": {"authbrick.roles.viewer": "Nur lesen", "authbrick.roles.admin": "Verwaltung"},
}})
```

Your own component reads the same label with `ubauth.role_label(role)`.

An app that calls organizations something else sets one noun: `Options.OrganizationNoun: authbrick.Noun{One: "workspace"}` makes every organization text say "workspace" ("Create a workspace", "Workspace settings", "Workspaces that invited you"); `Many` and `A` override the plural and the article when `One+"s"` and "a"/"an" are wrong. It changes the English only; a translation in `Options.Texts` wins. The single sign-on text keeps "your organization's", which means the user's company there.

## Security

- **Cross-site posts.** `Handler` refuses a POST whose `Origin` the library does not trust (`403`) before anything runs. A sign-in form has no session cookie for a CSRF check to rest on, so without this a hostile page could sign a visitor into the attacker's account. Pinned by `TestHandler_OriginCheckedBeforeNext`.
- **Redirects.** Every redirect on this site goes to a path fixed at startup; nothing in a request names a destination. A redirect to another site (an identity provider, an OAuth client's redirect URI) goes only to the host the plugin chose from its own records in the same request, through brick's open-redirect lock (`TestApply_RedirectOnlyToTheChosenHost`, `TestSSOSignIn_RedirectEffect`).
- **Secrets.** Passwords, codes, the authenticator's setup key and recovery codes are form fields or one-request values: none is ever component state, so none sits in brick's state store or reappears on a reload. `TestTwoFactor` records every state the engine saves and fails if one holds the secret, a recovery code or a password.
- **Mailed links.** A link opens a page with one button; only the POST spends the token, so a mail scanner that follows links does not use them up.
- **Revoking sessions.** The session id comes from the page, which a caller can change; the library only ever revokes the caller's own sessions (`TestAccountSessions_Revoke` tries another user's).
- **Passkeys and security keys.** The ceremony (its challenge) is kept by the plugin and named by an id; the browser sends back only that id and the credential, which must be JSON before the plugin sees it. Removing a security key asks for a current code, as removing any factor does.
- **Provider links.** A provider button's link is the provider's start route with `returnTo` set to `AfterSignIn` (or the account page, when linking), both fixed at startup. `last_method` reads lastlogin's cookie, which is a hint for the badge and decides nothing.
- **Organizations.** Every organization call acts on the caller's active organization, and the plugin checks the caller's role on each, so an id a page posts (a member, an invitation, a domain) never reaches another organization; a forged change the page did not offer is refused (`TestOrganizations_CreateSwitchInviteAccept`, `TestOrganizationInvitations_CancelOnlyYourOwn`).
- **API keys.** A new key's secret is in the response that made it and nowhere else: not in component state, not on the next load (`TestAPIKeys_SecretShownOnce`, break-verified).
- **Disconnect.** The account id comes from the page; only the caller's own linked accounts are found, anything else is "not linked", and the plugin refuses to remove an account's only way in.
- **Admin actions.** A page shows an action only when the caller's role may do it, and the plugin checks the caller again on each call (no admin shortcut is used), so a forged post of an action the page did not offer is refused, and a stale session is asked to sign in again (`TestAdmin_ForgedActionRefused`, `TestAdmin_StaleSessionRefused`, break-verified). A new password is never echoed into a notice or state (`TestAdmin_SetPasswordNotInState`).
- **Audit.** `scope="mine"` reads the caller's own events through the audit plugin, which hides which admin acted; `scope="all"` goes through the admin plugin and needs the role to list users (`TestAuditLog_MineAndAll`, break-verified).
- **Captcha.** A brick call is a transport call, so the plugin checks it; the token travels in the plugin's header, whatever `WithHeader` named it (`TestCaptcha_SignIn`, break-verified).
- **SSO.** Where a sign-in lands is `AfterSignIn`; a return address posted with the form is not read (`TestSSOSignIn_OIDC`, break-verified).
- **Wallets.** The message to sign is written on the server (this site's domain and URI, a single-use nonce); the browser half sends only the address and chain. A replayed message and another wallet's signature are refused (`TestSIWESignIn_Wallet`, break-verified).
- **Devices.** A code shows its client and scopes, with Approve and Deny, only to the person who claimed it by looking it up; to anyone else it reads as not valid, the answer the plugin gives too (`TestDeviceVerify_Approve`, break-verified).
- **Consent.** The page posts back the signed query byte for byte; the plugin checks its signature, its expiry and the session it was shown to, so a query changed after signing is refused, and with `choose` only the ticked scopes are granted (`TestOAuthConsent_AllowDenyChoose`, break-verified).
- **Email challenges.** Opening the link in another browser changes nothing; approving there is a post with the number the asking page shows, and a wrong number cancels the challenge (`TestEmailChallenge_CrossDevice`, break-verified).
- **Terms.** Accepting sends the version shown; a version that is no longer current is refused, and the box is checked on the server (`TestTermsAccept`, break-verified).
- **Rate limits and lockouts** are the library's own, on every path: the components call the same operations the HTTP API does.

## The `ubauth` script global

Write your own component with the same calls. Each function takes keyword arguments; an action function returns `{"ok": True, ...}` or `{"ok": False, "code": ..., "error": ..., "status": ...}`, the error being the core's message for the code in the request's locale.

| Function | Returns or does |
|---|---|
| `has(name)` | Whether the plugin named is registered |
| `session()` | `{signedIn, user: {id, name, email, image, initials}, tasks}`; `email` is the primary email address |
| `texts(group)`, `role_label(role)`, `paths()`, `app()`, `locale()`, `notice()`, `token()`, `terms_version()` | The words of a component, a role's label (`authbrick.roles.<id>`, else the id capitalised), the paths, the app name, the request's locale, the notice a redirect carried, the token a mailed link carried, the current terms version |
| `sign_in(identifier=, password=, remember=)` | Signs in; redirects to `AfterSignIn` or the two-step page |
| `sign_up(name=, identifier=, password=, terms=, invite=)` | Creates the account; `invite=` is a code the invite plugin spends |
| `forgot(identifier=)`, `reset(token=, password=)` | The two halves of a reset |
| `verify_email(token=)`, `confirm_email_change(token=)` | The mailed confirmations |
| `email_addresses()`, `email_resend_verification()` | The signed-in user's addresses `{addresses: [{email, verified, primary}], unverified: [email]}` (empty signed out); mail a new verification link to each of the user's own unverified addresses `{sent: [email], notice}`: it takes no address, so a form cannot point it at someone else's, and a rate-limited call answers `status` 429 with a "try again later" `error` |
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
| `invites()`, `invite_create(uses=, days=)`, `invite_code()`, `invite_cancel(id=)`, `invite_query()` | `{invites: [{id, email, uses, maxUses, status, open, createdSeconds, expiresSeconds}]}` (status `pending`, `used`, `canceled`, `rejected` or `expired`); `invite_code()` gives the new code `{id, code, url}` in the response that made it only; `invite_query()` is the page's `?invite=`. `sign_up(…, invite=)` passes a code to the plugin |
| `admin_can()`, `admin_users(size=)`, `admin_user(id=)`, `admin_notice()` | What the caller's role may do (`{list, get, ban, setRole, setPassword, impersonate, delete, sessions, revoke, twoFactor…}`), a page of users (from the query: `q`, `field`, `role`, `status`, `sort`, `page`), one user with identities, sessions and two-step, and the notice an admin action left |
| `admin_ban(id=, reason=, hours=)`, `admin_unban(id=)`, `admin_set_role(id=, role=)`, `admin_revoke_session(id=, session=)`, `admin_revoke_sessions(id=)`, `admin_two_factor(id=, do=)`, `admin_set_password(id=, password=)`, `admin_remove(id=)`, `admin_impersonate(id=)` | The admin actions; `do` is `pause`, `resume` or `reset`; removing goes back to the list, impersonating to `AfterSignIn` |
| `impersonation()`, `stop_impersonating()` | `{active, name}`; stop, back to the users list |
| `audit_events(scope=, user=, size=, types=)` | `{events: [{type, typeText, ok, atSeconds, browser, os, ip, actor, subject…}], types, page, pages…}` |
| `phone_signs_in()`, `phone_send_code(phone=)`, `phone_sent()`, `phone_sign_in(phone=, code=)` | Phone sign-in; `phone_sent()` is the number a code was just texted to, in that response only |
| `phone_numbers()`, `phone_add(phone=)`, `phone_verify(phone=, code=)`, `phone_resend(phone=)`, `phone_remove(phone=)`, `phone_primary(phone=)` | The account's numbers |
| `username()`, `username_available(username=)`, `username_set(username=)` | The username |
| `terms_pending()`, `terms_accept(version=)` | Whether the caller has the current terms to accept; accept them |
| `captcha(op=)` | `{show, provider, siteKey, action, name}` for a form posting to `op`; a call given `captcha=` passes the token on |
| `sso_signs_in()`, `sso_sign_in(email=, organization=, provider=)` | SSO; stores the step to the identity provider |
| `siwe_begin(address=, chainId=)`, `siwe_verify(message=, signature=)` | The wallet sign-in; begin gives `{message}` to sign |
| `device()`, `device_decide(code=, decision=)` | The code in `?user_code=`, `{state, client, scope, signedIn}`; `decision` is `approved` or `denied` |
| `consent()`, `consent_answer(query=, accept=, scopes=)` | The client and scopes of the consent page's query; the answer, with the step back to the client |
| `challenge_start(identifier=)`, `challenge_started()`, `challenge_finish(otp=)`, `challenge()`, `challenge_approve(token=, match=)` | The email challenge: start, the step to show, finish (with the mailed code, or once approved); the approval page's context, and approving |
| `continue_step()` | The step an action stored, `{action, fields}`, with `host` |

A function for a part of a plugin the app did not turn on (organization's domains without `organization.Domains`) answers as unavailable, so its component renders nothing.

`WebAuthnButton` takes the names of two actions of the component around it: `begin` returns the begin function's result with `brick.reply(...)` and `brick.skip_render()`; `finish` gets one dict with `ceremony`, `credential` and every named field inside the nearest element marked `data-ab-fields`. A finish that calls `brick.reply({"ok": True})` when it succeeds has those fields emptied.

## Try it

[`examples/brick-demo`](../../examples/brick-demo/) is the whole set in a small app on SQLite, with an outbox page for the mails:

```bash
cd examples/brick-demo
GOPRIVATE=github.com/ubgo/brick go run .   # http://localhost:8081 (DEV_SIGNIN=1 adds a development OAuth provider)
GOPRIVATE=github.com/ubgo/brick go test .  # sign up, verify, reset, magic link, admin, phone, email challenge, device, end to end
```

## What is next

Every plugin with screens has its components. When brick is released, its pseudo-versions become tags, and `clients/brick` and the demo join the root `go.work` and the full test run.
