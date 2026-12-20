# OAuth: sign in with Google, GitHub or any OpenID Connect issuer

You will have "Sign in with Google" and "Sign in with GitHub" (or Okta, Auth0, Keycloak, Entra ID, Zitadel, or anything else that speaks OpenID Connect) next to your existing sign-in, with accounts linked safely to users who already exist, a settings page that links and unlinks providers, and, if you need it, the provider's tokens kept so your app can call its API for the user later.

## Before you start

- [Install](../start/install.md) and [First app](../start/first-app.md): an app with `auth.New`, a database and the HTTP handler mounted at `/auth`.
- The plugin is `github.com/ubgo/auth/plugin/oauth`, in the core module, so there is nothing extra to `go get`. Its README is the [reference](../../plugin/oauth/README.md) for every option, route, column and error.
- Four runnable programs back this guide. [`examples/oauth`](../../examples/oauth/) signs in with GitHub, Google or an OIDC issuer from environment variables. [`examples/oauth-link-and-tokens`](../../examples/oauth-link-and-tokens/) runs a small OpenID Connect issuer in the same process, so linking, unlinking and stored tokens can be tried with curl and no provider account; its transcript is the one in Steps 4 to 7. [`examples/oauth-native`](../../examples/oauth-native/) runs an issuer that signs ID tokens, for Steps 8 to 10: sign-in from a native app, the error page, flow data and the provider logout. [`examples/oauth-providers`](../../examples/oauth-providers/) is Steps 12, 14 and 15: a hand-written provider, a goth one, a broken issuer and explicit sign-up, tested against fake providers on `httptest`.
- The flow in one paragraph: the browser opens `/auth/oauth/<provider>/start`, which redirects to the provider with a PKCE challenge and a single-use `state`, and binds that state to the browser in a cookie. The provider sends the browser back to `/auth/oauth/<provider>/callback?code=…&state=…`. The callback checks the state against the cookie, trades the code for the person's profile, finds or creates the user, issues a session and redirects to `returnTo`. Nothing in that dance is signed by the app; the state row in the database and the cookie are what tie it together.

## Step 1 — Register the app at the provider

Every provider asks for a redirect URL (also called a callback URL or redirect URI) and gives back a client id and a client secret. The URL the plugin uses is your base URL plus [`/auth`](ds:block?id=defaultmountprefix-4xrrxrkb) plus `/oauth/<provider>/callback`, where `<provider>` is the route segment in the table below. Register exactly that string; providers compare it byte for byte.

| Provider | Where | Route segment | Redirect URL to register | Scopes the plugin asks for |
|---|---|---|---|---|
| Google | Google Cloud console, APIs & Services, Credentials, Create credentials, OAuth client ID, type Web application, "Authorized redirect URIs" | `google` | `https://app.example.com/auth/oauth/google/callback` | `openid email profile` |
| GitHub | Settings, Developer settings, OAuth Apps, New OAuth App, "Authorization callback URL" | `github` | `https://app.example.com/auth/oauth/github/callback` | `read:user user:email` |
| An OpenID Connect issuer | The issuer's admin console: create a confidential web client, add the redirect URI, note the issuer URL | the name you give `oauth.OIDC` | `https://app.example.com/auth/oauth/<name>/callback` | `openid email profile` |

The plugin reads no environment variables; how the client id and secret reach your program is your choice. `examples/oauth` reads `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` and `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, and offers only the providers whose variables are all set:

<!-- ds:block id=providersfromenv-tyx5rn7w -->
**providersFromEnv** · [`examples/oauth/main.go:122-134`](../../examples/oauth/main.go#L122-L134)

```go
func providersFromEnv(getenv func(string) string) []oauth.Provider {
	var out []oauth.Provider
	if id, secret := getenv(envGitHubID), getenv(envGitHubSecret); id != "" && secret != "" {
		out = append(out, oauth.GitHub(id, secret))
	}
	if id, secret := getenv(envGoogleID), getenv(envGoogleSecret); id != "" && secret != "" {
		out = append(out, oauth.Google(id, secret))
	}
	if iss, id, secret := getenv(envOIDCIssuer), getenv(envOIDCID), getenv(envOIDCSecret); iss != "" && id != "" && secret != "" {
		out = append(out, oauth.OIDC(oidcProviderName, iss, id, secret))
	}
	return out
}
```
<!-- /ds:block hash=c5d0f5 -->

The callback URL the plugin builds, spelled out so the program can print it at start:

<!-- ds:block id=callbackurl-k2jdtdxn -->
**callbackURL** · [`examples/oauth/main.go:140-142`](../../examples/oauth/main.go#L140-L142)

```go
func callbackURL(provider string) string {
	return baseURL + authPrefix + "/" + oauth.PluginName + "/" + provider + "/callback"
}
```
<!-- /ds:block hash=bdce26 -->
<!-- /ds:block --> Providers accept a plain `http://localhost` redirect URL for development only; production is HTTPS, and the session cookie requires it anyway.

Check: the provider console shows the redirect URL with the right scheme, host, port and path, and no trailing slash.

## Step 2 — Wire the plugin

Pass the providers to `oauth.New`. The constructors are one line each:

<!-- ds:block id=google-gp5b6e58 -->
**Google** · [`plugin/oauth/provider.go:953-959`](../../plugin/oauth/provider.go#L953-L959)

```go
func Google(clientID, clientSecret string) *OAuth2 {
	return &OAuth2{
		ID: "google", DisplayName: "Google", ClientID: clientID, ClientSecret: clientSecret,
		AuthURL: GoogleAuthURL, TokenURL: GoogleTokenURL, Scopes: openIDScopes(),
		FetchProfile: GoogleProfile(GoogleUserInfoURL),
	}
}
```
<!-- /ds:block hash=c8822c -->

<!-- ds:block id=github-xhq2md6c -->
**GitHub** · [`plugin/oauth/provider.go:1115-1121`](../../plugin/oauth/provider.go#L1115-L1121)

```go
func GitHub(clientID, clientSecret string) *OAuth2 {
	return &OAuth2{
		ID: "github", DisplayName: "GitHub", ClientID: clientID, ClientSecret: clientSecret,
		AuthURL: GitHubAuthURL, TokenURL: GitHubTokenURL, Scopes: []string{"read:user", "user:email"},
		FetchProfile: GitHubProfile(GitHubAPIURL),
	}
}
```
<!-- /ds:block hash=f2d295 -->

<!-- ds:block id=oidc-eb7uu7dy -->
**OIDC** · [`plugin/oauth/oidc.go:155-158`](../../plugin/oauth/oidc.go#L155-L158)

```go
func OIDC(name, issuer, clientID, clientSecret string) *OIDCProvider {
	return &OIDCProvider{ID: name, Issuer: strings.TrimSuffix(issuer, "/"), ClientID: clientID, ClientSecret: clientSecret,
		Scopes: openIDScopes()}
}
```
<!-- /ds:block hash=a6d9d6 -->

The example wires one OpenID Connect provider named `corp` and keeps its tokens (Step 7); drop `oauth.StoreTokens` if you only need sign-in:

<!-- ds:block id=newoauth-8n39pfue -->
**newOAuth** · [`examples/oauth-link-and-tokens/main.go:146-151`](../../examples/oauth-link-and-tokens/main.go#L146-L151)

```go
func newOAuth(issuer string, key []byte) *oauth.Plugin {
	return oauth.New(
		oauth.WithProviders(oauth.OIDC(providerName, issuer, issuerClientID, issuerClientSecret)),
		oauth.StoreTokens(key),
	)
}
```
<!-- /ds:block hash=1ab790 -->

<!-- ds:block id=newauth-k25sawzu -->
**newAuth** · [`examples/oauth-link-and-tokens/main.go:156-166`](../../examples/oauth-link-and-tokens/main.go#L156-L166)

```go
func newAuth(db *sql.DB, m email.Mailer, oa *oauth.Plugin) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(
			email.New(email.Login(), email.Recover(), email.WithMailer(m)),
			password.New(),
			oa,
		),
	)
}
```
<!-- /ds:block hash=521eb9 -->

`examples/oauth` wires the same three plugins with real providers:

<!-- ds:block id=newauth-rx9h4u84 -->
**newAuth** · [`examples/oauth/main.go:150-160`](../../examples/oauth/main.go#L150-L160)

```go
func newAuth(db *sql.DB, m email.Mailer, providers []oauth.Provider) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(
			email.New(email.Login(), email.Recover(), email.WithMailer(m)),
			password.New(),
			oauth.New(oauth.WithProviders(providers...)),
		),
	)
}
```
<!-- /ds:block hash=a63432 -->

The plugin works on its own, but the `email` plugin is what makes Step 5 possible: a provider that vouches for an address someone already verified signs in to that account instead of making a second one. `auth.WithBaseURL` is required unless you set `oauth.CallbackURL`, because the callback URL is built from it.

Check: `auth.New` returns no error. It refuses an empty provider list ("oauth: no providers"), a provider name that is not `^[a-z][a-z0-9_]{0,30}$`, a missing base URL ("oauth: callback URLs need auth.WithBaseURL or oauth.CallbackURL") and a `StoreTokens` key that is not 32 bytes ("oauth: StoreTokens needs a 32-byte key").

## Step 3 — Put a sign-in link on the page

The start route is a plain `GET`, so it is a link, not a form. `returnTo` is where the browser lands after sign-in: a path on your site, an absolute URL on an origin `auth.WithTrustedOrigins` lists, or a deep link back into a native app whose scheme is listed (`auth.WithTrustedOrigins("myapp://")`; see the [mobile apps guide](../integrations/mobile-apps.md)).

<!-- ds:block id=homepage-snyhvk6q -->
**homePage** · [`examples/oauth-link-and-tokens/main.go:182-187`](../../examples/oauth-link-and-tokens/main.go#L182-L187)

```go
var homePage = template.Must(template.New("home").Parse(`<!doctype html>
<title>OAuth: link and tokens</title>
{{if .User}}<p>Signed in as {{.User}}.</p>
<p><a href="/auth/oauth/corp/start?link=true&returnTo=/tokens">Link corp</a> · <a href="/auth/oauth/accounts">Linked accounts</a> · <a href="/tokens">Provider tokens</a></p>
{{else}}<p><a href="/auth/oauth/corp/start?returnTo=/me">Sign in with corp</a></p>
{{end}}`))
```
<!-- /ds:block hash=069583 -->

The input the start route reads from the query string:

<!-- ds:block id=startrequest-q2z8uxqk lines=1-39 -->
**StartRequest** · [`plugin/oauth/oauth.go:1603-1641`](../../plugin/oauth/oauth.go#L1603-L1641)

```go
type StartRequest struct {
	// ReturnTo is a path on this site to land on after sign-in.
	ReturnTo string `json:"returnTo,omitempty"`
	// Link, when LinkFlag, links the provider to the signed-in user instead
	// of signing in. A string because it arrives in a URL query. The caller
	// must hold a fresh session of their own (auth.CheckFresh), at the start
	// and again at the callback: a session past the fresh window, an API key
	// or an admin acting as the user must not add a way in of their own.
	Link string `json:"link,omitempty"`
	// Prompt is forwarded to a ParamsProvider as the prompt parameter
	// (select_account, consent, login, none).
	Prompt string `json:"prompt,omitempty"`
	// LoginHint is forwarded as login_hint, to pre-fill the account.
	LoginHint string `json:"loginHint,omitempty"`
	// MaxAge is forwarded as the OpenID Connect max_age: the most seconds
	// since the person last actively authenticated at the provider, a
	// non-negative decimal integer ("0" asks the provider to authenticate
	// them now, even when it holds a session of its own). A string because
	// it arrives in a URL query. It needs a ParamsAllowLister, which *OAuth2
	// and *OIDCProvider are (ErrRequestParams otherwise, rather than dropped
	// silently); anything but digits, or a max_age also given in Params, is
	// ErrBadParam. Like Prompt it is a request: the provider decides, and the
	// callback does not read an auth_time claim (Google sends none unless an
	// app asks for it with the claims parameter).
	MaxAge string `json:"maxAge,omitempty"`
	// Scopes are extra scopes, space-separated, each listed in the
	// provider's OptionalScopes; for incremental authorization.
	Scopes string `json:"scopes,omitempty"`
	// Params are extra authorization parameters as a query string
	// ("display=popup&ui_locales=de"), each named in the provider's
	// OptionalParams (ErrBadParam otherwise). A string because it arrives in a
	// URL query; at most maxFlowDataLength characters.
	Params string `json:"params,omitempty"`
	// Data is carried through the flow untouched and handed back in
	// CallbackResult.Data: a referral code, an analytics source. At most
	// maxFlowDataLength characters. It comes from the client, so the app
	// treats it as untrusted input.
	Data string `json:"data,omitempty"`
	// ErrorTo is a path on this site a failed callback redirects to, with
```
<!-- /ds:block hash=a48bc0 -->

The last two fields, `Delivery` and `Challenge`, start a sign-in [without a cookie](#sign-in-without-a-cookie-deliveryhandoff).

Check: `GET /auth/oauth/corp/start?returnTo=/me` answers `302` to the provider, with a `__Host-auth_flow` cookie. A `returnTo` that is neither a path nor a trusted origin (`https://evil.example`, `//evil.example`) answers `400 oauth.bad_return_to`.

A page that draws one button per provider need not hard-code the list: `GET /auth/oauth/providers` answers every configured provider's id (the route segment of its start link) and display name, in configuration order, and nothing secret: `{"providers":[{"id":"google","name":"Google"},{"id":"corp","name":"corp"}]}`. A provider that names an icon key or is a development stand-in adds `"icon"` and `"development"` to its entry (Step 18); one that does neither is listed as shown. Every preset sets a display name (`Google`, `GitHub`, `Hugging Face`, `Amazon Cognito`, …); set `DisplayName` on your own `*oauth.OAuth2` or `*oauth.OIDCProvider` (`"Acme SSO"`), or the id is used. From Go, [`(*Plugin).Providers()`](ds:block?id=plugin-providers-q4wm8xkn) returns the same list. A provider an administrator sets up while the app runs (Step 22) is listed only while it is set up.

The plugin also offers those buttons itself to pages that render sign-in methods, the ready-made [authui pages](../integrations/ready-made-pages.md) among them: it implements `authhttp.UIMethod`, and [`(*Plugin).SignInMethods()`](ds:block?id=oauth-signinmethods-8kd3wv5q) lists one `authhttp.SignInMethod` per provider in configuration order, with ID `oauth.<provider>`, Kind `oauth`, label "Continue with <display name>" and the provider's `GET` start route. A provider `SkipBrokenProviders` left out, or whose start operation `auth.WithDisabledOperations` switched off, gets no button. An app that wants another label passes its own method with the same ID to `authui.Methods`, which replaces the plugin's in place.

<!-- ds:block id=providerinfo-x2kt7wnq -->
**ProviderInfo** · [`plugin/oauth/display.go:61-68`](../../plugin/oauth/display.go#L61-L68)

```go
type ProviderInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Icon is the key of the provider's mark, "" when it names none.
	Icon string `json:"icon,omitempty"`
	// Development is true for a development stand-in only.
	Development bool `json:"development,omitempty"`
}
```
<!-- /ds:block hash=50a5bf -->

### Sign in without a cookie: delivery=handoff

A browser app that keeps no session cookie (bearer tokens in the page) starts the same link with `delivery=handoff` and, to bind the result to itself, `challenge` = base64url(SHA-256(verifier)) of a random verifier it keeps: `/auth/oauth/google/start?delivery=handoff&challenge=…&returnTo=/`. The callback then sets no cookie and lands on `returnTo` with a single-use code in the fragment (`/#handoff=…`), which the page redeems at `POST /auth/redeem` with `{"code": "…", "verifier": "…"}` for its tokens; the [sessions guide](../concepts/sessions.md#redirect-sign-ins-without-a-cookie-withredirecthandoff) has the exchange. The choice travels in the flow's state, so the callback needs nothing more. It needs [`auth.WithRedirectHandoff`](ds:block?id=opt-withredirecthandoff-2nk7wq4x) (or `auth.WithTokenDelivery`, under which every sign-in hands off even without `delivery`); without it the start answers `auth.handoff_unavailable`. Any other `delivery` value, and a `challenge` without `delivery=handoff`, answer `oauth.bad_delivery`, and a malformed challenge `auth.handoff_challenge_invalid`, all before the provider is visited. [`oauth.DeliveryHandoff`](ds:block?id=oauth-deliveryhandoff-5kq8wn3x) names the value in Go. Linking a provider and re-authenticating with one check the callback's session against the one that started them, so a page without a cookie cannot finish them yet; a provider check can (Step 22b).

Check: `TestRedirectHandoff_OAuthStartAsksForIt` and `TestRedirectHandoff_DevProvider` in `integration`.

## Step 4 — Follow the flow once with curl

With `examples/oauth-link-and-tokens` running (`cd examples && go run ./oauth-link-and-tokens`), a person signs up with a password first, so the next step has an account to link to:

```sh
curl -s -c cookies.txt -X POST localhost:8081/auth/password/sign-up -H 'Origin: http://localhost:8081' \
  -d '{"identifier":"alice@example.com","password":"correct horse battery staple","name":"Alice"}'
```

```json
{"user":{"id":"usr_mls7ilfozcgjpyjf5heput75","name":"Alice","image":""},"verificationRequired":false,"secondFactorRequired":false}
```

Starting a flow sends the browser to the provider with the PKCE challenge and the state, and binds the state to this browser in the flow cookie:

```sh
curl -si -b cookies.txt -c cookies.txt 'localhost:8081/auth/oauth/corp/start?link=true&returnTo=/tokens'
```

```text
HTTP/1.1 302 Found
Location: http://localhost:8083/authorize?client_id=dev-client&code_challenge=qya4AMF5K4tDpQa9O90HWGkXRSOIxM_lwVCL8CLCofs&code_challenge_method=S256&redirect_uri=http%3A%2F%2Flocalhost%3A8081%2Fauth%2Foauth%2Fcorp%2Fcallback&response_type=code&scope=openid+email+profile&state=VoEDr_NCNQFdYkf8OMEW0OQbeKh3ZCbydkndDvsHMlM
Set-Cookie: __Host-auth_flow=VoEDr_NCNQFdYkf8OMEW0OQbeKh3ZCbydkndDvsHMlM; Path=/; Expires=Tue, 06 Oct 2026 06:33:18 GMT; HttpOnly; Secure; SameSite=Lax
```

The development issuer consents at once and sends the browser back to the registered callback with a code and the same state:

```sh
curl -si 'http://localhost:8083/authorize?client_id=dev-client&…&state=VoEDr_NCNQFdYkf8OMEW0OQbeKh3ZCbydkndDvsHMlM'
```

```text
HTTP/1.1 302 Found
Location: http://localhost:8081/auth/oauth/corp/callback?code=the-code&state=VoEDr_NCNQFdYkf8OMEW0OQbeKh3ZCbydkndDvsHMlM
```

The callback exchanges the code, links or signs in, and redirects to `returnTo`. A link flow (this one, `link=true`) does not issue a new session: the person is already signed in.

```sh
curl -si -b cookies.txt -c cookies.txt 'localhost:8081/auth/oauth/corp/callback?code=the-code&state=VoEDr_NCNQFdYkf8OMEW0OQbeKh3ZCbydkndDvsHMlM'
```

```text
HTTP/1.1 302 Found
Location: /tokens
Set-Cookie: __Host-auth_flow=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax
```

The same callback URL opened in another browser, one without the flow cookie, is refused. That is the defence against login CSRF: nobody can hand you a link that signs you in to their account.

```json
{"error":{"code":"oauth.state_invalid","message":"This sign-in link has expired. Start again."}}
```

Through the Go API the same flow is two operations, run the way a transport runs them: `a.Operation(oauth.StartEndpoint("corp"))` then `a.Operation(oauth.CallbackEndpoint("corp"))`, each through `Invoke` with a request context from `a.WithRequest`. The callback's `Flow` field must carry the state the start bound. Most apps never do this; the HTTP routes are the flow.

Check: after the callback the browser has a session cookie (sign-in flow) or still has its old one (link flow), and lands on `returnTo`.

## Step 5 — Understand who the callback signs in

The callback decides whose account this is, in this order. It never guesses from an address the provider has not verified.

1. The provider account (`provider`, `subject`) is already linked: that user signs in. The stored tokens are replaced.
2. The flow was a link flow (`link=true`): the provider account is linked to the user who started it, who must still be the signed-in user at the callback, on a fresh session of their own (`auth.CheckFresh`; otherwise `auth.fresh_session_required`, `auth.api_key_refused` or `auth.impersonation_refused`).
3. The provider says the address is verified, and the address is a verified identity of an existing user: the account is linked to that user and they sign in. Both sides verified, never one.
4. The address matches an identity but either side is unverified (or `NoImplicitLinking` is set, or the provider started the sign-in): `409 oauth.account_exists`. The person signs in the usual way and links from settings. The `ValidateProfile` hooks see the refusal first as [`ActionLinkRefused`](ds:block?id=oauth-actionlinkrefused-4mx9qw2k), with the address's owner as `UserID`, so the app can alert on it or answer with its own error (an `*auth.Error` a hook returns replaces the code); the flow is refused whatever they answer.
5. Otherwise a new user is created, with the provider's name and picture, and the address as an identity when the app has the `email` plugin (verified when the provider says so).

The result of a callback, which the Go API returns and the HTTP transport turns into a redirect:

<!-- ds:block id=callbackresult-2a98g7rq -->
**CallbackResult** · [`plugin/oauth/oauth.go:1713-1741`](../../plugin/oauth/oauth.go#L1713-L1741)

```go
type CallbackResult struct {
	User auth.UserView `json:"user"`
	// Created is true when the callback created the user.
	Created bool `json:"created"`
	// Linked is true when the callback linked the provider to the signed-in
	// user.
	Linked     bool   `json:"linked"`
	RedirectTo string `json:"redirectTo"`
	// SecondFactorRequired is true when the session is pending a second
	// factor; the app page at RedirectTo asks for it.
	SecondFactorRequired bool `json:"secondFactorRequired"`
	// EmailVerificationRequired is true when VerifyEmailBeforeSignIn held
	// the sign-in: the user exists, no session was issued, and RedirectTo
	// carries `?error=oauth.email_not_verified`.
	EmailVerificationRequired bool       `json:"emailVerificationRequired,omitempty"`
	Token                     auth.Token `json:"-"`
	// Data is what the start request carried in StartRequest.Data; empty
	// for an id-token sign-in.
	Data string `json:"data"`
	// ServerContext is what the WithServerContext functions returned at
	// the start: server-set values, never sent to the client (json "-"), read
	// by an After hook on the callback.
	ServerContext map[string]string `json:"-"`
	// Reauthentication is the outcome of a re-authentication callback
	// (EndpointReauthenticate), nil for every other flow: the session is
	// fresh, or the second factor is due with a ticket. No session is
	// issued and Token stays empty; RedirectTo carries ParamReauth.
	Reauthentication *auth.Reauthentication `json:"reauthentication,omitempty"`
}
```
<!-- /ds:block hash=b893cb -->

Case 3 is the implicit link, and it is a policy you can tighten or loosen. `oauth.NoImplicitLinking()` turns it off: a verified match is `409 oauth.account_exists` too, and every link is made from settings by a signed-in person. `oauth.TrustedProviders("corp")` goes the other way for one provider: its addresses count as verified even when the profile does not say so, for an issuer you know verifies every address it returns (a company directory). Never a multi-tenant Microsoft app (`oauth.Microsoft("common", …)`, `organizations`, `consumers`): anyone can create an Entra tenant and set a user's address to someone else's, so `auth.New` refuses that pair with `oauth.ErrTrustedAnyTenant`, and a provider source that gives one is ignored. The local identity must still be verified either way. [`examples/oauth-rules`](../../examples/oauth-rules) picks one of the three from `LINKING`:

<!-- ds:block id=oauthrules-linkingrules-7mq2xk4v -->
**linkingRules** · [`examples/oauth-rules/main.go:157-170`](../../examples/oauth-rules/main.go#L157-L170)

```go
func linkingRules(mode linkingMode) ([]oauth.Option, error) {
	switch mode {
	case linkDefault:
		// Both sides verified links; anything less is 409 oauth.account_exists.
		return nil, nil
	case linkStrict:
		// Every link is deliberate: even a verified match is refused.
		return []oauth.Option{oauth.NoImplicitLinking()}, nil
	case linkTrusted:
		// corp's addresses count as verified even without email_verified.
		return []oauth.Option{oauth.TrustedProviders(providerName)}, nil
	}
	return nil, fmt.Errorf("%s=%q: want %q, %q or unset", envLinking, mode, linkStrict, linkTrusted)
}
```
<!-- /ds:block hash=b96d8b -->

Try it: `go run ./oauth-rules`, sign Alice up with a password and verify her address, then sign in through the development issuer as `alice-unflagged` (`409 oauth.account_exists`) and as `alice` (`302 /me`, her password account's user id). The [example's README](../../examples/oauth-rules/README.md#linking-by-email) has the transcript.

### When a provider address is reused or renamed

The provider's subject is the account; the address is only what the provider says about it today. Two things follow for an app that grants rights by address (an allow-list, an admin list).

- **A reused address.** A workspace gives a departed person's address to someone new. The newcomer's account is a new subject with a verified address that is an existing user's, so case 3 links it to the old user, rights included. `NoImplicitLinking()` refuses that link (case 4), and the hooks see [`ActionLinkRefused`](ds:block?id=oauth-actionlinkrefused-4mx9qw2k) so the app can tell the person and alert. An address that no user holds yet, an invited one for instance, still signs up.
- **A renamed address.** The same subject comes back with another address (a rename, or the subject moved with an address). Case 1 signs it in whatever address it brings. [`RefuseAddressChange(providers...)`](ds:block?id=oauth-refuseaddresschange-6qp3wm8k) refuses it with [`403 oauth.address_changed`](ds:block?id=oauth-erraddresschanged-5kq8wn3t) (its own code, so the error page can explain it), before any hook or write. [`OnAddressChange(fn)`](ds:block?id=oauth-onaddresschange-2vk8nq4w) hears of every change, refused or let through, as an [`AddressChangeEvent`](ds:block?id=oauth-addresschangeevent-8tw2nk5q) with the provider, subject, user, the recorded and the new address; it runs after the call's transaction ended, so the audit row it writes survives the refusal. Alone it lets the change through and records the new address. An operator who confirms a refused change calls [`SetAccountEmail(ctx, accountID, addr)`](ds:block?id=oauth-setaccountemail-9wq4mk7n) (and updates the user's own addresses), after which the account signs in again. `ProfileEvent.LinkedEmail` gives a `ValidateProfile` hook the recorded address too, for a rule of its own.

A change of letter case or spaces is no change, an address the provider withholds is no change, and a link flow by the signed-in owner confirms the new address. Re-authentication is held to the same rule. Tests: `TestOAuthAddressChange_Refused`, `TestOAuthAddressChange_ReportOnly`, `TestOAuthAddressChange_LinkFlowConfirms`, `TestOAuthAddressChange_Reauthentication`, `TestOAuthNoImplicitLinking_RefusalReachesTheHook` (integration).

Check: in `examples/oauth`, `TestOAuth_VerifiedAddressLinksToTheExistingAccount` walks cases 3 and 4; in `examples/oauth-rules`, `TestRules_DefaultLinksOnlyWhenBothSidesAreVerified`, `TestRules_StrictNeverLinksByEmail` and `TestRules_TrustedProviderLinksAnUnflaggedAddress` walk the three linking rules.

## Step 6 — Link and unlink from settings

Linking is the start route with `link=true`, opened by a signed-in user. The transcript in Step 4 was a link flow; afterwards the account list has the provider:

```sh
curl -s -b cookies.txt localhost:8081/auth/oauth/accounts
```

```json
{"accounts":[{"id":"acc_ngza72ednj6roq33jzwdc6a4","provider":"corp","email":"carol@example.com","createdAt":"2026-10-06T06:23:18.15981Z","scopes":[]}]}
```

Each account carries `scopes`, the scopes the provider said it granted at the last exchange or refresh (kept with `oauth.StoreTokens`, `[]` otherwise; this development issuer names none), so a settings page can tell whether to ask for more with `/start?link=true&scopes=…`. Tokens never appear in the list.

Another user who tries to link the same provider account is refused:

```sh
# dave signed up with a password in his own browser (dave.txt), then ran start?link=true and the consent step
curl -si -b dave.txt 'localhost:8081/auth/oauth/corp/callback?code=the-code&state=…'
```

```text
HTTP/1.1 409 Conflict
{"error":{"code":"oauth.linked_elsewhere","message":"This provider account is linked to another user."}}
```

Unlinking is a `POST` with the provider name. The core refuses to remove the last way into an account (`409 auth.last_sign_in_method`), so a user who has only this provider must add a password or another provider first. Unlinking twice is `404 oauth.not_linked`.

```sh
curl -s -b cookies.txt -X POST localhost:8081/auth/oauth/unlink -H 'Origin: http://localhost:8081' -d '{"provider":"corp"}'
curl -s -b cookies.txt localhost:8081/auth/oauth/accounts
curl -s -b cookies.txt -X POST localhost:8081/auth/oauth/unlink -H 'Origin: http://localhost:8081' -d '{"provider":"corp"}'
curl -s -b cookies.txt localhost:8081/tokens
```

```json
{"ok":true}
{"accounts":[]}
{"error":{"code":"oauth.not_linked","message":"Not found."}}
{"error":{"code":"oauth.no_tokens","message":"No provider tokens are stored for this account."}}
```

From Go, for the signed-in user of the request in `ctx`:

<!-- ds:block id=plugin-unlink-x4mcynf2 -->
**Plugin.Unlink** · [`plugin/oauth/oauth.go:3007-3010`](../../plugin/oauth/oauth.go#L3007-L3010)

```go
func (p *Plugin) Unlink(ctx context.Context, provider string) error {
	_, err := p.unlink.Call(ctx, UnlinkRequest{Provider: provider})
	return err
}
```
<!-- /ds:block hash=d730af -->

And for any user, for an admin page:

<!-- ds:block id=plugin-accounts-2c9y8gse -->
**Plugin.Accounts** · [`plugin/oauth/oauth.go:2888-2899`](../../plugin/oauth/oauth.go#L2888-L2899)

```go
func (p *Plugin) Accounts(ctx context.Context, userID string) ([]Account, error) {
	var row Account
	out := []Account{}
	err := p.core.Each(ctx, p.core.Select().Columns(accountBindings(&row)...).From(TableAccount).
		Where(sqlb.Eq(AccountUserID, userID)).Order(sqlb.OrderBy(AccountCreated, sqlb.SortAsc), sqlb.OrderBy(AccountID, sqlb.SortAsc)),
		func() error {
			row.Scopes = strings.Fields(row.scope)
			out = append(out, row)
			return nil
		})
	return out, err
}
```
<!-- /ds:block hash=abc920 -->

A person may link two accounts of one provider (two GitHub accounts); `/auth/oauth/accounts` lists both with their ids, and `{"provider":"github","accountId":"acc_…"}` unlinks the one named (`Plugin.UnlinkAccount` from Go). Without an id the oldest goes, and an id that is not the caller's own is `404 oauth.not_linked`, the same answer as a provider never linked.

Check: `GET /auth/oauth/accounts` lists the provider after a link and not after an unlink.

### Confirm it is still you with a linked provider

Use this when a user who signs in only with a provider (no password, no passkey) hits a change that needs a recent sign-in, `auth.fresh_session_required` on unlink, an address change or account deletion. Signing in again would start a second session; this proves the user on the session they hold, as [password and passkey re-authentication](../concepts/sessions.md#prove-it-is-still-you-re-authentication) do, by a round trip to a provider account already linked to them.

The start is a `POST` from the signed-in page, so the origin check stops another site from starting one, and it answers the provider URL as JSON instead of redirecting (a `fetch` would follow a redirect); the page then navigates to it:

<!-- ds:block id=oauth-endpointreauthenticate-6qv3mx8k -->
**EndpointReauthenticate** · [`plugin/oauth/reauth.go:47`](../../plugin/oauth/reauth.go#L47-L47)

```go
"oauth.reauthenticate"
```
<!-- /ds:block hash=7edfbd -->

<!-- ds:block id=oauth-reauthenticaterequest-9tn4wk2p -->
**ReauthenticateRequest** · [`plugin/oauth/reauth.go:88-111`](../../plugin/oauth/reauth.go#L88-L111)

```go
type ReauthenticateRequest struct {
	// Provider is the provider to confirm with; the user must have an
	// account linked there.
	Provider string `json:"provider"`
	// ReturnTo is where the callback lands, with ParamReauth added: the page
	// that asked, so it can rerun the refused action. Same rules as
	// StartRequest.ReturnTo; empty is the site root.
	ReturnTo string `json:"returnTo,omitempty"`
	// ErrorTo is where a refused callback lands with `?error=<code>`; empty
	// takes ReturnTo, so the user comes back to the page that asked.
	ErrorTo string `json:"errorTo,omitempty"`
	// Prompt is forwarded to a ParamsProvider ("login" asks the provider to
	// sign the person in again rather than answer from its own session).
	Prompt string `json:"prompt,omitempty"`
	// LoginHint pre-fills the account at a ParamsProvider. Empty takes the
	// address of the user's linked account there when there is exactly one.
	LoginHint string `json:"loginHint,omitempty"`
	// MaxAge is forwarded as the OpenID Connect max_age, in seconds (0 asks
	// the provider to authenticate the person now, which some providers
	// honour where they ignore prompt=login); nil sends none. Same rules as
	// StartRequest.MaxAge: a provider that is not a ParamsAllowLister is
	// ErrRequestParams, a negative number ErrBadParam.
	MaxAge *int `json:"maxAge,omitempty"`
}
```
<!-- /ds:block hash=a4fd0b -->

The flow is the sign-in flow with the current session's id stored in its state, beside the PKCE verifier and the flow cookie. The callback refuses before it exchanges the code when it arrives on another session, signed out, or as an impersonation, a pending session or an API key; after the exchange it refuses any provider account that is not linked to that session's user, another person's included, with one code, `403 oauth.reauth_not_linked`, and links nothing on the way. Then the core asks the second-factor question exactly as the OAuth sign-in callback does (same operation, same method), so under `twofactor.DefaultPolicy`, which asks after password sign-ins only, the session is fresh at once. No session is issued and no cookie is set (in stateless mode the same session is resealed, as a refresh is), the provider's new tokens are kept as at sign-in, and the [`ValidateProfile`](#step-11--validate-the-profile-and-map-its-claims) hooks see `Action: "sign_in"` with `Reauthentication: true`, so a rule that holds sign-ins holds this too.

The browser lands on `returnTo` with the outcome added to its query, or on `errorTo` (default: `returnTo`) with `?error=<code>`:

<!-- ds:block id=oauth-paramreauth-2kd8wq5n -->
**ParamReauth** · [`plugin/oauth/reauth.go:61-66`](../../plugin/oauth/reauth.go#L61-L66)

```go
const (
	ParamReauth        = "reauth"
	ParamReauthTicket  = "reauthTicket"
	ReauthFresh        = "fresh"
	ReauthSecondFactor = "second_factor"
)
```
<!-- /ds:block hash=48523d -->

The start is rate limited per IP like a sign-in start and [per signed-in user](ds:block?id=oauth-reauthuserlimit-5wm2kq7x) in 15 minutes, and every refused callback reaches the [security stream](../concepts/security-events.md) as `session.reauthenticated` with `reauth_step=failed`. From Go, for the signed-in user of the request in `ctx`, `p.Reauthenticate(ctx, oauth.ReauthenticateRequest{Provider: "google", ReturnTo: "/settings"})` returns the URL.

What it proves is control of the linked provider account in this browser, now: a provider with a session of its own may answer without asking anything. Pass `prompt=login` and `maxAge: 0` (both OpenID Connect; Google honours `max_age`) to have it ask again; a `ParamsProvider` forwards the prompt, a `ParamsAllowLister` (`*oauth.OAuth2`, `*oauth.OIDCProvider`) the `max_age`, and any other provider is refused either one (`oauth.params_unsupported`) rather than dropping it. To make it the server's choice rather than the page's, register `oauth.ReauthAsksAgain()`: every browser re-authentication then sends both whatever the page asked, a page that names another prompt or max age is refused (`oauth.bad_param`), and a page that forgets them, or a script holding the session, cannot have a provider that is still signed in answer for the person. Both are requests the provider decides on: the callback reads no `auth_time` claim, since Google sends none unless an app asks for it, and the user's linked address goes as `login_hint` when they have exactly one account there. Under `authhttp.SameSiteStrict` the session cookie does not travel on the provider's redirect, so the callback arrives signed out and answers `auth.signed_out`, as a link flow does; use a password or a passkey there.

Check: `TestOAuthReauth_RefreshesTheSameSession`, `TestOAuthReauth_OnlyALinkedAccountOfThisUser` and `TestOAuthReauth_HTTP` in `integration/` refresh one session row with no new token, refuse another user's and an unlinked account, and land on `/settings?reauth=fresh`, on every engine.

#### From a native app: an ID token

Use this in a mobile, desktop or command-line app that holds a bearer token and cannot leave for the provider and come back to a page. The app signs the person in again with the provider's own SDK (Sign in with Apple, Google Sign-In), which hands it a fresh ID token, and posts that token on the session it already holds. The route exists when at least one provider verifies ID tokens, the same providers that offer [native sign-in](#step-8--sign-in-from-a-native-app-with-an-id-token):

<!-- ds:block id=oauth-endpointreauthidtoken-8kw3nq5v -->
**EndpointReauthenticateIDToken** · [`plugin/oauth/reauth.go:196`](../../plugin/oauth/reauth.go#L196-L196)

```go
"oauth.reauthenticate-id-token"
```
<!-- /ds:block hash=e3b8af -->

<!-- ds:block id=oauth-reauthidtokenrequest-3vn8kq2w -->
**ReauthenticateIDTokenRequest** · [`plugin/oauth/reauth.go:205-220`](../../plugin/oauth/reauth.go#L205-L220)

```go
type ReauthenticateIDTokenRequest struct {
	// Provider names the provider that issued IDToken; it must verify ID
	// tokens (an IDTokenVerifier) and the user must have an account linked
	// there.
	Provider string `json:"provider"`
	// IDToken is the provider's ID token, a compact JWS.
	IDToken string `json:"idToken"`
	// Nonce is the value the app passed to the provider's SDK, under the
	// same rule as IDTokenRequest.Nonce: by default one EndpointIDTokenNonce
	// issued.
	Nonce string `json:"nonce,omitempty"`
	// AccessToken is the access token the SDK received with the ID token,
	// taken only when the ID token's at_hash binds it, and then stored under
	// StoreTokens, as IDTokenRequest.AccessToken is.
	AccessToken string `json:"accessToken,omitempty"`
}
```
<!-- /ds:block hash=0afd3f -->

The token is verified by the native sign-in's own code: the signature against the provider's key set, the issuer, the audience, the lifetime, the nonce rule, and an access token only when the token's `at_hash` binds it. Then the provider account it names must be one linked to the signed-in user, exactly as at the browser callback: another person's account or one nobody linked is `403 oauth.reauth_not_linked`, and nothing is linked or created. The second-factor question, the [`ValidateProfile`](#step-11--validate-the-profile-and-map-its-claims) hooks (`Reauthentication: true`), the sign-in profile rules (`RequireEmail` and the others) and the refusals of a signed-out caller, a pending session, an API key and an impersonation are the browser flow's, checked before the token is. The answer is an [`auth.Reauthentication`](ds:block?id=core-reauthentication-8hw2nq6t), as after a password: `{"fresh":true,…}`, or `secondFactorRequired` with a `ticket` for [`POST /auth/twofactor/reauthenticate`](twofactor.md#re-authentication). No session is issued and no `Set-Auth-Token` header is sent, except in stateless mode, where the resealed session comes back as a refresh does.

```http
POST /auth/oauth/reauthenticate-id-token
Authorization: Bearer <session token>
Content-Type: application/json

{"provider":"apple","idToken":"eyJ…","nonce":"<a nonce from POST /auth/oauth/id-token-nonce>"}
```

It is rate limited per IP like a native sign-in ([30 a minute](ds:block?id=idtokeniplimit-r8vq2mzc)) and [per signed-in user](ds:block?id=oauth-reauthuserlimit-5wm2kq7x) in 15 minutes. Every refused proof (a token that does not verify, an unlinked account, a hook's refusal) reaches the [security stream](../concepts/security-events.md) as `session.reauthenticated` with `reauth_step=failed`; a key set that cannot be fetched is `502 oauth.provider_failed` and is not counted as one. From Go, `p.ReauthenticateIDToken(ctx, oauth.ReauthenticateIDTokenRequest{Provider: "apple", IDToken: tok, Nonce: n})`.

What it proves is possession of a valid, unexpired ID token for the linked account, never seen before. Each token is accepted once, shared with the native sign-in ([replay protection](#replay-protection)): the token that signed the person in cannot also re-authenticate them, and a token used once is `401 oauth.id_token_replayed` on any session after that, so the app asks the SDK for a new token every time. The nonce follows the [native sign-in's rule](#step-8--sign-in-from-a-native-app-with-an-id-token): by default one from `POST /auth/oauth/id-token-nonce`, single use, so a token issued for another app's flow is refused.

Check: `TestOAuthReauthIDToken_OnlyALinkedAccountOfThisUser`, `TestOAuthReauthIDToken_RealVerification` and `TestOAuthReauthIDToken_HTTPBearerAndCookie` in `integration/` refuse another user's and an unlinked account, a token for another audience, issuer or key, an expired one, a nonce mismatch and a token already used (the sign-in's, or one that re-authenticated before) through the real verifier, and refresh a bearer session with no new token, on every engine.

## Step 7 — Keep the provider's tokens

Without `oauth.StoreTokens` the plugin throws the provider's tokens away after reading the profile. With it, each account's access and refresh token are kept sealed (AES-256-GCM, bound to the account row) and read back with `Tokens`; the sealing key is the one you pass, or with `oauth.StoreTokens()` and no key the one derived from `auth.WithSecret`, so a rotated secret (`auth.WithSecret(new, old)`) still opens the tokens sealed under the old one:

<!-- ds:block id=storetokens-3srdantg -->
**StoreTokens** · [`plugin/oauth/oauth.go:740-747`](../../plugin/oauth/oauth.go#L740-L747)

```go
func StoreTokens(key ...[]byte) Option {
	return func(p *Plugin) {
		p.keepTokens = true
		if len(key) > 0 {
			p.tokenKey = key[0]
		}
	}
}
```
<!-- /ds:block hash=8d3fb6 -->

When the key must stay in a key service (Vault transit, AWS KMS), seal through an [`auth.Sealer`](ds:block?id=core-sealer-4kw9vn2t) instead: [`oauth.StoreTokensWith(s)`](ds:block?id=storetokenswith-8vk2nq5d) for this plugin, or `auth.WithSealer(s)` for every plugin that keeps secrets. The order is a `StoreTokens` key, then `StoreTokensWith`, then `auth.WithSealer`, then the key derived from `auth.WithSecret`. Each token is sealed with the account id as additional data; a seal error fails the sign-in that would have stored it, and an open error comes back from `Tokens` rather than an empty token. See [Security](../concepts/security.md#keys-in-a-kms-the-sealer).

<!-- ds:block id=plugin-tokens-ue968772 -->
**Plugin.Tokens** · [`plugin/oauth/oauth.go:2710-2723`](../../plugin/oauth/oauth.go#L2710-L2723)

```go
func (p *Plugin) Tokens(ctx context.Context, userID, provider string) (TokenSet, error) {
	id, ts, err := p.loadTokens(ctx, userID, provider)
	if err != nil {
		return TokenSet{}, err
	}
	if ts.ExpiresAt.IsZero() || ts.RefreshToken == "" || p.core.Now().Add(RefreshMargin).Before(ts.ExpiresAt) {
		return ts, nil
	}
	r, ok := p.provider(ctx, provider).(Refresher)
	if !ok {
		return ts, nil
	}
	return p.refresh(ctx, provider, r, id, ts)
}
```
<!-- /ds:block hash=5e9c70 -->

The example's `/tokens` route is how an app would use them before calling the provider's API for the signed-in user. The development issuer numbers its tokens, so a refresh is visible:

<!-- ds:block id=tokens-qns4m67v -->
**tokens** · [`examples/oauth-link-and-tokens/main.go:231-243`](../../examples/oauth-link-and-tokens/main.go#L231-L243)

```go
func tokens(oa *oauth.Plugin) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts, err := oa.Tokens(r.Context(), authhttp.MustUser(r).ID, providerName)
		if err != nil {
			if !errors.Is(err, oauth.ErrNoTokens) {
				log.Printf("tokens: %v", err)
			}
			authhttp.WriteError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, tokensResponse{AccessToken: ts.AccessToken.Reveal(), RefreshToken: ts.RefreshToken.Reveal(), ExpiresAt: ts.ExpiresAt})
	})
}
```
<!-- /ds:block hash=5864d9 -->

With the default lifetime the stored pair comes back as is:

```sh
curl -s -b cookies.txt localhost:8081/tokens
curl -s -b cookies.txt localhost:8081/tokens
```

```json
{"accessToken":"access-1","refreshToken":"refresh-1","expiresAt":"2026-10-06T07:23:18.159524Z"}
{"accessToken":"access-1","refreshToken":"refresh-1","expiresAt":"2026-10-06T07:23:18.159524Z"}
```

An access token that expires within [`RefreshMargin`](ds:block?id=refreshmargin-xnszv5aq) (1 minute) is refreshed first, when a refresh token is stored and the provider can refresh (`*oauth.OAuth2` and `*oauth.OIDCProvider` can; see `oauth.Refresher`). Run the example with `ISSUER_EXPIRES_IN=30` and every read refreshes, keeping the rotated refresh token:

```sh
ISSUER_EXPIRES_IN=30 go run ./oauth-link-and-tokens   # then sign up and link as above
curl -s -b cookies.txt localhost:8081/tokens
curl -s -b cookies.txt localhost:8081/tokens
```

```json
{"accessToken":"access-2","refreshToken":"refresh-2","expiresAt":"2026-10-01T05:19:15.32424Z"}
{"accessToken":"access-3","refreshToken":"refresh-3","expiresAt":"2026-10-01T05:19:15.346944Z"}
```

```text
2026/10/01 10:48:45 issuer: refresh 1, rotating the refresh token
2026/10/01 10:48:45 issuer: refresh 2, rotating the refresh token
```

The key comes from your app, 32 bytes from your secret store. Losing it loses the stored tokens, not the accounts: `Tokens` answers `auth: sealed value does not open; was the key changed?` and the user links the provider again.

Check: `TestTokens_StoredAndRefreshedBeforeExpiry` in the example asserts both behaviours.

### Hand the access token to the page (opt-in)

When the page itself must call the provider's API (a Google Drive picker in the browser), `oauth.ExposeAccessTokens()` adds `POST /auth/oauth/access-token {"provider":"google"}` for the client. It answers the signed-in caller's own token at that provider, refreshed when it is within a minute of expiring, with `accessTokenExpiresAt`, `scopes` and `idToken`; the refresh token never leaves the server. It needs `oauth.StoreTokens` (`auth.New` refuses it otherwise), a session and the origin check, and is limited to [30](ds:block?id=accesstokeniplimit-x4wn8kqt) reads per IP a [minute](ds:block?id=accesstokenipwindow-m7qk2xwn); a provider the caller never linked answers `404 oauth.no_tokens`.

**The risk, stated plainly:** this moves a bearer credential for another service into the browser. Any script that runs on your origin, one XSS away, can read it and call the provider as the user until it expires, and no sign-out here revokes it. Leave it off unless the page truly needs the token; server code reads tokens with `Plugin.Tokens` and never needs this route.

Check: `TestTokensOAuth_ExposeAccessTokens`, `TestTokensOAuth_AccessTokenRouteIsRateLimited`, `TestTokensOAuth_AccountsListGrantedScopes`.

## Step 8 — Sign in from a native app with an ID token

A phone app does not run the redirect dance against your server: the provider's SDK (Google Sign-In, Sign in with Apple, One Tap) signs the person in and hands the app an ID token, a signed JWT naming the person. The app posts that token to `/auth/oauth/<provider>/id-token` and gets a session back. The plugin verifies the token against the provider's published keys (`jwks_uri`), checks the issuer, the audience, the lifetime and that the nonce is one this server issued, then resolves the person exactly as a callback would (Step 5): a linked account signs in, a verified address links, a caller who sends `"link": true` links the provider, otherwise a user is created. A link, here and on the redirect flow (`start?link=true`, checked at the start and again at the callback), needs a fresh session of the user's own: a session past the fresh window is `403 auth.fresh_session_required` (re-authenticate, then link), an API key `auth.api_key_refused` and an admin acting as the user `auth.impersonation_refused`, because a linked provider account is a way into the account that survives a password reset. A signed-in caller who does not send `link` is signed in to the token's own user like anyone else; `oauth.LinkIDTokenWhenSignedIn()` links every signed-in caller instead, as before this default changed, still only for a fresh session.

The route exists for every `*oauth.OIDCProvider` (the key set and issuer come from discovery) and for an `*oauth.OAuth2` with an `IDToken` configuration:

<!-- ds:block id=idtokenconfig-k3mq7wzd -->
**IDTokenConfig** · [`plugin/oauth/idtoken.go:35-65`](../../plugin/oauth/idtoken.go#L35-L65)

```go
type IDTokenConfig struct {
	// JWKSURL is where the provider publishes its signing keys. Required.
	JWKSURL string
	// Issuers are the iss values accepted; Google uses two spellings. At
	// least one is required.
	Issuers []string
	// Audiences are accepted aud values besides ClientID: an iOS bundle id,
	// an Android client id. The web ClientID is always accepted.
	Audiences []string
	// ProfileFromToken makes Exchange read the profile from the id_token in
	// the token response instead of calling FetchProfile, for a provider that
	// has no userinfo endpoint. The token's nonce is the flow's PKCE
	// challenge, which AuthCodeURL sends as the nonce parameter.
	ProfileFromToken bool
	// RequireNonce refuses an ID token that carries no nonce claim
	// (ErrNonceRequired). It matters only for a provider AllowClientNonces
	// names: every other one already needs a nonce this server issued.
	RequireNonce bool
	// HostedDomain refuses a token whose hd claim is not this Google
	// Workspace domain (ErrIDTokenInvalid), the native counterpart of
	// GoogleProfileFor; empty accepts every account. Only Google sets hd.
	HostedDomain string
	// OwnedDomains holds the addresses at these domains to their Google
	// Workspace, the native counterpart of GoogleProfileOwned: a token whose
	// email is at one of them and whose hd claim is not that domain is
	// refused with ErrNotWorkspaceAccount; a token with any other address is
	// not checked by it. Read by ParseOwnedDomains; ValidateProvider refuses
	// a list it refuses. Empty checks nothing. Only Google sets hd, so on
	// another issuer every address at an owned domain is refused.
	OwnedDomains []string
}
```
<!-- /ds:block hash=bdf7f6 -->

`Audiences` matters for native apps: an ID token from the iOS SDK names the iOS client id as `aud`, not the web client id, so list it. The example's issuer plays both roles; its `/mint` route stands in for the SDK on the phone:

<!-- ds:block id=newoauth-native-b7xk4rqm -->
**newOAuth** · [`examples/oauth-native/main.go:159-167`](../../examples/oauth-native/main.go#L159-L167)

```go
func newOAuth(issuer string, key []byte) *oauth.Plugin {
	corp := oauth.OIDC(providerName, issuer, issuerClientID, issuerClientSecret)
	corp.IDToken.Audiences = []string{issuerNativeClientID}
	return oauth.New(
		oauth.WithProviders(corp),
		oauth.ErrorURL(signInPage),
		oauth.StoreTokens(key),
	)
}
```
<!-- /ds:block hash=00b734 -->

The request body, and the call a native app makes (in bearer mode, so the session arrives in a header rather than a cookie):

<!-- ds:block id=idtokenrequest-g7mw4ztk -->
**IDTokenRequest** · [`plugin/oauth/native.go:41-67`](../../plugin/oauth/native.go#L41-L67)

```go
type IDTokenRequest struct {
	// IDToken is the provider's ID token, a compact JWS.
	IDToken string `json:"idToken"`
	// Nonce is the value the app passed to the provider's SDK; the token's
	// nonce claim must be it or its SHA-256 hex. It must be a nonce
	// EndpointIDTokenNonce issued for this provider (single use), unless
	// AllowClientNonces names the provider, when it is the app's own value
	// or empty.
	Nonce string `json:"nonce,omitempty"`
	// SignUp says the person meant to sign up, which ExplicitSignUp
	// requires before a user is created.
	SignUp bool `json:"signUp,omitempty"`
	// Link links the provider account to the signed-in caller instead of
	// signing in, as StartRequest.Link does for a redirect flow; the caller
	// must hold a fresh session of their own (auth.CheckFresh). Without it
	// a signed-in caller is not linked: the token signs in like any other,
	// unless LinkIDTokenWhenSignedIn is set.
	Link bool `json:"link,omitempty"`
	// AccessToken is the access token the native SDK received with the ID
	// token. It is taken only when the ID token binds it: an at_hash claim
	// (OpenID Connect Core 3.1.3.6) equal to the hash of this value, so a
	// client cannot attach a stolen or unrelated token to a verified identity.
	// A token without at_hash, or with another hash, is ErrIDTokenInvalid. Once
	// taken, it is the account's stored access token under StoreTokens, like a
	// callback's.
	AccessToken string `json:"accessToken,omitempty"`
}
```
<!-- /ds:block hash=22b9ff -->

```sh
NONCE=$(curl -s -X POST localhost:8081/auth/oauth/id-token-nonce -d '{"provider":"corp"}' | jq -r .nonce)
TOKEN=$(curl -s "localhost:8083/mint?nonce=$NONCE" | jq -r .id_token)
curl -si -X POST localhost:8081/auth/oauth/corp/id-token -H 'Auth-Token-Mode: bearer' -d "{\"idToken\":\"$TOKEN\",\"nonce\":\"$NONCE\"}"
```

```text
HTTP/1.1 200 OK
Set-Auth-Token: …
{"user":{"id":"usr_…","name":"Carol","image":""},"created":true,"linked":false,"redirectTo":"","secondFactorRequired":false,"data":""}
```

The nonce ties a token to this sign-in. Before it calls the SDK, the app asks for one: [`POST /auth/oauth/id-token-nonce`](ds:block?id=oauth-endpointidtokennonce-7qk3nw8v) with `{"provider":"corp"}`, anonymous, answers `{"nonce":"…","expiresAt":"…"}`, a single-use value filed under that provider and good for [ten minutes](ds:block?id=oauth-defaultidtokennoncettl-9vn2kw4q) (from Go, `p.IDTokenNonce(ctx, "corp")`). The app hands it to the SDK (Apple's takes its SHA-256 hex, which ends up in the token) and sends it back beside the token. The token's `nonce` claim must be that value or its SHA-256 hex, and accepting the token spends the nonce. A request without a nonce is `401 oauth.nonce_required`; a nonce this server did not issue (the app's own value, a redirect flow's PKCE challenge), one issued for another provider, an expired one and one already spent are `401 oauth.nonce_invalid` "The sign-in nonce is unknown, expired or already used. Ask for a new one.", even when the token carries it. A wrong nonce, a forged signature, an expired token and a token for another audience all answer the same `401 oauth.id_token_invalid`; the reason is in the log. The nonce route is rate limited per IP like the sign-in ([30 a minute](ds:block?id=idtokeniplimit-r8vq2mzc)), since each nonce is a verification row until `a.Sweep` removes it.

Why the server issues it: an ID token travels. A redirect flow's token reaches the browser as logout's `id_token_hint`, a front-end flow may carry one in a URL, another app of yours may hold tokens for the same client id. A nonce the app chose does not tie such a token to this request, because the claim is readable inside the token and the client sends the nonce back beside it; a nonce only this server hands out, once, does.

[`oauth.AllowClientNonces("corp", …)`](ds:block?id=oauth-allowclientnonces-4nq7wk2v) turns this off for the providers it names, for an SDK that cannot pass a nonce through: their routes take the app's own nonce, or none ([`IDToken.RequireNonce`](ds:block?id=idtokenconfig-k3mq7wzd) then refuses a token without one), and the replay guard below is the only thing that stops a travelled token. `auth.New` logs a warning, and fails with `oauth.ErrClientNoncesConfig` for a name that is not a configured ID-token provider.

```sh
curl -s -X POST localhost:8081/auth/oauth/corp/id-token -d "{\"idToken\":\"$TOKEN\",\"nonce\":\"other\"}"
```

```json
{"error":{"code":"oauth.id_token_invalid","message":"The sign-in token was not accepted."}}
```

### Replay protection

Every ID token the plugin accepts, on this route and on [the ID-token re-authentication](#from-a-native-app-an-id-token), is accepted once. After the signature and the claims verify, and before anything is created, linked or refreshed, the plugin claims the token with its [replay guard](ds:block?id=oauth-idtokenreplayguard-3kw9nq7m); the same token again answers `401 oauth.id_token_replayed` "This sign-in token was already used. Sign in with the provider again.", issues nothing, and reaches the [security stream](../concepts/security-events.md) as `token.replay` (severity `alert`, attribute `provider`). A token refused for any other reason (a bad signature, an unbound access token) is never claimed, so it costs nothing. The app asks the SDK for a new token for every sign-in and every re-authentication; an SDK that caches its last token (Google Sign-In's restored session) must be asked to refresh it first.

The ID token a redirect flow's callback receives is claimed too, before anything is created or linked, when its provider has the ID-token routes: a sign-in that later signs out at the provider sends that token through the browser as `id_token_hint`, and whoever reads the end-session URL (history, a proxy log) must not post it here and sign in. A token with several audiences is accepted only when its `azp` names this client or one of `IDTokenConfig.Audiences` (OpenID Connect Core 3.1.3.7), so another client of the same issuer, whose tokens also list yours, cannot post its users' tokens; a token with one audience needs no `azp`.

The claim is keyed by the [SHA-256 of the token's signed part](ds:block?id=oauth-idtokenclaim-6vn3kw8q), the JWS header and payload without the signature: an ES256 signature has a second valid spelling, so the raw token would let one issuance in twice, and issuer, subject and `jti` are not enough because `jti` is optional and two tokens of one second would share the rest. It is held until the token's `exp` plus the verifier's [30 seconds](ds:block?id=idtokenleeway-vb6nz8kq) of leeway, when the token is refused as expired anyway.

The default guard stores the claim as a verification row of purpose [`oauth.id_token_claim`](ds:block?id=oauth-purposeidtokenclaim-4mw8kq2n), filed under the provider name and keyed by the hash, so it needs no table of its own, joins the operation's transaction (a sign-in that fails after the claim leaves the token unclaimed) and is removed by `a.Sweep` / `auth sweep` once expired. Of several requests posting one token at once, exactly one signs in. It needs a verification store that refuses a duplicate ([`auth.ExclusiveVerificationStore`](ds:block?id=core-exclusiveverificationstore-2kd9wm4q)): the SQL table does, and so does `auth.NewStorageVerificationStore` over storage with an atomic `SetIfAbsent` ([`auth.SetIfAbsenter`](ds:block?id=core-setifabsenter-8vn2kq5w)), which `auth.NewMemoryVerificationStore` and contrib/redis (`SET NX`) have. With any other store `auth.New` fails with `oauth.ErrIDTokenReplayConfig` rather than run unprotected.

Two options change it, and nothing else does:

- [`oauth.WithIDTokenReplayGuard(g)`](ds:block?id=oauth-withidtokenreplayguard-8qn2wk4v) swaps the guard: a shared cache, a table of your own, a service. `g.Claim(ctx, claim)` returns nil the first time and `oauth.ErrIDTokenReplayed` for a key already claimed; of concurrent claims of one key exactly one may succeed; any other error fails the request rather than accept an unchecked token. `oauth.IDTokenReplayGuardFunc` adapts a function, and over Redis it is `SET NX` with the claim's lifetime. A nil guard is refused.
- [`oauth.AllowIDTokenReplay()`](ds:block?id=oauth-allowidtokenreplay-5wq8nk3d) turns the check off by name, for a client that must post one token twice and cannot ask for another. A captured token then signs in, or re-authenticates its user, until it expires; `auth.New` logs a warning. Setting both options is `oauth.ErrIDTokenReplayConfig`.

The server-issued nonce (above) is a second defence. The claim is checked first, so a token posted again is reported as a replay whatever nonce comes with it; with the guard swapped or off, the same token is still refused by its spent nonce (`oauth.nonce_invalid`), and a redirect flow's token, whose nonce is the PKCE challenge or absent, never passes. A nonce refused after the claim fails the request, and under the default guard its transaction takes the claim back.

Check: `TestOAuthIDTokenReplay_SignInOnce`, `TestOAuthIDTokenReplay_ConcurrentSignIn`, `TestOAuthIDTokenReplay_ClaimHeldUntilExpiry` and `TestOAuthIDTokenReplay_SwapAndEscapeHatch` in `integration/` run on every engine.

Sign in with Apple is the provider that needs this most, because Apple has no userinfo endpoint and its client secret is a signed assertion rather than a string:

<!-- ds:block id=apple-h9kq3vmn -->
**Apple** · [`plugin/oauth/apple.go:70-76`](../../plugin/oauth/apple.go#L70-L76)

```go
func Apple(clientID string, secret func(ctx context.Context) (string, error), audiences ...string) *OAuth2 {
	return &OAuth2{
		ID: "apple", DisplayName: "Apple", ClientID: clientID, ClientSecretFunc: secret,
		AuthURL: AppleAuthURL, TokenURL: AppleTokenURL,
		IDToken: IDTokenConfig{JWKSURL: AppleJWKSURL, Issuers: []string{AppleIssuer}, Audiences: audiences, ProfileFromToken: true},
	}
}
```
<!-- /ds:block hash=e380f7 -->

<!-- ds:block id=appleclientsecret-r3bn8kzt -->
**AppleClientSecret** · [`plugin/oauth/apple.go:155-161`](../../plugin/oauth/apple.go#L155-L161)

```go
func AppleClientSecret(teamID, clientID, keyID string, key *ecdsa.PrivateKey) (func(ctx context.Context) (string, error), error) {
	if teamID == "" || clientID == "" || keyID == "" || key == nil {
		return nil, ErrAppleSecret
	}
	s := &appleSecret{teamID: teamID, clientID: clientID, keyID: keyID, key: key, now: time.Now}
	return s.secret, nil
}
```
<!-- /ds:block hash=4c3ae0 -->

`oauth.ParseAppleKey` reads the `.p8` file from the Apple developer account. On the web flow Apple's profile comes from the `id_token` the token endpoint returns (`IDToken.ProfileFromToken`), bound to the flow by the PKCE challenge, which doubles as the nonce; the native flow is the route above. `oauth.Apple` requests no scopes, so on the web it yields the subject alone. `oauth.AppleWithEmail(clientID, secret, bundleIDs...)` requests `email` and `name` too: Apple answers such a flow with a cross-site POST (`response_mode=form_post`), which carries no flow cookie, so the plugin serves `POST /auth/oauth/apple/callback` as a relay that redirects the browser to the GET callback with the same fields, and the GET checks the state as always. The email arrives in the ID token (a private relay address when the person hid theirs), the name in the `user` field Apple sends once, on first consent, and both reach the profile and the hooks of Step 11. Register the same callback URL at Apple either way.

Check: `TestIDToken_NativeAppSignsInWithoutABrowser` in the example signs in twice with the same subject and gets one user.

## Step 9 — Sign out at the provider too

A single sign-on setup expects "sign out" to end the session at the identity provider as well, or the next "sign in with corp" silently signs the person back in. `POST /auth/oauth/<provider>/logout` ends the session here, through the core's own sign-out, and redirects the browser to the provider's `end_session_endpoint` (from discovery, or `OAuth2.EndSessionURL`) with `id_token_hint` (when `oauth.StoreTokens` kept the ID token), `client_id` and `post_logout_redirect_uri`, which defaults to your base URL and must be registered at the provider (`oauth.PostLogoutURL` changes it).

```sh
curl -si -b cookies.txt -X POST localhost:8081/auth/oauth/corp/logout -H 'Origin: http://localhost:8081'
```

```text
HTTP/1.1 302 Found
Location: http://localhost:8083/logout?client_id=dev-client&id_token_hint=eyJ…&post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8081
Set-Cookie: __Host-auth_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax
```

The request body may name where the provider sends the browser afterwards, for this logout only: `{"returnTo":"/signed-out"}`. It passes the same check as a sign-in's `returnTo` (a path on this site, a URL on an origin from `auth.WithTrustedOrigins`, or a trusted deep-link scheme), a path is made absolute against the base URL because `post_logout_redirect_uri` must be absolute, and it replaces `oauth.PostLogoutURL` in the redirect. An untrusted one answers `400 oauth.bad_return_to` and the session is not ended. The provider still refuses an address that is not registered there, on its own page, so register every one you send.

<!-- ds:block id=logoutrequest-q7hn2vwc -->
**LogoutRequest** · [`plugin/oauth/native.go:117-132`](../../plugin/oauth/native.go#L117-L132)

```go
type LogoutRequest struct {
	// Provider names the provider to sign out of on the general logout
	// route (POST /logout), which needs it (ErrLogoutProvider). On a
	// provider's own route (/<provider>/logout) it may be left empty; any
	// other value than that provider is ErrLogoutProvider.
	Provider string `json:"provider,omitempty"`
	// ReturnTo is where the provider sends the browser after its logout, as
	// post_logout_redirect_uri, instead of PostLogoutURL. It passes the same
	// TrustsReturnURL check as a sign-in's returnTo, so it is a path on this
	// site, a URL on a trusted origin or a trusted deep-link scheme;
	// anything else is ErrBadReturnTo and the session is not ended. A path
	// is made absolute against the base URL, because the parameter must be
	// an absolute URI. It must still be registered at the provider, which
	// refuses an unregistered one on its own page.
	ReturnTo string `json:"returnTo,omitempty"`
}
```
<!-- /ds:block hash=a79e13 -->

The local sign-out comes first and does not depend on the provider: a provider that is down answers `502 oauth.provider_failed` and the session is still ended. A provider with no end-session endpoint answers `404 oauth.logout_unsupported`.

The `id_token_hint` is the ID token of the account this session signed in with. A person who linked two accounts of one provider (a work and a personal one) and signed in through the personal one in this browser ends the personal account's session at the provider, not the first linked one's. Each sign-in through the plugin (the callback, the id-token route, a provider-initiated sign-in) records its account on the session it starts, under `oauth.StoreTokens` only, as a verification row of purpose [`oauth.session_account`](ds:block?id=oauth-purposesessionaccount-7kw3nq9d) keyed by the session id (no table of its own); the record follows the session through a second factor or a session task and goes with it at sign-out. Fixed, with the reason: sending another account's ID token has no use. A session with no record for that provider (it signed in with a password, before the record existed, or after the record expired with the session's hard stop) gets the first linked account's token, as before; a session whose own account was unlinked gets no hint, never another account's. A re-authentication through another linked account does not change it.

<!-- ds:block id=logouter-x3nd8bqv -->
**Logouter** · [`plugin/oauth/native.go:25-30`](../../plugin/oauth/native.go#L25-L30)

```go
type Logouter interface {
	Provider
	// EndSession returns the provider's end_session_endpoint, or "" when the
	// provider has none.
	EndSession(ctx context.Context, hc *http.Client) (string, error)
}
```
<!-- /ds:block hash=45698d -->

Check: after the redirect, `/me` answers `401 auth.signed_out`, and the issuer logs the end-session request.

One route for every provider: `POST /auth/oauth/logout` with `{"provider":"corp","returnTo":"/signed-out"}` runs the same code, with the same `returnTo` check, for the provider the body names. It exists beside the per-provider routes, for a client that keeps the provider in a variable rather than in a path. The provider must be named: an empty one answers `400 oauth.logout_provider`, because guessing from the most recently used account picks the wrong provider as soon as someone links a second one; an unknown one, or one without an end-session endpoint, answers `404 oauth.logout_unsupported`. The session survives every refusal. On a provider's own route the `provider` field may be left out, and naming another provider there is `400 oauth.logout_provider`.

```sh
curl -si -b cookies.txt -X POST localhost:8081/auth/oauth/logout -H 'Origin: http://localhost:8081' -d '{"provider":"corp"}'
```

The answer is the per-provider route's: `302` to the end-session endpoint, with the session cookie cleared.

## Step 10 — Send errors to a page, and carry data through the flow

A callback that fails answers JSON, which is right for an API and wrong for a browser halfway through sign-in. With `oauth.ErrorURL("/sign-in")` a failed callback redirects to that page with the error code in the query, and the page shows a message; a start request may name another page with `errorTo=`. The code is the same one the JSON would have carried (`oauth.denied`, `oauth.state_invalid`, `oauth.account_exists`, …).

```sh
curl -si 'localhost:8081/auth/oauth/corp/callback?error=access_denied&state=x'
```

```text
HTTP/1.1 302 Found
Location: /sign-in?error=oauth.denied
```

A start request may also carry data the app wants back at the end, such as a referral code or an analytics source: `data=` travels with the state row and comes back in `CallbackResult.Data`. Over HTTP the callback redirects, so the place an app reads it is an After hook on the callback operation; the data came from the client, so treat it as untrusted input. The example logs the referral code with the user it reached:

<!-- ds:block id=referralhook-d2wn7pvc -->
**referralHook** · [`examples/oauth-native/main.go:175-185`](../../examples/oauth-native/main.go#L175-L185)

```go
func referralHook(logf func(string, ...any)) auth.OperationHook {
	return auth.OperationHook{
		Match: []auth.EndpointID{oauth.CallbackEndpoint(providerName)},
		After: func(_ context.Context, c *auth.Call, res any) error {
			if r, ok := res.(oauth.CallbackResult); ok && r.Data != "" {
				logf("user %s (created: %v) arrived with data %q", r.User.ID, r.Created, r.Data)
			}
			return nil
		},
	}
}
```
<!-- /ds:block hash=c3689f -->

```text
2026/10/02 21:48:53 user usr_… (created: false) arrived with data "ref=friend-42"
```

Check: `TestCallback_ErrorsRedirectToTheSignInPage` and `TestFlow_DataReachesTheHookAndLogoutEndsBothSessions` in the example.

### Carry server-set values across the redirect

`StartRequest.Data` comes from the client, so the callback must validate it. A value the server decided (the tenant the request resolved, a plan) travels with `oauth.WithServerContext(fn)`: `fn(ctx, call, provider)` runs at every start and id-token sign-in, what it returns is stored with the state where no client can set it, and it comes back in `CallbackResult.ServerContext` (an After hook on `oauth.CallbackEndpoint(provider)` reads it; it is never in the JSON) and in `ProfileEvent.ServerContext` for `ValidateProfile` and `OnResolved`. Several functions merge, a later key winning; an error refuses the start; the JSON of the values is at most [1024](ds:block?id=maxservercontextlength-w4xk9nqt) characters.

Without `oauth.ErrorURL` and without `errorTo`, a failed callback falls back to the core's `auth.WithErrorURL` page; with none of the three it answers JSON.

Check: `TestTokensOAuth_ServerContextCrossesTheRedirect`, `TestTokensOAuth_ServerContextFailures`, `TestTokensOAuth_FailedCallbackFallsBackToTheCoreErrorURL`.

## Step 11 — Validate the profile and map its claims

Two decisions are the app's, not the plugin's: whether a provider account may sign in at all (an allow-list of Workspace domains, a refusal of addresses from a provider you do not trust), and what to copy from the provider into your own user columns (a login handle, a locale, an employee id). Both see the provider's answer, which no `DataHooks` hook does. `oauth.ValidateProfile` runs once the plugin knows what it is about to do and before it writes anything:

<!-- ds:block id=profilehook-y8rm2vkn -->
**ProfileHook** · [`plugin/oauth/oauth.go:986`](../../plugin/oauth/oauth.go#L986-L986)

```go
type ProfileHook func(ctx context.Context, c *auth.Call, ev ProfileEvent) error
```
<!-- /ds:block hash=e7051a -->

<!-- ds:block id=profileevent-n3kw7xqt -->
**ProfileEvent** · [`plugin/oauth/oauth.go:938-969`](../../plugin/oauth/oauth.go#L938-L969)

```go
type ProfileEvent struct {
	Provider string
	Profile  Profile
	Action   ProfileAction
	// UserID is the user the flow resolves to; "" for ActionSignUp, where
	// the user does not exist yet. For ActionLinkRefused it is the user who
	// holds the address, whom the flow will not reach.
	UserID string
	// LinkedEmail is the address recorded for an already linked provider
	// account before this flow (the one it was linked with, or the last
	// change OnAddressChange let through), so a ValidateProfile hook can
	// hold a returning account to its address; "" when the account is new
	// or recorded none, and in a ResolvedEvent.
	LinkedEmail string
	// Data is what the start request carried (StartRequest.Data); "" for an
	// id-token sign-in.
	Data string
	// ProviderInitiated is true for a sign-in the provider started
	// (AllowProviderInitiated), which no request of this app began: a hook
	// may hold such a sign-in to a stricter rule.
	ProviderInitiated bool
	// ServerContext is what the WithServerContext functions returned at
	// the start of this flow, or at the id-token call: trusted, because no
	// client can set it. Nil when none ran or none returned anything.
	ServerContext map[string]string
	// Reauthentication is true when a signed-in user is confirming who they
	// are with a linked account (EndpointReauthenticate, or
	// EndpointReauthenticateIDToken). Action is then
	// ActionSignIn, so a hook that holds sign-ins to a rule holds this to
	// it too; refusing it leaves the session as it was.
	Reauthentication bool
}
```
<!-- /ds:block hash=bb39ea -->

`Profile.Claims` is the raw userinfo or ID-token payload, so a hook can read `hd`, `login` or any provider-specific field. Return an `*auth.Error` to answer the user with your own code and message, or any other error to answer `403 oauth.profile_refused` and log the reason. Nothing is created when the hook refuses, not even for a brand-new user.

`oauth.OnResolved` runs after the flow resolved its user, inside the same transaction and before the session is issued, with the user id, `Created` and `Linked`:

<!-- ds:block id=resolvedhook-c2nv8mkt -->
**ResolvedHook** · [`plugin/oauth/oauth.go:1026`](../../plugin/oauth/oauth.go#L1026-L1026)

```go
type ResolvedHook func(ctx context.Context, c *auth.Call, ev ResolvedEvent) error
```
<!-- /ds:block hash=cd771f -->

Declare the column with `auth.WithUserColumns` and write it with `auth.SetUserColumn(ctx, c.Auth, auth.AppName, ev.UserID, col, value)`; an error from the hook rolls the whole sign-up back, so a user never exists without the column you meant to fill. Both hooks run on the id-token route too, with the same event.

In [`examples/oauth-rules`](../../examples/oauth-rules), an internal tool admits only its company's Google Workspace or Okta domain, read from the `hd` claim, and answers its own error code:

<!-- ds:block id=oauthrules-onlyourdomain-r4tk9pz2 -->
**onlyOurDomain** · [`examples/oauth-rules/main.go:192-197`](../../examples/oauth-rules/main.go#L192-L197)

```go
func onlyOurDomain(_ context.Context, _ *auth.Call, ev oauth.ProfileEvent) error {
	if claimString(ev.Profile.Claims, claimHostedDomain) != allowedDomain {
		return errDomainNotAllowed
	}
	return nil
}
```
<!-- /ds:block hash=229f23 -->

and keeps the provider's login handle in an app column declared with `auth.WithUserColumns`:

<!-- ds:block id=oauthrules-keeplogin-w6hz2nd8 -->
**keepLogin** · [`examples/oauth-rules/main.go:204-210`](../../examples/oauth-rules/main.go#L204-L210)

```go
func keepLogin(ctx context.Context, c *auth.Call, ev oauth.ResolvedEvent) error {
	login := claimString(ev.Profile.Claims, claimLogin)
	if login == "" {
		return nil
	}
	return auth.SetUserColumn(ctx, c.Auth, auth.AppName, ev.UserID, Login, login)
}
```
<!-- /ds:block hash=468f6a -->

Try it: `go run ./oauth-rules`, then sign in as `dave` (a `contractor.test` account): the callback answers `403 app.domain_not_allowed` and no user exists. Signed in as `carol`, `/me` shows `"login":"carol"`.

Check: `TestRules_OtherDomainIsRefusedBeforeAnythingIsWritten` and `TestRules_NewPersonGetsAnAccountWithTheirLogin` in the example; `TestTokensOAuth_ProfileHooks` in the integration suite drives a sign-up, a returning sign-in, a link flow and a link by verified email through both hooks, and proves that a refusal and a failing resolved hook leave no user behind.

## Step 12 — Separate sign-up from sign-in

A page with a "Sign in with Google" button and a "Sign up with Google" button has a problem the plugin cannot see: a person who meant to sign in, with a different Google account than the one on file, ends up with a second account. `oauth.ExplicitSignUp()` (or `oauth.ExplicitSignUp("google")` for one provider) makes a flow create a user only when the request said so: `GET /auth/oauth/google/start?signUp=true` from the sign-up button, `{"signUp": true}` on the id-token route. Without the flag, a provider account nobody holds is `403 oauth.sign_up_not_requested`, and the page tells the person to sign up. Linked accounts, verified-email matches and link flows are unaffected, and `oauth.NoSignUp` still wins where both apply.

The same start request may say where a new user lands: `newUserTo=/welcome` sends a callback that created the user to the onboarding page and a returning user to `returnTo`. Both take the same destinations `returnTo` does.

<!-- ds:block id=oauthproviders-newauth-h5r9wc3d -->
**newAuth** · [`examples/oauth-providers/main.go:184-196`](../../examples/oauth-providers/main.go#L184-L196)

```go
func newAuth(db *sql.DB, providers ...oauth.Provider) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(
			oauth.New(
				oauth.WithProviders(providers...),
				oauth.SkipBrokenProviders(),
				oauth.ExplicitSignUp(),
			),
		),
	)
}
```
<!-- /ds:block hash=9c93b8 -->

Check: `TestTokensOAuth_ExplicitSignUp` and `TestTokensOAuth_NewUserToAndIssuerCheck`; `TestProviders_SignUpMustBeAsked` in the example walks the refusal, the sign-up landing on `newUserTo` and the returning sign-in.

## Step 13 — More providers, and more of each provider

Beyond Google, GitHub and Apple, the package ships a constructor per provider: `oauth.Microsoft(tenant, id, secret)`, `oauth.Discord`, `oauth.Facebook`, `oauth.Slack`, `oauth.LinkedIn`, `oauth.GitLab`, `oauth.Twitch`, `oauth.X`, `oauth.Reddit`, `oauth.Spotify`, `oauth.Dropbox`, `oauth.Atlassian`, `oauth.Zoom`, `oauth.Figma`, `oauth.Kakao`, `oauth.Naver`, `oauth.LINE`, `oauth.Kick`, `oauth.Linear`, `oauth.Cloudflare`, `oauth.PayPal`, `oauth.Polar`, `oauth.Vercel`, `oauth.Patreon`, `oauth.Gumroad`, `oauth.HubSpot`, `oauth.Yandex`, `oauth.HuggingFace`, `oauth.Roblox`, `oauth.Salesforce`, `oauth.Paybin`, `oauth.Railway`, and the identity providers `oauth.Auth0`, `oauth.Okta`, `oauth.Keycloak`, `oauth.Zitadel` and `oauth.Cognito`. Each is an `*oauth.OAuth2` or `*oauth.OIDCProvider` with the provider's endpoints, default scopes, token-endpoint authentication and a reader for its profile shape; the [README table](../../plugin/oauth/README.md#built-in-providers) says which ones mark the email verified and which do not (those never link by email on their own; `oauth.TrustedProviders` trusts the ones you choose). The shapes are pinned by fixture tests, not by calls to the live provider: if a provider changes its answer, the fixture is where to fix it.

Google One Tap and the Google mobile SDKs hand your app a Google ID token. `g := oauth.Google(id, secret); g.IDToken = oauth.GoogleIDTokens("ios-client-id")` opens the id-token route of Step 8 for it, with the web client id and the extra audiences accepted; `oauth.GoogleIDTokensFor("acme.example")` refuses tokens from another Workspace domain, the native counterpart of `oauth.GoogleProfileFor`.

Per provider, five more knobs. `Headers` go on every token, refresh and revocation request (a `User-Agent` naming the app, an API version header; `Authorization` and `Content-Type` stay the grant's own), and on an OIDC issuer `DiscoveryHeaders` go on the discovery request. `TokenAuth: oauth.PrivateKeyJWT` with `ClientAssertion: oauth.ClientAssertion(clientID, kid, key)` authenticates to the token endpoint with an RFC 7523 assertion signed by your P-256 or RSA key instead of a shared secret, which is how Entra ID workload identity and certificate credentials work. `RefreshParams` go on the refresh grant only. `RevokeURL` (discovered as `revocation_endpoint` on an OIDC issuer) makes unlink revoke the stored tokens at the provider, best effort. `AuthorizationIssuer` (filled from discovery when the issuer supports RFC 9207) makes the callback require a matching `iss`, the defence against a mix-up between two providers. From Go, `Plugin.Start(ctx, provider, in)` and `Plugin.Callback(ctx, provider, in)` run the start and callback routes' operations with typed input, for a GraphQL resolver or a handler of your own; ctx must carry the request (the authhttp middleware or an adapter), because the flow cookie is set on its response and checked on the callback's. And from Go, `Plugin.Refresh(ctx, userID, provider)` renews the stored tokens now rather than within a minute of expiry, and `Plugin.Profile(ctx, userID, provider)` reads the provider's current profile with them; with `StoreTokens` the granted scope and the refresh token's expiry are kept too, in `TokenSet.Scope` and `TokenSet.RefreshExpiresAt`.

Check: `TestPresets_ProfileReaders`, `TestPresets_Constructors`, `TestTokenAuth_PrivateKeyJWT`, `TestGoogleIDTokens_HostedDomain`, `TestTokensOAuth_RefreshAndProfile`, `TestTokensOAuth_UnlinkRevokes`.

Round 6 added [`oauth.TikTok(clientKey, secret)`](ds:block?id=tiktok-w8nq3xkt), [`oauth.Notion(id, secret)`](ds:block?id=notion-p7kw3xqn), [`oauth.VK(id, secret)`](ds:block?id=vk-t5qw8xkn) and [`oauth.WeChat(appID, secret, lang)`](ds:block?id=wechat-q2xn8kwt), whose token requests are not plain RFC 6749. The knobs they use are open to any provider: `ClientIDParam` and `ClientSecretParam` rename the client credentials (`client_key`, `appid`, `secret`), `ScopeSeparator` joins scopes with a comma, `AuthURLFragment` ends the URL with `#wechat_redirect`, and `CallbackParams` forwards the callback's `device_id` and `state` to the token request (VK ID; a provider of your own reads them with `oauth.CallbackValuesOf(ctx)`). `NoPKCE` drops PKCE for one provider, never globally, and only for a provider whose web flow has none (TikTok, Notion and WeChat set it): the state stays single use and bound to the browser and the secret still guards the exchange, but a code stolen in transit could be injected into another browser's callback, so `auth.New` refuses it on a `PublicClient`. VK ID refreshes through the plugin: its refresh grant needs the callback's `device_id`, which `RefreshCallbackParams` keeps, sealed, with the stored tokens (`StoreTokens`) and sends with every refresh. For Microsoft, [`oauth.MicrosoftPhoto(m.FetchProfile, oauth.MicrosoftPhoto48)`](ds:block?id=microsoftphoto-r3nw8kqx) puts the Graph photo in the profile as a `data:` URL, left out when it would exceed [the image column](ds:block?id=maxphotodataurl-k9xw2nqt).

Check: `TestTikTok_ClientKeyCommaScopesAndNoPKCE`, `TestNotion_JSONBasicGrantAndOwnerProfile`, `TestVK_DeviceIDStateAndPostedUserInfo`, `TestWeChat_AppIDFragmentGETGrantsAndOpenIDProfile`, `TestNoPKCE_LeavesTheChallengeAndVerifierOut`, `TestMicrosoftPhoto`, `TestTokensOAuth_CallbackValuesReachTheExchange`.

Four more presets: [`oauth.Dub(id, secret)`](ds:block?id=dub-p3k8wn2x) (PKCE, `user.read`, the authorized workspace in `Profile.Claims["workspace"]`), [`oauth.Instagram(appID, secret)`](ds:block?id=instagram-p3n6xk2q) (Instagram professional accounts through Instagram Login; no PKCE, comma-joined scopes, a non-standard token answer read in both its shapes, a one-hour token that does not refresh, `force_reauth` allowed per request), [`oauth.Snapchat(id, secret)`](ds:block?id=snapchat-p3c4kn9w) (Login Kit: full-URL scopes, HTTP Basic at the token endpoint, PKCE, the Bitmoji avatar as the image) and [`oauth.Zoho(region, id, secret)`](ds:block?id=zoho-p3w7nq4k) (OpenID Connect at the data centre an [`oauth.ZohoRegion`](ds:block?id=zohoregions-p3z4kw8n) names). Dub, Instagram and Snapchat send no email, so their sign-ups have no address; the community plugins make one up (`<id>@instagram.com`), which these presets refuse to do.

Check: `TestPresetsP3_Constructors`, `TestZohoRegions`, `TestDub_PKCEUserReadAndUserInfo`, `TestInstagram_CommaScopesWrappedOrFlatTokenAndProfile`, `TestInstagram_Refusals`, `TestSnapchat_FullScopeURLsBasicPKCEAndMe`, `TestSnapchatProfile_Refusals`.

## Step 14 — Bring your own provider, or a goth one

A provider the package has no constructor for is an `*oauth.OAuth2` with its endpoints and a `FetchProfile`, or a type of your own implementing `oauth.Provider` (`Name`, `AuthCodeURL`, `Exchange`). Either way, prove it with the conformance kit before it meets a real user: [`oauthtest.Run`](ds:block?id=oauthtest-run-h4kw9qzt) starts a fake authorization server, builds the provider against it, and checks the authorization URL (client id, redirect, state, scopes, the S256 challenge), the exchange (subject, email, and the verified flag exactly as the server reported it, plus the access token), and that every failure is an error: the token endpoint's `invalid_grant`, a wrong verifier, a token answer that is not JSON or has no access token, a failing profile endpoint, a profile without a subject. Every built-in provider shape runs it; the [oauthtest README](../../plugin/oauth/oauthtest/README.md) lists the cases and options (`WantScopes`, `NoPKCE`, `NeverVerified`, `PublicClient`, `Route` for a profile API that is not userinfo).

<!-- ds:block id=testconformance-oauth2userinfo-z75vqp6t -->
**TestConformance_OAuth2UserInfo** · [`plugin/oauth/oauthtest/providers_test.go:76-81`](../../plugin/oauth/oauthtest/providers_test.go#L76-L81)

```go
func TestConformance_OAuth2UserInfo(t *testing.T) {
	oauthtest.Run(t, func(u string) oauth.Provider {
		return pointAt(&oauth.OAuth2{ID: "corp", ClientID: oauthtest.ClientID, ClientSecret: oauthtest.ClientSecret, Scopes: []string{"openid", "email"},
			FetchProfile: oauth.UserInfoProfile(u+oauthtest.UserInfoPath, "")}, u)
	}, oauthtest.WantScopes("openid", "email"))
}
```
<!-- /ds:block hash=7b7d83 -->

The example's company server has its own profile shape, so its provider carries a reader for it, and the kit runs it with that shape:

<!-- ds:block id=oauthproviders-corpprovider-x4n8tq2w -->
**corpProvider** · [`examples/oauth-providers/main.go:112-124`](../../examples/oauth-providers/main.go#L112-L124)

```go
func corpProvider(base, clientID, clientSecret string) *oauth.OAuth2 {
	return &oauth.OAuth2{
		ID:           corpName,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		AuthURL:      base + corpAuthorizePath,
		TokenURL:     base + corpTokenPath,
		Scopes:       corpScopes,
		FetchProfile: func(ctx context.Context, hc *http.Client, accessToken string) (oauth.Profile, error) {
			return fetchCorpProfile(ctx, hc, base+corpProfilePath, accessToken)
		},
	}
}
```
<!-- /ds:block hash=7f6a8e -->

<!-- ds:block id=oauthproviders-fetchcorpprofile-b6v2kw9p -->
**fetchCorpProfile** · [`examples/oauth-providers/main.go:132-154`](../../examples/oauth-providers/main.go#L132-L154)

```go
func fetchCorpProfile(ctx context.Context, hc *http.Client, profileURL, accessToken string) (oauth.Profile, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, profileURL, nil)
	if err != nil {
		return oauth.Profile{}, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	res, err := hc.Do(req)
	if err != nil {
		return oauth.Profile{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return oauth.Profile{}, fmt.Errorf("%w: status %d", errCorpProfile, res.StatusCode)
	}
	var u corpUser
	if err := json.NewDecoder(io.LimitReader(res.Body, maxProfileBody)).Decode(&u); err != nil {
		return oauth.Profile{}, fmt.Errorf("%w: %w", errCorpProfile, err)
	}
	if u.ID == "" {
		return oauth.Profile{}, fmt.Errorf("%w: no id", errCorpProfile)
	}
	return oauth.Profile{Subject: u.ID, Email: u.Mail, EmailVerified: u.MailConfirmed, Name: u.DisplayName}, nil
}
```
<!-- /ds:block hash=335cc1 -->

<!-- ds:block id=oauthproviders-conformance-n7w2xk5r -->
**TestCorpProvider_PassesTheConformanceKit** · [`examples/oauth-providers/main_test.go:23-30`](../../examples/oauth-providers/main_test.go#L23-L30)

```go
func TestCorpProvider_PassesTheConformanceKit(t *testing.T) {
	oauthtest.Run(t, func(u string) oauth.Provider {
		return corpProvider(u, oauthtest.ClientID, oauthtest.ClientSecret)
	}, oauthtest.WantScopes(corpScopes...),
		oauthtest.Route(corpProfilePath, func(p oauthtest.Person) any { // any: the kit's Route signature
			return corpUser{ID: p.Subject, Mail: p.Email, MailConfirmed: p.EmailVerified, DisplayName: p.Name}
		}))
}
```
<!-- /ds:block hash=8d76cf -->

If the app already configures its providers with [goth](https://github.com/markbates/goth), or needs one of goth's providers, the separate module `github.com/ubgo/auth/contrib/goth` wraps any goth provider: [`authgoth.Wrap`](ds:block?id=authgoth-wrap-m7tq3xnv)`(gp)` is an `oauth.Provider`, and the state, flow cookie, linking and email rules stay the plugin's. Build the goth provider with the plugin's callback URL and rename it to a route segment (`gp.SetName("corp")`). goth sends no PKCE challenge, so a wrapped provider is protected by the state alone, and its email counts as verified only when goth reports the `email_verified` claim; the [contrib/goth README](../../contrib/goth/README.md) lists every limit. Swapping later is one line: a linked account is stored as the provider name plus the subject, both the plugin's, so replacing `authgoth.Wrap(gp)` with `oauth.OIDC("corp", …)` keeps every account.

<!-- ds:block id=oauthproviders-partnerprovider-q8m3zf6c -->
**partnerProvider** · [`examples/oauth-providers/main.go:164-171`](../../examples/oauth-providers/main.go#L164-L171)

```go
func partnerProvider(issuer, clientID, clientSecret string) (oauth.Provider, error) {
	gp, err := openidConnect.New(clientID, clientSecret, callbackURL(partnerName), issuer+"/.well-known/openid-configuration", partnerScopes...)
	if err != nil {
		return nil, err
	}
	gp.SetName(partnerName)
	return authgoth.Wrap(gp), nil
}
```
<!-- /ds:block hash=a75db6 -->

A provider whose token endpoint is the only odd part (it wants a GET, a JSON body, another parameter name) does not need a whole `Provider`: set `GetToken` on the `*oauth.OAuth2` (or `*oauth.OIDCProvider`). It receives the callback's code, the flow's PKCE verifier and the redirect URI, and returns the provider's tokens; the plugin keeps the state, PKCE, the profile read from those tokens, linking and the session. An error it returns comes out of `Exchange` unchanged, and the callback answers `502 oauth.provider_failed` with the reason in the log, as for any failed exchange. With `GetToken`, `TokenURL` may be empty; it is then needed only for `Refresh`.

The conformance kit runs a provider whose hook posts the grant by hand, so every rule around the hook is proven: a refused grant, a wrong verifier, an answer that is not JSON or has no access token each fail the exchange.

<!-- ds:block id=testconformance-oauth2gettoken-8mz8ze65 -->
**TestConformance_OAuth2GetToken** · [`plugin/oauth/oauthtest/providers_test.go:144-157`](../../plugin/oauth/oauthtest/providers_test.go#L144-L157)

```go
func TestConformance_OAuth2GetToken(t *testing.T) {
	oauthtest.Run(t, func(u string) oauth.Provider {
		o := pointAt(&oauth.OAuth2{ID: "custom", ClientID: oauthtest.ClientID, ClientSecret: oauthtest.ClientSecret, Scopes: []string{"openid", "email"},
			FetchProfile: oauth.UserInfoProfile(u+oauthtest.UserInfoPath, "")}, u)
		o.TokenURL = "" // the hook is the only way to the token endpoint
		o.GetToken = func(ctx context.Context, code, verifier, redirectURI string) (oauth.TokenSet, error) {
			return postGrant(ctx, u+oauthtest.TokenPath, url.Values{
				"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirectURI},
				"client_id": {oauthtest.ClientID}, "client_secret": {oauthtest.ClientSecret},
			})
		}
		return o
	}, oauthtest.WantScopes("openid", "email"))
}
```
<!-- /ds:block hash=744755 -->

Check: `TestCorpProvider_PassesTheConformanceKit` and `TestProviders_GothPartnerSignsIn` in the example; `go test ./plugin/oauth/oauthtest/` runs the kit against the built-in providers (one of them through a `GetToken` hook) and against providers that each break one rule; `cd contrib/goth && go test ./...` runs it against goth's openidConnect with `NoPKCE`.

## Step 15 — Keep signing in when an issuer is down

An OpenID Connect provider reads its endpoints from the issuer's discovery document at the first flow. When that document cannot be fetched, the flow fails with `502 oauth.provider_failed` and the next one tries again. Two switches change that, both off by default.

`OIDCProvider.Fallback` holds the issuer's endpoints written down by hand, used only while discovery is unreachable: a transport error, a status other than 2xx, or a body that is not JSON. Each use is logged at Warn, and discovery is tried again after [one minute](ds:block?id=discoveryretryinterval-k7xq3wnt), so a recovered issuer is back on its own document within the minute. A document that arrives but names another issuer, or lacks an endpoint, is still refused: the issuer answered, and what it said is wrong, which no hand-written copy should paper over.

The conformance kit runs an issuer that publishes no discovery document at all, so every case runs on the fallback:

<!-- ds:block id=testconformance-oidcfallback-9hh5cuuv -->
**TestConformance_OIDCFallback** · [`plugin/oauth/oauthtest/providers_test.go:203-210`](../../plugin/oauth/oauthtest/providers_test.go#L203-L210)

```go
func TestConformance_OIDCFallback(t *testing.T) {
	oauthtest.Run(t, func(u string) oauth.Provider {
		o := oauth.OIDC("corp", u+"/no-discovery", oauthtest.ClientID, oauthtest.ClientSecret)
		o.Fallback = oauth.Endpoints{AuthURL: u + oauthtest.AuthorizePath, TokenURL: u + oauthtest.TokenPath, UserInfoURL: u + oauthtest.UserInfoPath}
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		return o
	}, oauthtest.WantScopes("openid", "email", "profile"))
}
```
<!-- /ds:block hash=b26f3a -->

The fields:

<!-- ds:block id=oidc-endpoints-r6tw2nqk -->
**Endpoints** · [`plugin/oauth/oidc.go:116-129`](../../plugin/oauth/oidc.go#L116-L129)

```go
type Endpoints struct {
	AuthURL     string
	TokenURL    string
	UserInfoURL string
	// JWKSURL is the key set, for ID tokens; empty accepts none while the
	// fallback is in use.
	JWKSURL       string
	EndSessionURL string
	RevokeURL     string
	// IssParameterSupported is the discovery flag of RFC 9207: set it when
	// the issuer sends iss on every authorization response, so the callback
	// keeps checking it while the fallback is in use.
	IssParameterSupported bool
}
```
<!-- /ds:block hash=c4f78c -->

`oauth.SkipBrokenProviders()` keeps the other providers working when one is broken. At `auth.New` it loads every discovery document and key set at once, in parallel, and a provider whose configuration fails its check or whose document or key set cannot be loaded is logged at Error and left out: its routes are not mounted, `GET /auth/oauth/providers` does not list it, and nothing finds it by name. A `Fallback` in use counts as loaded. It comes back when the app restarts with it fixed. If every provider is broken, `auth.New` still fails, with `oauth.ErrAllProvidersBroken`, since nothing would be left. Without the switch nothing is fetched at start and a bad configuration fails `auth.New`, which is the right default for an app that would rather not boot than boot without its sign-in button.

Check: `TestFallback_*`, `TestSkipBroken_*`, `TestConformance_OIDCFallback`, `TestTokensOAuth_ProvidersFallbackSkipAndGetTokenOverHTTP`; `TestProviders_ABrokenIssuerIsLeftOut` in the example points one issuer at a closed server and sees `GET /auth/oauth/providers` list the other two and the broken one's start answer 404.

## Step 16 — Let the identity provider start the sign-in

A company identity provider (Okta, Entra ID, Google Workspace) has a dashboard of app tiles. A tile sends the browser straight to your callback with a code and no `state`, because your app never started the flow. By default that is `400 oauth.state_invalid`: a callback without a state bound to the browser is how login forgery works. Two opt-ins accept it, per provider.

`oauth.RestartProviderInitiated("okta")` is the one to reach for first: the tile's code is dropped unread and the callback answers an ordinary start in its place, a fresh state bound to this browser plus PKCE. The browser goes back to the provider, which signs a person who is signed in there straight through (a provider that shows a consent or account-picker page shows it again), and the callback that follows is checked like any other, landing on `/`. Because the forged code is never exchanged, nobody can sign someone else's browser in this way; it works for every provider, at the price of one more round trip.

<!-- ds:block id=restartproviderinitiated-q3wn8xkt -->
**RestartProviderInitiated** · [`plugin/oauth/oauth.go:1192-1194`](../../plugin/oauth/oauth.go#L1192-L1194)

```go
func RestartProviderInitiated(provider string, more ...string) Option {
	return func(p *Plugin) { p.restart = append(append(p.restart, provider), more...) }
}
```
<!-- /ds:block hash=73d91b -->

`oauth.AllowProviderInitiated("okta")` signs the person in from the tile's own code, with no second trip. It accepts it for the providers you name, and only for providers that verify ID tokens (an `oauth.OIDC` issuer, or an `*oauth.OAuth2` with `IDToken`; anything else fails `auth.New` with `oauth.ErrProviderInitiatedConfig`).

On that path the code is exchanged without PKCE, and the sign-in is accepted only when the token response carries an ID token whose signature, issuer, audience and lifetime verify, which carries no nonce (one would mean it was issued for another flow), and whose subject is the profile's. Then:

- the person is signed in as the user already linked to that provider subject, or a new user is created (`NoSignUp`, `ExplicitSignUp`, `RequireVerifiedEmail` and your hooks still apply; `ProfileEvent.ProviderInitiated` tells a hook which path it is on);
- an address that matches an existing account is `409 oauth.account_exists`, never a link, however verified;
- a browser that was signed in as someone else is signed out first, and nothing is linked to that account; a refused sign-in leaves it as it was;
- the browser lands on `/`.

<!-- ds:block id=allowproviderinitiated-t8kw3nqm -->
**AllowProviderInitiated** · [`plugin/oauth/oauth.go:1174-1176`](../../plugin/oauth/oauth.go#L1174-L1176)

```go
func AllowProviderInitiated(provider string, more ...string) Option {
	return func(p *Plugin) { p.initiated = append(append(p.initiated, provider), more...) }
}
```
<!-- /ds:block hash=bbf747 -->

The risk, plainly: without a state bound to the browser, anyone who holds a code for their own account at the provider can send someone else's browser to your callback with it, and that browser is signed in as the attacker. The victim then works inside the attacker's account: what they type, upload or connect lands there. The ID-token checks prove the code came from your provider for your client; they cannot prove that the person at the keyboard asked for it. Turn it on only for a workforce provider whose dashboard people actually use, keep it off for consumer providers, and consider a `ValidateProfile` hook that holds `ProviderInitiated` sign-ins to a stricter rule (only your Workspace domain, only existing users). The callback of a provider you named is rate-limited to [30](ds:block?id=initiatediplimit-m3xq8wkt) requests per IP per minute, since each state-less request costs a token exchange.

[`examples/oauth-rules`](../../examples/oauth-rules) restarts the tiles of its `corp` issuer, whose development server plays the dashboard at `/tile`:

<!-- ds:block id=oauthrules-newoauth-c8vn3wq5 -->
**newOAuth** · [`examples/oauth-rules/main.go:176-186`](../../examples/oauth-rules/main.go#L176-L186)

```go
func newOAuth(issuer string, linking ...oauth.Option) *oauth.Plugin {
	corp := oauth.OIDC(providerName, issuer, issuerClientID, issuerClientSecret)
	return oauth.New(append([]oauth.Option{
		oauth.WithProviders(corp),
		oauth.ValidateProfile(onlyOurDomain),
		oauth.OnResolved(keepLogin),
		// A tile's code arrives with no state: drop it and start a flow
		// bound to this browser instead of answering 400.
		oauth.RestartProviderInitiated(providerName),
	}, linking...)...)
}
```
<!-- /ds:block hash=a59163 -->

Try it: `go run ./oauth-rules`, then `curl -si -c tile.txt localhost:8083/tile` and request the `Location` it answers with the same cookie file. The callback answers `302` to the issuer's `/authorize` with a new `state` and sets `__Host-auth_flow`; following that lands on `/` signed in, and the tile's code was never exchanged. The [example's README](../../examples/oauth-rules/README.md#the-dashboard-tile) has the transcript.

Check: `TestRules_DashboardTileRestartsAFlow` in the example walks the restart over HTTP; `TestTokensOAuth_RestartProviderInitiated` proves the restart answers a flow bound to the browser and signs in on its callback; `TestTokensOAuth_ProviderInitiatedSignIn` proves that a provider you did not name still refuses a state-less callback, that the opted-in one signs up, signs in through the linked subject, replaces another person's session and never links by address; `TestExchangeInitiated_*` and `TestVerifyInitiated_NonceRules` prove the ID-token checks.

## Step 17 — Say who may sign in

Use this when the app is for some people and its client at the provider is reachable by everyone the provider knows: an app installed for one company with a Google client (any Google account can reach it), an internal tool behind a shared issuer. Without a rule, the first callback of any such account creates a user. `oauth.AllowList` is that rule as one value:

<!-- ds:block id=oauth-allow-4kx9wq2m -->
**Allow** · [`plugin/oauth/allowlist.go:37-58`](../../plugin/oauth/allowlist.go#L37-L58)

```go
type Allow struct {
	// Domains are the email domains admitted ("example.com").
	Domains []string
	// Emails are the single addresses admitted ("alice@example.com").
	Emails []string
	// Anyone turns the lists off on purpose (a public demo): every profile
	// of every provider is admitted, and Domains and Emails are ignored.
	Anyone bool
	// Exempt are provider names (route ids) never held to the list, such as
	// a development stand-in that signs in made-up people.
	Exempt []string
	// Contact is whom a refused person should ask ("it@example.com", "the
	// data team"). Optional; RefusalMessage and the refusal's message name
	// it.
	Contact string
	// Development says the app runs in development, where a list that
	// names nobody is not a mistake: auth.New starts, and every sign-in
	// through a provider that is not exempt is refused until someone is
	// named. Outside development (the default) auth.New refuses such a
	// list with ErrAllowNobody.
	Development bool
}
```
<!-- /ds:block hash=71056c -->

The app reads its lists from settings and hands them over as they are; entries are trimmed, compared in lower case, and empty ones dropped, so a comma-separated variable needs no cleaning:

<!-- ds:block id=gatedapp-configfromenv-4kq8wn2x -->
**configFromEnv** · [`examples/gated-app/main.go:137-159`](../../examples/gated-app/main.go#L137-L159)

```go
func configFromEnv(getenv func(string) string) config {
	cfg := config{
		Development: getenv(envEnv) == envDevelopment,
		Allow: oauth.Allow{
			Domains: strings.Split(getenv(envAllowedDomains), listSeparator),
			Emails:  strings.Split(getenv(envAllowedEmails), listSeparator),
			Anyone:  getenv(envAllowAnyone) == "true",
			Contact: getenv(envContact),
		},
		CallbackOrigin: getenv(envCallbackOrigin),
		BackendURL:     getenv(envBackendURL),
	}
	if id := getenv(envGoogleID); id != "" {
		cfg.Providers = append(cfg.Providers, oauth.Settings{Kind: oauth.KindGoogle, ClientID: id, ClientSecret: getenv(envGoogleSecret)})
	}
	if id := getenv(envOIDCID); id != "" {
		cfg.Providers = append(cfg.Providers, oauth.Settings{
			Kind: oauth.KindOIDC, Title: getenv(envOIDCName),
			Issuer: getenv(envOIDCIssuer), ClientID: id, ClientSecret: getenv(envOIDCSecret),
		})
	}
	return cfg
}
```
<!-- /ds:block hash=6e36dd -->

What the rule does, in order:

- A provider named in `Exempt` is not held to the list. It is for a development stand-in (Step 19), whose people are made up.
- `Anyone: true` admits every profile, verified or not, and ignores the lists. It exists so that "open to everyone" is written down, not arrived at by leaving a setting empty.
- Otherwise the provider must vouch for the address (a verified email), and the address must be in `Emails` or its domain in `Domains`. A subdomain is not its parent: `eu.example.com` must be listed itself.
- With exactly one domain and no address, a Google account must also belong to that Google Workspace (its `hd` claim, [`HostedDomain`](ds:block?id=oauth-allow-hosteddomain-2wk8nq5x)): a personal Google account that carries the domain's address is refused. The plugin also narrows Google's account chooser to the domain, unless the provider's `AuthParams` already carry an `hd`; that is only a hint, the claim check is the enforcement.

It is a `ValidateProfile` hook (Step 11), so it runs before anything is written and at every sign-up, sign-in, link and re-authentication, for the redirect flow and for ID tokens alike. A person the list stops naming is refused at their next sign-in; a session they already hold lives until it ends.

A refused flow answers `403 oauth.email_not_allowed` ([`CodeEmailNotAllowed`](ds:block?id=oauth-codeemailnotallowed-7nq3wk5x)). With `oauth.ErrorURL("/sign-in")` the browser lands on `/sign-in?error=oauth.email_not_allowed`, and the page shows a sentence for the code. [`Allow.RefusalMessage()`](ds:block?id=oauth-allow-refusalmessage-5nk2wq8x) is the library's sentence, which names `Contact` when one is set ("Ask it@example.com to add your address or its domain."); it is also the message of the JSON error.

`auth.New` refuses the configurations that are mistakes, naming the option:

- A list that names nobody while a provider is held to it (`oauth.ErrAllowNobody`): either nobody could sign in, or the list was forgotten. `Anyone` is the way to say "everyone"; `Development: true` is the way to say "this is a development run": it starts, and admits nobody through a provider that is not exempt.
- Two `AllowList` options (`oauth.ErrAllowListTwice`): who may sign in has one answer.

Check: with `ALLOWED_EMAIL_DOMAINS=example.com`, `mallory@example.net` lands on `/sign-in?error=oauth.email_not_allowed` and has no session, and `alice@example.com` is signed in. `TestOAuthAllowList_WhoMaySignIn`, `TestOAuthAllowList_EverySignInIsHeld`, `TestOAuthAllowList_HostedDomainExemptAndAnyone` and `TestOAuthAllowList_RefusedAtNew` run every point above on the three engines; [`examples/gated-app`](../../examples/gated-app) is the runnable program.

### Staff on Workspace, everyone else by address: owned domains

Use this when the organisation signs its own people in with Google Workspace (`example.com`) and lets other people in by their own addresses: a partner's `bob@partner.example`, a contractor's personal Gmail. A hosted domain (one domain in `AllowList`, or [`GoogleWorkspace`](ds:block?id=oauth-googleworkspace-8vn2kq4x)) would lock the partners out, since every sign-in must then carry `hd=example.com`. Without any check, a personal Google account that holds an `@example.com` address (Google lets anyone make one for an address they receive mail at; a former employee whose Workspace account was deleted can) is signed in with that verified address and matches every rule written for `example.com`.

[`oauth.GoogleOwnedDomains(clientID, clientSecret, "example.com")`](ds:block?id=oauth-googleowneddomains-3wq8kn6v) closes that without closing the door:

- An address at an owned domain signs in only when Google's `hd` claim (the Workspace the account belongs to) is that same domain. No `hd` (a personal account), another organisation's, or another owned domain's is refused with `403 oauth.not_workspace_account` ([`ErrNotWorkspaceAccount`](ds:block?id=oauth-errnotworkspaceaccount-4kw9qn3x)), its own code, so the sign-in page can say "use your organization account" to someone who probably has one.
- Any other address is not checked here: the app's own rules (an `AllowList` that names the partners, a `ValidateProfile` hook) decide.
- Owned means exactly that domain: `eu.example.com` is not covered by `example.com` and is listed itself when it is owned. Case, a leading `@` and a trailing dot do not matter; comma-separated entries are split ([`ParseOwnedDomains`](ds:block?id=oauth-parseowneddomains-8nq3wk5v)). An entry that is not a plain ASCII host name (a wildcard, an address, an internationalized domain not in its `xn--` form) is refused: by `FromSettings` at start-up, and by the preset's reader at every sign-in rather than run without the check. An address whose domain is not plain ASCII is refused while any domain is owned, because it cannot be compared with the list safely.
- The authorization URL carries no `hd` hint, so Google's account chooser offers every account.
- The ID-token route holds the same rule with [`oauth.GoogleIDTokensOwned(owned, audiences...)`](ds:block?id=oauth-googleidtokensowned-5vk8nq2w) (`IDTokenConfig.OwnedDomains`), and answers the same code.

[`oauth.OnWorkspaceRefused(fn)`](ds:block?id=oauth-onworkspacerefused-6kq2wn8v) hears of every refusal by a Workspace rule, owned domains and hosted domain alike, with the provider, the rule, the code answered, the account's subject and address, the `hd` it sent and the domain it needed ([`WorkspaceRefusalEvent`](ds:block?id=oauth-workspacerefusalevent-2nq7wk4v)). It runs after the call's transaction ended, so an audit row it writes survives the refusal.

Check: with owned domain `example.com`, a Workspace account `alice@example.com` signs in, a personal account `bob@example.com` lands on `/sign-in?error=oauth.not_workspace_account` with no session and one `OnWorkspaceRefused` event, and `carol@partner.example` signs in. `TestOAuthGoogleOwnedDomains_WhoSignsIn` and `TestOAuthGoogleOwnedDomains_IDTokenRoute` run it on the three engines.

## Step 18 — Build the providers from settings, and draw their buttons

Use this when which providers an install offers is configuration, not code: Google when its client is set, the customer's own single sign-on when its issuer is set. [`oauth.Settings`](ds:block?id=oauth-settings-7wk3nq9x) is one provider as strings (a Google one may name a `HostedDomain`, the Workspace its accounts must belong to: the chooser is narrowed and the `hd` claim checked, as [`GoogleWorkspace`](ds:block?id=oauth-googleworkspace-8vn2kq4x) does; or `OwnedDomains`, a comma-separated list of the app's own domains whose addresses must belong to their Workspace while every other address is let through, as [`GoogleOwnedDomains`](ds:block?id=oauth-googleowneddomains-3wq8kn6v) does), and `oauth.FromSettings` turns a list of them into providers, in the order given, which is the order of the buttons:

<!-- ds:block id=oauth-fromsettings-9wq2nk6x -->
**FromSettings** · [`plugin/oauth/settings.go:177-195`](../../plugin/oauth/settings.go#L177-L195)

```go
func FromSettings(list ...Settings) ([]Provider, error) {
	out := make([]Provider, 0, len(list))
	seen := make([]string, 0, len(list))
	for _, s := range list {
		prov, err := s.build()
		if err != nil {
			return nil, err
		}
		if slices.Contains(seen, prov.Name()) {
			return nil, fmt.Errorf("%w: the provider id %q is used twice", ErrSettings, prov.Name())
		}
		if err := ValidateProvider(prov); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSettings, err)
		}
		seen = append(seen, prov.Name())
		out = append(out, prov)
	}
	return out, nil
}
```
<!-- /ds:block hash=349874 -->

| Kind | Needs | Name (route id) | Display name |
|---|---|---|---|
| `oauth.KindGoogle` | `ClientID`, `ClientSecret` | `google` | Google |
| `oauth.KindOIDC` | `Issuer`, `ClientID`, `ClientSecret`; optional `ID`, `Title` | `ID`, or [`sso`](ds:block?id=oauth-settingsdefaults-2kq7wn4x) | `Title`, or "Single sign-on" |

A refusal wraps `oauth.ErrSettings` and says which kind lacks what, never a value, so a client secret cannot reach a log through a start-up error: a provider with a client id and no secret, an issuer that is not an `http(s)` URL, an OIDC id that is `google` or `dev` or not a route-safe name, a name used twice, an unknown kind. No settings at all is an empty list and no error. [`Settings.RouteID()`](ds:block?id=oauth-settings-routeid-4nq8wk2x) is the provider's name before it is built; accounts are stored under it, so it must not change for a provider in use.

The whole wiring, with the stand-in of Step 19 added in development and the rule of Step 17:

<!-- ds:block id=gatedapp-newapp-7wn3kq5x -->
**newApp** · [`examples/gated-app/main.go:219-251`](../../examples/gated-app/main.go#L219-L251)

```go
func newApp(db *sql.DB, base string, cfg config) (*app, error) {
	providers, err := oauth.FromSettings(cfg.Providers...)
	if err != nil {
		return nil, err
	}
	var dev *oauthdev.Issuer
	if cfg.Development {
		dev, err = oauthdev.New(base, oauthdev.Development(cfg.Development), oauthdev.BackendURL(cfg.BackendURL))
		if err != nil {
			return nil, err
		}
		providers = append(providers, dev.Provider())
	}
	allow := cfg.Allow
	allow.Exempt = []string{oauthdev.ProviderID}
	allow.Development = cfg.Development

	op := oauth.New(
		oauth.WithProviders(providers...),
		oauth.AllowList(allow),
		oauth.CallbackOrigin(cfg.CallbackOrigin, oauthdev.ProviderID),
		oauth.ErrorURL(signInPage),
	)
	a, err := auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(base),
		auth.WithPlugins(email.New(email.WithMailer(logMailer{})), op),
	)
	if err != nil {
		return nil, err
	}
	return &app{auth: a, oauth: op, dev: dev, allow: allow}, nil
}
```
<!-- /ds:block hash=b69ce2 -->

For the sign-in page, the providers list now says what a button needs beyond its name. `op.Providers()` and `GET /auth/oauth/providers` answer each provider's id, display name, icon key and whether it is a development stand-in:

<!-- ds:block id=providerinfo-x2kt7wnq -->
**ProviderInfo** · [`plugin/oauth/display.go:61-68`](../../plugin/oauth/display.go#L61-L68)

```go
type ProviderInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Icon is the key of the provider's mark, "" when it names none.
	Icon string `json:"icon,omitempty"`
	// Development is true for a development stand-in only.
	Development bool `json:"development,omitempty"`
}
```
<!-- /ds:block hash=50a5bf -->

```json
{"providers":[{"id":"google","name":"Google","icon":"google"},{"id":"sso","name":"Acme SSO","icon":"sso"},{"id":"dev","name":"Dev sign-in","icon":"sso","development":true}]}
```

An icon is a key ([`oauth.IconGoogle`, `oauth.IconSSO`](ds:block?id=oauth-iconkeys-8kq2wn5x), or one of the app's own), never a picture: the page maps it and falls back to a generic mark. `FromSettings` sets them; a provider built by hand sets `Icon` and `Development` on `*oauth.OAuth2` or `*oauth.OIDCProvider`, and a provider of the app's own type implements [`oauth.Describer`](ds:block?id=oauth-describer-3wq8nk5x). A provider that sets neither is listed exactly as before, with neither field in the JSON.

The address to register at a provider is [`op.RedirectURI(provider)`](ds:block?id=oauth-redirecturi-5kq9wn3x): what the plugin sends, whatever sets it (the default, `CallbackURL`, or `CallbackOrigin` of Step 20). It answers for any provider name, so a setup page can show the address before the provider is configured.

Check: `go run ./gated-app` with `GOOGLE_CLIENT_ID` set logs `register this redirect URI for Google: …`, and `curl -s localhost:8081/api/sign-in` lists the button. `TestOAuthFromSettings_BuildsProvidersInOrder`, `TestOAuthFromSettings_Refusals`, `TestOAuthProviders_IconAndDevelopment`, `TestOAuthRedirectURI` and `TestConformance_FromSettings` (the conformance kit against the built OIDC provider) pin it.

## Step 19 — Sign in with a stand-in provider in development

Use this to run the whole provider sign-in (start, redirect, consent, code, token exchange, profile, callback, session) on a laptop and in browser tests with no client registered anywhere. [`plugin/oauth/oauthdev`](../../plugin/oauth/oauthdev) is a provider the app serves itself: its consent page lists a few made-up people, and a click signs in as one.

It approves whoever clicks, so it is guarded. [`oauthdev.New`](ds:block?id=oauthdev-new-4wk9nq3x) builds it only when the app states it runs in development, and refuses with `oauthdev.ErrNotDevelopment` otherwise. Pass the app's own environment setting, never the constant `true`, so that the same line in production is a start-up error:

```go
dev, err := oauthdev.New(baseURL, oauthdev.Development(cfg.Env == "dev"))
```

Mount its pages, give its provider to the plugin after the real ones, and open its three request shapes when the app sits behind a gate:

<!-- ds:block id=gatedapp-handler-8wk3nq5x -->
**app.handler** · [`examples/gated-app/main.go:282-299`](../../examples/gated-app/main.go#L282-L299)

```go
func (p *app) handler() (http.Handler, error) {
	opts := []authhttp.Option{authhttp.Prefix(authPrefix)}
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(p.auth, opts...))
	if p.dev != nil {
		mux.Handle(oauthdev.PathPrefix+"/", p.dev)
	}
	mux.HandleFunc("GET "+signInPage, signIn)
	mux.HandleFunc("GET "+routeSignIn, p.signInInfo)
	mux.HandleFunc("GET "+routeMe, me)
	mux.HandleFunc("GET "+routeHealth, health)

	gate, err := authhttp.Gate(p.auth, p.publicRoutes(), opts...)
	if err != nil {
		return nil, err
	}
	return p.oauth.CallbackRelay(gate(mux)), nil
}
```
<!-- /ds:block hash=f1bc31 -->

What to know:

- The provider is named [`dev`](ds:block?id=oauthdev-names-6wq3nk8x) and a persona's account is stored under the subject `dev|<key>`, so its accounts never collide with a real provider's in the same database. The address is reported as verified.
- The people are [`DefaultPersonas()`](ds:block?id=oauthdev-defaultpersonas-8wk2nq4x): alice, bob, carol and erin at `example.com`. [`oauthdev.Personas(…)`](ds:block?id=oauthdev-personas-2wq7nk9x) replaces them. Each consent button carries `data-persona="<key>"`, which is what a browser test clicks.
- The only redirect URI it accepts is the app's own callback for it, on the base URL, so it cannot send a browser to another site. With `CallbackOrigin` (Step 20), keep it on the base URL: `oauth.CallbackOrigin(origin, oauthdev.ProviderID)`.
- [`oauthdev.BackendURL(u)`](ds:block?id=oauthdev-backendurl-9kq3wn6x) is where the server reaches itself for the token exchange when it cannot use its public URL (an app behind a development proxy whose name the server cannot resolve).
- It is in the providers list with `"development": true`, so a page can show it apart. With an allow list (Step 17), name it in `Exempt`.
- Codes and tokens live in memory; a restart only cancels sign-ins in flight.

Check: `APP_ENV=dev go run ./gated-app`, open `http://localhost:8081/sign-in`, click the development button, pick Alice: `/api/me` answers her. `TestOAuthDev_SignsInThroughTheRealFlow` signs personas in through the plugin's own flow on the three engines, and the package's tests pin every refusal (not development, another client, another redirect URI, an unknown persona, a spent code).

## Step 20 — Register the redirect URI on another origin

Use this when a provider refuses the app's own origin as a redirect URI. The usual case is a local clone served on a `.localhost` name (`https://acme.localhost`), which Google does not accept; registering `http://localhost:8081/auth/oauth/google/callback` works, but the flow began on the other origin and its cookie lives there. An app behind a gateway can need the same.

Two halves. [`oauth.CallbackOrigin(origin, keep...)`](ds:block?id=oauth-callbackorigin-3nq7wk5x) makes the plugin send `origin + /auth/oauth/<provider>/callback` as the redirect URI. The relay, mounted in front of every route, answers a callback that arrives on that origin with a redirect to the same path and query on the base URL, where the library's own callback runs:

<!-- ds:block id=oauth-callbackrelay-8wk2nq4x -->
**Plugin.CallbackRelay** · [`plugin/oauth/callbackorigin.go:257-265`](../../plugin/oauth/callbackorigin.go#L257-L265)

```go
func (p *Plugin) CallbackRelay(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read per request: auth.New sets the relay after an app may have
		// built its handler chain.
		if !p.relay.relay(w, r) {
			next.ServeHTTP(w, r)
		}
	})
}
```
<!-- /ds:block hash=5323b7 -->

- Only a `GET` of a provider's callback path that arrives on the callback origin's host is relayed; every other request goes through untouched. The host is the first `X-Forwarded-Host` when a proxy set one, else `Host`.
- It redirects nowhere but the base URL given to `auth.WithBaseURL`, with `Cache-Control: no-store` because a code works once. It cannot send a browser to another site.
- `origin` is an `http(s)` origin with no path, on another host than the base URL. An empty origin, or the base URL itself, turns the option off: the relay then passes everything, so an app wires both unconditionally and sets the origin only where it is needed.
- The providers named in `keep` stay on the base URL. Name the development stand-in there (Step 19).
- `auth.New` refuses, naming the option (`oauth.ErrCallbackOrigin`): an origin that is not one, the base URL's own host, a base URL that is not an origin, and `CallbackURL` beside it.

This is not [`oauthproxy`](oauthproxy.md), which serves preview deployments with separate databases through production's callback and a shared secret. Here one app answers on two origins.

Check: with `CALLBACK_ORIGIN=http://127.0.0.1:8081`, `curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' 'http://127.0.0.1:8081/auth/oauth/google/callback?code=c&state=s'` prints `302 http://localhost:8081/auth/oauth/google/callback?code=c&state=s`. `TestOAuthCallbackOrigin_RelayAndFlow` and `TestOAuthCallbackOrigin_OffAndRefusals` pin the relay, the redirect URI at the start and at the exchange, and every refusal.


## Step 21 — Show redirect addresses and relay callbacks before any provider exists

Use this when an app starts with no provider configured yet: its set-up page tells the operator which redirect address to register at Google or at their single sign-on, and only then are the client id and secret entered. `RedirectURI` and `CallbackRelay` (Steps 18 and 20) are methods of the plugin, and `oauth.New` refuses an empty provider list, so an app that builds its providers at start only has no plugin to ask (one whose providers an administrator sets up later has one from the start: Step 22). `oauth.NewCallbacks(baseURL, origin, keep...)` answers without one:

<!-- ds:block id=membersonly-redirects-8w4qk7nm -->
**redirects** · [`examples/members-only/main.go:449-455`](../../examples/members-only/main.go#L449-L455)

```go
func redirects(callbacks *oauth.Callbacks) map[string]string {
	out := map[string]string{}
	for _, kind := range providerKinds {
		out[kind.RouteID()] = callbacks.RedirectURI(kind.RouteID())
	}
	return out
}
```
<!-- /ds:block hash=0b6c6b -->

```go
callbacks, err := oauth.NewCallbacks(baseURL, os.Getenv("CALLBACK_ORIGIN"))
if err != nil {
	log.Fatal(err) // a bad callback origin fails the start, with or without a provider
}
handler := callbacks.Relay(mux)
```

- `NewCallbacks` checks the origin by `CallbackOrigin`'s rules and refuses with the same errors, each wrapping `oauth.ErrCallbackOrigin`: not an http(s) origin, a path or query, the base URL's own host, a base URL that is not an origin. An empty origin, or the base URL itself, is no relay.
- `callbacks.RedirectURI(provider)` is the address to register for any provider name, configured or not: the callback origin + `/auth/oauth/<provider>/callback`, or the base URL + the same path for a provider named in `keep` and when there is no origin.
- `callbacks.Relay(next)` is the relay of Step 20: a `GET` of a callback path arriving on the callback origin's host is answered with a never-cached 302 to the same path and query on the base URL, and nowhere else. `callbacks.Relays()` says whether there is anything to relay.
- The nil value is safe: no redirect URI, everything passed on.

It is not a second implementation. `CallbackOrigin`, `(*Plugin).RedirectURI` and `(*Plugin).CallbackRelay` run on a `Callbacks` the plugin builds from the same arguments, so once a provider is configured and the plugin wired with `oauth.CallbackOrigin(origin, keep...)`, its answers are the ones the set-up page showed. Give both the same base URL, origin and `keep`.

Check: `TestOAuthCallbacks` asks a `Callbacks` and a wired plugin the same questions and compares every answer, relays and refusals included; `TestSetup_ShowsRedirectAddressesAndRelays` in [examples/members-only](../../examples/members-only) reads the set-up page before any provider is set up.

## Step 22 — Let an administrator set up providers while the app runs

Use this when the person who runs an install sets up sign-in from inside the app: a settings page takes a Google client, or the issuer, client id and secret of the company's own single sign-on, and the button must be on the sign-in page the moment it is saved, in every process of the app, with no restart; switched off, it must be gone just as fast. Providers given to `WithProviders` are fixed when the plugin is built, so before this the only way was to restart the app with new settings.

`oauth.WithProviderSource(src, names...)` declares the names such providers live under. Each name gets its start and callback routes from the start (the transports mount routes once), and the provider behind it is asked of `src` on every request and listing that reaches it. A [`ProviderSource`](../../plugin/oauth/source.go) has one method, `Provider(ctx, name) (Provider, bool, error)`; `oauth.ProviderSourceFunc` adapts a function. The members-only example keeps what the owner saved and answers from memory:

<!-- ds:block id=membersonly-signinsource-6wq3kn8x -->
**signInSettings.Provider** · [`examples/members-only/main.go:487-492`](../../examples/members-only/main.go#L487-L492)

```go
func (s *signInSettings) Provider(_ context.Context, name string) (oauth.Provider, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.byID[name]
	return p, ok, nil
}
```
<!-- /ds:block hash=e4abc5 -->

The plugin is built with the names once, here `google` and `sso` (the names `oauth.Settings.RouteID` gives each kind), beside `NoSignUp` because nobody signs up in that app:

```go
oauth.New(oauth.WithProviderSource(signIn, "google", "sso"), oauth.NoSignUp(), oauth.CallbackOrigin(origin), oauth.PublicNetworkOnly())
```

The owner types the issuer, and the server then calls it, its token, key-set and userinfo endpoints, and whatever endpoints its discovery document names. Without a guard an owner (or anyone who can write the settings) could point those calls at the app's own network: `https://169.254.169.254` (the cloud metadata service), `https://localhost:6379`, a name that resolves to `10.0.0.5`. [`oauth.PublicNetworkOnly()`](ds:block?id=oauth-publicnetworkonly-4qw8nk2m) puts every provider call of the plugin (discovery, token, refresh, revocation, key set, userinfo and every profile endpoint) through [`auth.PublicOnlyClient`](ds:block?id=core-publiconlyclient-7kq2wn5m): each connection is checked after DNS by `auth.DialPublicOnly`, so a name that changes its answer between two calls is refused too, no proxy is taken from the environment, and a URL that is not https is refused before any connection (`oauth.ErrInsecureProviderURL`). A refused call fails the flow like any provider failure (`502 oauth.provider_failed`) and the reason is logged. It guards the default client or the one given to `WithHTTPClient`, in either order, keeping its timeout and TLS settings; a client whose transport is not an `*http.Transport`, or sets its own TLS dialer, cannot be guarded, and `auth.New` fails with `auth.ErrUnguardableTransport`. It is off by default, because providers are usually the app's own configuration and development points them at a local issuer: turn it on outside development whenever the issuer comes from someone else. See [the SSRF guard](../concepts/ssrf-guard.md).

Check: `TestPublicNetworkOnly_InternalIssuerIsRefused`, `TestPublicNetworkOnly_EveryProviderCall`, `TestPublicNetworkOnly_PlainHTTPIsRefused`, `TestPublicNetworkOnly_ClientHandling`, and the example's `TestSignInSettings_InternalIssuerIsNeverCalled`.

The settings page checks what the owner typed the way the plugin will use it (`oauth.FromSettings`: a half-set provider or an issuer that is no http(s) URL is refused with what is missing, never a value) and puts the provider in use:

<!-- ds:block id=membersonly-savesignin-3nq8wk5x -->
**signInSettings.saveSignIn** · [`examples/members-only/main.go:529-544`](../../examples/members-only/main.go#L529-L544)

```go
func (s *signInSettings) saveSignIn(ctx context.Context, orgs *organization.Plugin, in signInRequest) error {
	if err := ownerOf(ctx, orgs, in.OrgID); err != nil {
		return err
	}
	if in.Kind != oauth.KindGoogle && in.Kind != oauth.KindOIDC {
		return errSignInKind
	}
	built, err := oauth.FromSettings(oauth.Settings{Kind: in.Kind, Title: in.Title, Issuer: in.Issuer, ClientID: in.ClientID, ClientSecret: in.ClientSecret})
	if err != nil {
		return auth.NewError("widgets.sign_in_settings", http.StatusBadRequest, strings.TrimPrefix(err.Error(), oauth.ErrSettings.Error()+": "))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[built[0].Name()] = built[0]
	return nil
}
```
<!-- /ds:block hash=cd5b75 -->

- While a name has no provider it is not in `GET /oauth/providers` or `SignInMethods`, and its start and callback answer [`ErrProviderNotSetUp`](../../plugin/oauth/source.go) (`oauth.provider_not_set_up`, 404; a callback lands on `ErrorURL`). A provider switched off between a start and its callback ends that flow the same way.
- A source error, a provider whose `Name` is not the name asked for, and one that fails `ValidateProvider` each count as none, logged with the name and the reason, never a value. The source should answer from memory and build a provider again only when its settings changed: an OpenID Connect provider caches its discovery document and keys. A real app reads its settings table (with the secret sealed) and keeps the built provider until the row changes, so every process of the app answers the same.
- A provider from a source serves the redirect flow, the Go API's `Start` and `Callback`, re-authentication, `Tokens`, `Refresh`, `Profile` and revocation on unlink. ID-token sign-in, provider logout routes and form-post callbacks are mounted per provider when the plugin is built, so they exist only for `WithProviders`' providers; so do `AllowProviderInitiated`, `SkipBrokenProviders` and AllowList's `hd` hint and check, which are fixed when the plugin is built. A source whose Google provider must stay in one Workspace domain builds it with [`oauth.GoogleWorkspace(id, secret, domain)`](ds:block?id=oauth-googleworkspace-8vn2kq4x) from the current setting (or `Settings{Kind: KindGoogle, HostedDomain: domain}` through `FromSettings`): the chooser is narrowed to the domain and a profile without that verified `hd` claim, such as a personal Google account made with a work address, is refused with `403 oauth.hosted_domain` ([`ErrNotInHostedDomain`](ds:block?id=oauth-errnotinhosteddomain-3qk8wn5v)). When the setting changes, the source hands out a provider built with the new domain and the next sign-in is held to it. `TestOAuthGoogleWorkspace_DomainFromARunTimeSetting` runs it on the three engines. Owned domains (Step 17) work the same way: [`oauth.GoogleOwnedDomains(id, secret, owned...)`](ds:block?id=oauth-googleowneddomains-3wq8kn6v) from the current setting, or `Settings{Kind: KindGoogle, OwnedDomains: "example.com,example.org"}`.
- The names are fixed: they are route segments, the redirect addresses registered at the providers (Step 21 shows them before anything is set up), and the provider names accounts are stored under. `auth.New` refuses a nil source, no names, a name that is not route-safe, and a name used twice or also given to `WithProviders` (`oauth.ErrProviderSource`). A plugin with only a source passes `auth.New`'s "no sign-in method" check.

Check: `go run ./members-only`, sign in as the owner, `POST /settings/sign-in` with `{"orgId":"…","kind":"google","clientId":"…","clientSecret":"…"}`, and `curl -s localhost:8081/auth/oauth/providers` lists Google at once; `POST /settings/sign-in/remove` takes it away. `TestOAuthProviderSource_AppearsAndGoesWithoutRestart`, `TestOAuthProviderSource_GuardsWhatTheSourceGives` and `TestOAuthProviderSource_Refusals` (integration) and `TestSignInSettings_OwnerSetsUpAProviderWithoutRestart` (examples/members-only) pin it.

## Step 22b — Let an administrator check a provider before anyone relies on it

An administrator who just entered a client id and secret (Step 22) wants to know they work before telling everyone. [`oauth.ProviderChecks`](ds:block?id=oauth-providerchecks-6tq2wn8x) adds `POST /auth/oauth/check`: the sign-in round trip with nothing at the end of it. The plugin exchanges the code and reads the profile exactly as a sign-in does, then signs nobody in, creates nobody, links nothing, spends no ID token, keeps no token and leaves the administrator's own session as it was, whoever the provider account belongs to. The app says who may check and keeps the outcome with a [`Checker`](ds:block?id=oauth-checker-3pk8wq6n):

```go
type providerChecks struct{ store *checkStore }

func (k providerChecks) AllowCheck(ctx context.Context, c *auth.Call) error {
	return requireAdmin(ctx, c.User.ID) // an *auth.Error is answered as it is
}

func (k providerChecks) RecordCheck(ctx context.Context, r oauth.CheckResult) error {
	return k.store.Save(ctx, r) // provider, who, when, OK, the address or the provider's words
}

oauth.New(oauth.WithProviders(google), oauth.ProviderChecks(providerChecks{store}))
```

The page posts `{"provider":"google","returnTo":"/admin/sign-in"}` and opens the answered `url` (a new tab keeps the page). The browser comes back to `returnTo` with `?oauthCheck=passed`, or with `?error=<code>` when the provider refused at its page (`oauth.denied`, recorded with its `error` and `error_description`) or the exchange failed (`oauth.provider_failed`, recorded with why); the page then reads the recorded outcome. The flow is bound to the session that started it and `AllowCheck` is asked again at the callback, so a callback on another session or in another browser is refused before the code is exchanged; an impersonation session cannot check.

A page that holds a bearer token instead of a cookie starts the check the same way, with the token in `Authorization`. The callback is a navigation and carries no session, so the plugin records in the flow's state who started it and, at the callback, takes that session back only while it is still alive: the outcome is recorded under the administrator, `AllowCheck` is asked again with them, and a session that ended in between refuses the check. A check started with a cookie still needs the cookie back.

Check: `TestOAuthCheck_PassesWithoutSigningAnyoneIn`, `TestOAuthCheck_Failures`, `TestOAuthCheck_Refusals`, `TestOAuthCheck_OffByDefault`., `TestOAuthCheck_BearerStart`.

## Step 23 — Mount the auth handler somewhere else

Use this when the app's top-level paths are not its own: `/acme` is the acme workspace's page and `/acme/<anything>` that workspace's content, so every path of the app itself lives under `/-/` and the auth handler moves to `/-/auth`. Left at `/auth`, a workspace named `auth` would lose `/auth/…` to the library. `authhttp.Prefix` moves the routes; the plugin must also know, because the redirect URI it sends to every provider is a path of the handler. [`oauth.MountPrefix(prefix)`](ds:block?id=oauth-mountprefix-6hdwd4v9) tells it, and in development [`oauthdev.Mount(path)`](ds:block?id=oauthdev-mount-nd7aegpp) moves the stand-in's pages (Step 19) and [`oauthdev.AuthPrefix(prefix)`](ds:block?id=oauthdev-authprefix-fgygywpe) the one callback it accepts:

<!-- ds:block id=dashmount-newapp-c2wafej5 -->
**newApp** · [`examples/dash-mount/main.go:103-119`](../../examples/dash-mount/main.go#L103-L119)

```go
func newApp(db *sql.DB, base string, development bool) (*app, error) {
	dev, err := oauthdev.New(base, oauthdev.Development(development),
		oauthdev.Mount(devPath), oauthdev.AuthPrefix(authPrefix))
	if err != nil {
		return nil, errors.Join(errNotDevelopment, err)
	}
	op := oauth.New(oauth.WithProviders(dev.Provider()), oauth.MountPrefix(authPrefix))
	a, err := auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(base),
		auth.WithPlugins(email.New(email.WithMailer(logMailer{})), op),
	)
	if err != nil {
		return nil, err
	}
	return &app{auth: a, oauth: op, dev: dev}, nil
}
```
<!-- /ds:block hash=8a44fb -->

Then mount both where they said they are, with the same prefix for `authhttp.Prefix`, and the stand-in at [`dev.Path()`](ds:block?id=oauthdev-issuer-path-vxanww8f) `+ "/"`:

<!-- ds:block id=dashmount-handler-sr8ua6pc -->
**app.handler** · [`examples/dash-mount/main.go:126-148`](../../examples/dash-mount/main.go#L126-L148)

```go
func (p *app) handler() (http.Handler, error) {
	opts := []authhttp.Option{authhttp.Prefix(authPrefix)}
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(p.auth, opts...))
	mux.Handle(p.dev.Path()+"/", p.dev)
	mux.HandleFunc("GET "+routeMe, me)
	public := append(p.dev.Public(),
		authhttp.Public{Pattern: "GET " + authPrefix + "/oauth/{provider}/start", Reason: "sign-in start: a signed-out browser begins the flow"},
		authhttp.Public{Pattern: "GET " + authPrefix + "/oauth/{provider}/callback", Reason: "the provider's redirect back to a not-yet-signed-in browser"},
	)
	gate, err := authhttp.Gate(p.auth, public, opts...)
	if err != nil {
		return nil, err
	}
	app := gate(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == appPrefix || strings.HasPrefix(r.URL.Path, appPrefix+"/") {
			app.ServeHTTP(w, r)
			return
		}
		workspace(w, r)
	}), nil
}
```
<!-- /ds:block hash=6637fa -->

- The default redirect URI becomes the base URL + prefix + `/oauth/<provider>/callback`, and [`(*Plugin).RedirectURI`](ds:block?id=oauth-redirecturi-5kq9wn3x) answers it: register that address at each provider. `CallbackURL`, when given, still sets the redirect URI itself.
- With `CallbackOrigin` (Step 20) the redirect URIs on the other origin and the paths the relay answers are under the prefix too; a callback arriving on the default `/auth` path is then an ordinary request and passes on.
- An app with no provider yet (Step 21) uses [`oauth.NewCallbacksAt(prefix, baseURL, origin, keep...)`](ds:block?id=oauth-newcallbacksat-z2fjywq6), which is `NewCallbacks` at the prefix; give it the same prefix and its answers are the plugin's.
- The prefix starts with `/` and does not end with one; `/` alone, a query, a fragment or a space is refused by `auth.New` and by `NewCallbacksAt` with an error wrapping `oauth.ErrMountPrefix`, and by `oauthdev.New` with `oauthdev.ErrPath`. Without the options everything stays at `/auth` and `/dev/oauth`, byte for byte as before.

Check: `APP_ENV=dev go run ./dash-mount`, open `http://localhost:8081/-/auth/oauth/dev/start`, pick Alice, and `http://localhost:8081/-/api/me` answers her; `http://localhost:8081/auth/oauth/dev/start` is a workspace page. `TestDashMount_SignsInUnderTheAppPrefix` (examples/dash-mount), `TestOAuthMountPrefix_RedirectURIsAndRelay`, `TestOAuthMountPrefix_Refusals` and `TestOAuthDev_SignsInAtAnotherMount` (integration) pin it.

## Options you may want

| Option | Use it when |
|---|---|
| `oauth.ErrorURL("/sign-in")` | A failed callback should land on a page with `?error=<code>` instead of answering JSON; `errorTo=` on a start names another page for one flow |
| `oauth.WithServerContext(fn)` | Server-set values must reach the callback without the client being able to set them (Step 10) |
| `oauth.ExposeAccessTokens()` | The page itself must call the provider's API with the user's token; read the risk in Step 7 first |
| `OAuth2.NoPKCE` | One provider's web flow has no PKCE and refuses the parameters; per provider, never on a public client |
| `oauth.PostLogoutURL(fn)` | The provider should send the browser somewhere other than the base URL after a logout (register it at the provider) |
| `OAuth2.IDToken` / `OIDCProvider.IDToken` | A native app sends the provider's ID token (Step 8); `Audiences` for the app's own client ids, `RequireNonce` to refuse tokens without one (for a provider under `AllowClientNonces`), `ProfileFromToken` for a provider with no userinfo endpoint |
| `OAuth2.EndSessionURL` | A plain OAuth 2.0 provider with an RP-initiated logout endpoint; discovered for an OIDC issuer |
| `OAuth2.ClientSecretFunc` | The client secret is computed per request, as Apple's is (`oauth.AppleClientSecret`) |
| `oauth.Apple(clientID, secret, bundleIDs...)` | Sign in with Apple, web and native |
| `oauth.AppleWithEmail(clientID, secret, bundleIDs...)` | Sign in with Apple on the web with the person's email and name (Apple's form post, relayed through `POST …/apple/callback`) |
| `OAuth2.Headers`, `OIDCProvider.DiscoveryHeaders` | The provider wants a header on its token or discovery requests |
| `/start?data=…` | A referral code or source should come back in `CallbackResult.Data` (at most [1024](ds:block?id=maxflowdatalength-q9tz3nwm) characters) |
| `oauth.WithStateTTL(d)` | People need more or less than [10 minutes](ds:block?id=defaultstatettl-zsf722py) at the provider before the callback is refused as expired |
| `oauth.CallbackURL(fn)` | The callback host or path differs from what the base URL and the mount prefix give |
| `oauth.MountPrefix(prefix)` | The handler is not mounted at `/auth` (Step 23) |
| `oauth.CallbackOrigin(origin, keep...)` with `op.CallbackRelay(next)` | A provider refuses the app's own origin as a redirect URI, so it is registered on another origin of the same app and relayed (Step 20) |
| `oauth.AllowList(oauth.Allow{…})` | Only listed email domains and addresses may sign in through the providers (Step 17) |
| `oauth.FromSettings(settings...)` | The providers are configuration: Google and an OpenID Connect issuer from strings (Step 18) |
| `oauthdev.New(baseURL, oauthdev.Development(isDev))` | Development needs a provider with no client registered anywhere (Step 19) |
| `oauth.WithHTTPClient(hc)` | Provider calls need a proxy, a CA bundle or a timeout other than 10 seconds |
| `oauth.PublicNetworkOnly()` | Someone other than the app's developer chooses an issuer or endpoint (an install owner's settings page, Step 22): every provider call reaches public addresses over https only, checked after DNS, so an issuer on the app's own network (the cloud metadata address, loopback, a private range) is never called. Leave it off in development |
| `oauth.WithIDTokenReplayGuard(g)` | ID-token claims should live somewhere other than the verification store, such as a shared cache ([replay protection](#replay-protection)) |
| `oauth.AllowIDTokenReplay()` | A native client must post one ID token more than once and cannot ask the SDK for another; a captured token then works until it expires |
| `oauth.WithIDTokenNonceTTL(d)` | The SDK's account picker and consent take more or less than [10 minutes](ds:block?id=oauth-defaultidtokennoncettl-9vn2kw4q) between fetching a nonce and posting the ID token; not positive fails `auth.New` |
| `oauth.AllowClientNonces(provider, …)` | A native SDK cannot pass a server-issued nonce through; the named providers' ID-token routes take the app's own nonce (or none), and only the replay guard stops a token that travelled |
| (always) | Provider calls never follow a redirect (`oauth.ErrRedirectRefused`, logged, answered `502 oauth.provider_failed`), an SSRF rule; a client given to `WithHTTPClient` gets the same policy unless it sets its own `CheckRedirect` |
| `oauth.StoreTokens(key)` | Your app calls the provider's API for the user later (Step 7); `oauth.StoreTokens()` with no key seals under the `auth.WithSecret` key instead, and a rotated secret keeps old tokens opening |
| `oauth.NoSignUp(providers...)` | Accounts are invited, not opened: a stranger's callback is `403 oauth.sign_up_disabled`, while linked accounts, verified-email matches and link flows still work; name providers to close only those |
| `oauth.RequireVerifiedEmail()` | No session may rest on an address the provider has not verified: such a callback is `403 oauth.email_unverified` (link flows excepted) |
| `oauth.RequireEmail()` | Every user must be reachable: a provider account that shares no email is `403 oauth.email_not_found` before anything is written (link flows excepted) |
| `oauth.VerifyEmailBeforeSignIn()` | The user is created, but no session is issued until the address is verified; the browser lands on the error page with `?error=oauth.email_not_verified` and the result says `emailVerificationRequired: true` (the id-token and provider-initiated routes too). The person verifies through plugin/email's resend and verify routes and signs in again |
| `oauth.AllowUnlinkingAll()` | Unlink may remove the last sign-in method (default: `409 auth.last_sign_in_method`) |
| `oauth.LinkUnverifiedLocalEmail()` | An escape hatch warned about at start: a verified provider address links to a local account whose address was never verified. Risk: account pre-hijacking (someone registers the victim's address first with a password of their own). |
| `oauth.StateInCookie()` | Keep the flow in a sealed flow cookie instead of a verification row; needs `auth.WithSecret`. |
| `oauth.UpdateProfileOnSignIn()` | A new name or avatar at the provider should show up here on the next sign-in, not only at creation |
| `oauth.NoImplicitLinking()` | Every link must be deliberate: a verified-email match is `409 oauth.account_exists` until the person links from settings; the hooks see `ActionLinkRefused` |
| [`oauth.RefuseAddressChange(providers...)`](ds:block?id=oauth-refuseaddresschange-6qp3wm8k), [`oauth.OnAddressChange(fn)`](ds:block?id=oauth-onaddresschange-2vk8nq4w) | A returning provider account with another address than the recorded one is `403 oauth.address_changed`; the hook hears of every change after the transaction; Step 5 |
| `oauth.TrustedProviders("github")` | A provider you know verifies addresses but does not flag them, so its address may link to a verified identity; never for one that does not verify |
| `oauth.RequireSameEmailOnLink()` | Settings may only attach a provider account whose address is already on the user (`409 oauth.email_mismatch` otherwise) |
| A `Provider` of your own | A provider the library does not ship: fill an `*oauth.OAuth2` with its URLs and a `FetchProfile`, or implement the interface |
| `OAuth2.TokenAuth` | The provider wants the secret as HTTP Basic (`oauth.ClientSecretBasic`: Reddit, PayPal, Zoom, X, Cloudflare) or is a public client with no secret (`oauth.PublicClient`, PKCE alone) |
| `OAuth2.AuthParams` | Static authorization parameters: `prompt=select_account`, `access_type=offline`, `hd=acme.example`, `display=popup`; the protocol's own keys are ignored |
| `OAuth2.TokenParams` | Static token-request parameters, such as an `audience` |
| `OAuth2.OptionalScopes` | Incremental authorization: `/start?scopes=calendar` adds an allow-listed scope for one flow (`oauth.bad_scope` otherwise), also on a link flow |
| `OAuth2.OptionalParams` | Per-request authorization parameters: `/start?params=display%3Dpopup%26ui_locales%3Dde` forwards each listed name (`oauth.bad_param` otherwise; `state`, `redirect_uri` and the other protocol parameters never pass) |
| `OAuth2.TokenLifetime` | The provider's token response has no `expires_in`, and `Tokens` should still refresh |
| `oauth.ValidateProfile(fn)` | Some provider accounts must not sign in: a Workspace domain allow-list, a refused address; the hook sees the profile and the raw claims before anything is written (Step 11) |
| `oauth.OnResolved(fn)` | Provider claims belong in your own user columns, written in the same transaction as the sign-up (Step 11) |
| `oauth.ExplicitSignUp(providers...)` | Sign-up and sign-in are separate buttons, and a sign-in must never create an account (Step 12); `signUp=true` on the start marks a sign-up |
| `/start?newUserTo=/welcome` | A brand-new user should land on an onboarding page (Step 12) |
| `oauth.Microsoft`, `oauth.Discord`, … | One of the providers the package ships a preset for (Step 13); `oauth.Presets` lists them |
| `g.IDToken = oauth.GoogleIDTokens(audiences...)` | Google One Tap or the Google mobile SDKs hand your app a Google ID token (Step 13); `GoogleIDTokensFor(domain, …)` restricts it to one Workspace |
| `OAuth2.TokenAuth = oauth.PrivateKeyJWT` + `ClientAssertion` | The provider takes a signed assertion instead of a client secret (Entra ID workload identity, certificate credentials) |
| `OAuth2.RefreshParams` | The refresh grant takes a parameter the code exchange does not |
| `OAuth2.RevokeURL` | Unlinking should revoke the stored tokens at the provider too (RFC 7009); discovered for an OIDC issuer |
| `OAuth2.AuthorizationIssuer` | The provider sends the RFC 9207 `iss` and the callback should require it; filled from discovery for an OIDC issuer |
| `OAuth2.FetchProfileFromTokens` | The profile call needs more than the access token (a field of the token response, through `TokenSet.Raw`) |
| `OIDCProvider.SubjectClaim`, `oauth.UserInfoProfile(url, claim)` | The issuer's stable identifier is a claim other than `sub` (Entra ID's `oid`) |
| `Plugin.Refresh`, `Plugin.Profile` | The app needs the tokens renewed now, or the provider's current profile, without a new sign-in |
| `/start?prompt=…&loginHint=…&maxAge=…` | Per-request `prompt`, `login_hint` and `max_age` (seconds; `0` asks the provider to authenticate the person now) for any `*oauth.OAuth2` or `*oauth.OIDCProvider` |
| `oauth.GoogleProfileFor(url, "acme.example")` | Only accounts of one Google Workspace domain may sign in; the `hd` claim is checked, not just hinted; a refusal is `403 oauth.hosted_domain` |
| [`oauth.GoogleWorkspace(id, secret, "acme.example")`](ds:block?id=oauth-googleworkspace-8vn2kq4x), `oauth.Settings{HostedDomain: …}` | Google held to one Workspace domain: the chooser hint and the `hd` check together; from a provider source it follows a run-time domain setting (Step 22) |
| [`oauth.GoogleOwnedDomains(id, secret, "example.com")`](ds:block?id=oauth-googleowneddomains-3wq8kn6v), `oauth.Settings{OwnedDomains: …}`, `IDTokenConfig.OwnedDomains` | Google open to every account, with the addresses at the app's own domains held to their Workspace (`hd`); no chooser hint; a refusal is `403 oauth.not_workspace_account` (Step 17) |
| [`oauth.OnWorkspaceRefused(fn)`](ds:block?id=oauth-onworkspacerefused-6kq2wn8v) | Hear of every account a Workspace rule (hosted or owned domains) refused, after the transaction, for an audit row |
| `OAuth2.DisplayName`, `GET /auth/oauth/providers`, `SignInMethods()` | A sign-in page draws its buttons from the configured providers (Step 3) |
| `POST /auth/oauth/logout {"provider"}` | One logout route with the provider in the body instead of the path (Step 9) |
| `OAuth2.GetToken` | The provider's token endpoint is not RFC 6749 and the rest is (Step 14) |
| `OIDCProvider.Fallback` | Sign-in should keep working while the issuer's discovery document is down (Step 15) |
| `oauth.SkipBrokenProviders()` | One broken provider must not take the others down at start (Step 15) |
| `oauth.SkipStateCookieCheck()` | A callback must succeed without the flow cookie (it lands on another domain, or an embedded browser drops cookies), and you accept login CSRF: the state is still single use and checked in the database, but nothing ties it to the browser that started the flow, so an attacker can sign a victim in to the attacker's account. Off by default; logged as a warning at every start. Prefer authhttp's `CookieDomain` or the desktop hand-off. See [Security](../concepts/security.md) |
| `oauth.RestartProviderInitiated("okta")` | People start sign-in from their identity provider's dashboard; the tile's code is dropped and a normal flow restarts (Step 16) |
| `oauth.AllowProviderInitiated("okta")` | The same, signed in from the tile's own code without the second trip; read the risk in Step 16 first |

The same fields exist on `*oauth.OIDCProvider` and are copied onto the discovered endpoints. A `Provider` of your own accepts the per-request parameters by implementing `oauth.ParamsProvider`; otherwise a start carrying them is `400 oauth.params_unsupported` rather than silently dropping them.

<!-- ds:block id=provider-9wm45phy -->
**Provider** · [`plugin/oauth/provider.go:75-84`](../../plugin/oauth/provider.go#L75-L84)

```go
type Provider interface {
	// Name is the route segment and the stored provider name, such as
	// "google". It must match auth.KindNamePattern and never change.
	Name() string
	// AuthCodeURL is where the browser goes to sign in. PKCE is not
	// optional: every URL carries the S256 challenge.
	AuthCodeURL(state, codeChallenge, redirectURI string) string
	// Exchange turns the callback's code into the person's profile.
	Exchange(ctx context.Context, hc *http.Client, code, codeVerifier, redirectURI string) (Profile, error)
}
```
<!-- /ds:block hash=1df656 -->

The option signatures:

<!-- ds:block id=withstatettl-chn8ez43 -->
**WithStateTTL** · [`plugin/oauth/oauth.go:729`](../../plugin/oauth/oauth.go#L729-L729)

```go
func WithStateTTL(d time.Duration) Option { return func(p *Plugin) { p.stateTTL = d } }
```
<!-- /ds:block hash=9289db -->

<!-- ds:block id=callbackurl-drghsqqe -->
**CallbackURL** · [`plugin/oauth/oauth.go:814-821`](../../plugin/oauth/oauth.go#L814-L821)

```go
func CallbackURL(fn func(provider string) string) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauth.CallbackURL", fn) {
			return
		}
		p.callback = fn
	}
}
```
<!-- /ds:block hash=880a6e -->

<!-- ds:block id=withhttpclient-yfjw32mp -->
**WithHTTPClient** · [`plugin/oauth/oauth.go:601`](../../plugin/oauth/oauth.go#L601-L601)

```go
func WithHTTPClient(hc *http.Client) Option { return func(p *Plugin) { p.hc = refuseRedirects(hc) } }
```
<!-- /ds:block hash=aa96ac -->

A provider that can also refresh tokens, and one that must discover its endpoints first:

<!-- ds:block id=refresher-vxfv33e5 -->
**Refresher** · [`plugin/oauth/provider.go:630-632`](../../plugin/oauth/provider.go#L630-L632)

```go
type Refresher interface {
	Refresh(ctx context.Context, hc *http.Client, refreshToken auth.Token) (TokenSet, error)
}
```
<!-- /ds:block hash=fe039b -->

<!-- ds:block id=discoverer-rc677yzv -->
**Discoverer** · [`plugin/oauth/oidc.go:26-28`](../../plugin/oauth/oidc.go#L26-L28)

```go
type Discoverer interface {
	Discover(ctx context.Context, hc *http.Client) error
}
```
<!-- /ds:block hash=2a9de7 -->

The generic OAuth 2.0 provider the built-in ones are values of; fill one for a provider the library does not ship:

The field table in the [package README](../../plugin/oauth/README.md) lists every field of [`oauth.OAuth2`](ds:block?id=oauth2-vwfanjbg) with its default.

The start route is rate-limited to [30](ds:block?id=startiplimit-rfjh9rkw) per IP per minute, because every start writes a state row. The count is per process unless you pass `auth.WithRateStore`; see [Rate limits](../concepts/rate-limits.md).

## From TypeScript

Use this when the account page runs in a browser. The [typed client](../client/README.md) names every route of this guide as a method of `client.oauth`, typed from the Go structs; list `oauth()` in `plugins`. Signing in and linking are page navigations to the start route, never a `fetch`, because the start binds the flow to the browser with a cookie and redirects ([Flows › OAuth](../client/flows.md)):

<!-- ds:block id=flows-oauth-9vk3qm8w -->
**continueWith** · [`clients/ts/examples/flows.ts:80-83`](../../clients/ts/examples/flows.ts#L80-L83)

```typescript
export function continueWith(provider: string, returnTo = "/"): void {
  const query = new URLSearchParams({ returnTo });
  location.assign(`/auth/oauth/${encodeURIComponent(provider)}/start?${query}`);
}
```
<!-- /ds:block hash=06e2d9 -->

The account page lists the configured providers beside the user's linked accounts:

<!-- ds:block id=tsp-oauth-accounts-3wk8qm5x -->
**linkedProviders** · [`clients/ts/examples/plugin-oauth.ts:16-24`](../../clients/ts/examples/plugin-oauth.ts#L16-L24)

```typescript
export async function linkedProviders(): Promise<{ id: string; name: string; linked: OauthAccount[] }[]> {
  const [providers, accounts] = await Promise.all([auth.oauth.providers(), auth.oauth.accounts()]);
  if (providers.error || accounts.error) return [];
  return (providers.data.providers ?? []).map((p) => ({
    id: p.id,
    name: p.name,
    linked: (accounts.data.accounts ?? []).filter((a) => a.provider === p.id),
  }));
}
```
<!-- /ds:block hash=c6f7ec -->

Unlinking needs a recent sign-in. A user with a password re-proves it as [password's From TypeScript](password.md#from-typescript) shows; a user who signs in only with a provider [confirms with a linked provider](#confirm-it-is-still-you-with-a-linked-provider), which leaves the page and comes back:

<!-- ds:block id=tsp-oauth-unlink-9kw3mx6q -->
**unlink** · [`clients/ts/examples/plugin-oauth.ts:94-96`](../../clients/ts/examples/plugin-oauth.ts#L94-L96)

```typescript
export async function unlink(account: OauthAccount): Promise<AuthResult<unknown>> {
  return auth.oauth.unlink({ provider: account.provider, accountId: account.id });
}
```
<!-- /ds:block hash=c4d436 -->

<!-- ds:block id=tsp-oauth-reauth-start-7mq2wk9x -->
**reauthenticateWith** · [`clients/ts/examples/plugin-oauth.ts:33-42`](../../clients/ts/examples/plugin-oauth.ts#L33-L42)

```typescript
export async function reauthenticateWith(provider: string): Promise<string | null> {
  const here = location.pathname + location.search;
  const { data, error } = await auth.oauth.reauthenticate({ provider, returnTo: here, errorTo: here });
  if (error) {
    // oauth.reauth_not_linked: no account of this user at that provider.
    return error.message;
  }
  location.assign(data.url);
  return null;
}
```
<!-- /ds:block hash=dd83f4 -->

<!-- ds:block id=tsp-oauth-reauth-return-4xn8kq2w -->
**afterReauthentication** · [`clients/ts/examples/plugin-oauth.ts:48-60`](../../clients/ts/examples/plugin-oauth.ts#L48-L60)

```typescript
export async function afterReauthentication(askForCode: () => Promise<string>): Promise<"fresh" | "failed" | null> {
  const url = new URL(location.href);
  const outcome = url.searchParams.get("reauth");
  const ticket = url.searchParams.get("reauthTicket");
  for (const name of ["reauth", "reauthTicket"]) url.searchParams.delete(name);
  history.replaceState(history.state, "", url);
  if (outcome === "fresh") return "fresh";
  if (outcome === "second_factor" && ticket) {
    const { data, error } = await auth.twofactor.reauthenticate({ code: await askForCode(), ticket });
    return error === null && data.fresh ? "fresh" : "failed";
  }
  return null;
}
```
<!-- /ds:block hash=cba22d -->

A native app asks for a nonce, has its provider SDK sign the person in with it, re-authenticates with the ID token the SDK returned [on the session it holds](#from-a-native-app-an-id-token), and finishes a due second factor with the ticket:

<!-- ds:block id=tsp-oauth-reauth-idtoken-6wq3kn8m -->
**reauthenticateWithIdToken** · [`clients/ts/examples/plugin-oauth.ts:73-87`](../../clients/ts/examples/plugin-oauth.ts#L73-L87)

```typescript
export async function reauthenticateWithIdToken(provider: string, sdkSignIn: (nonce: string) => Promise<string>, askForCode: () => Promise<string>): Promise<"fresh" | AuthError["code"]> {
  const issued = await auth.oauth.idTokenNonce({ provider });
  if (issued.error) return issued.error.code;
  const nonce = issued.data.nonce;
  const idToken = await sdkSignIn(nonce);
  const { data, error } = await auth.oauth.reauthenticateIdToken({ provider, idToken, nonce });
  if (error) return error.code;
  if (data.fresh) return "fresh";
  if (data.secondFactorRequired && data.ticket) {
    const second = await auth.twofactor.reauthenticate({ code: await askForCode(), ticket: data.ticket });
    if (second.error) return second.error.code;
    if (second.data.fresh) return "fresh";
  }
  return "auth.fresh_session_required";
}
```
<!-- /ds:block hash=5df0ba -->

The codes a frontend handles, explained in [What can go wrong](#what-can-go-wrong): `oauth.state_invalid` and `oauth.denied` on the page `errorTo` names, `oauth.account_exists` and `oauth.linked_elsewhere` after a sign-in or a link, `auth.fresh_session_required` and `auth.last_sign_in_method` on unlink, `oauth.reauth_not_linked` after a re-authentication with the wrong account, `oauth.id_token_invalid` for an ID token that does not verify, `oauth.nonce_invalid` for a nonce that is spent, expired or not issued by this server (ask for a new one), and `auth.rate_limited`.

Try it: `task demo` runs the [React demo](../client/react.md); sign in with "Continue with Demo provider", wait past the fresh window, change the email, and the dialog offers "Continue with Demo provider" (the headless `task ui:e2e` does exactly this, with a pick of another persona refused first).

Pitfalls:

- **The refused action does not rerun by itself after a provider round trip.** The page reloaded, so whatever closure asked is gone; read `?reauth=` once, remove it from the address, and tell the user the change can be made now (the React kit's `useReauthReturn` does this).
- **`returnTo` and `errorTo` must pass the same rule as the sign-in start** (a path on this site or a trusted origin), checked before any state is written.

Every method with its route and types: [TypeScript client reference › oauth](../reference/ts-client.md#oauth).

## What can go wrong

- `403 oauth.sign_up_not_requested` "No account is linked to this provider account. Use sign-up to create one." — `oauth.ExplicitSignUp` applies and the start had no `signUp=true` (or the id-token request no `"signUp": true`).
- `403 oauth.email_not_allowed` "This email address is not allowed to sign in. Ask … to add your address or its domain." — `oauth.AllowList` does not admit the profile: the address is on neither list, the provider did not mark it verified, or (one domain, no address) the Google account is not in that Workspace (Step 17).
- `403 oauth.hosted_domain` "This account is not part of the organization this app signs in." — the Google provider is held to a Workspace domain (`GoogleWorkspace`, `GoogleProfileFor`, `Settings.HostedDomain`) and the account's verified `hd` claim is another domain or none (a personal account). Sign in with the organization account. Before this code existed the refusal was answered `502 oauth.provider_failed`.
- `403 oauth.not_workspace_account` "This address belongs to an organization that signs in with its Google Workspace accounts, and this Google account is not one of them." — the address is at one of the provider's owned domains (`GoogleOwnedDomains`, `Settings.OwnedDomains`, `IDTokenConfig.OwnedDomains`) and the Google account's `hd` claim is another domain or none: a personal account made with a work address. Sign in with the organization's Workspace account (Step 17).
- `auth.New` fails with "oauth.AllowList: a provider is set but nobody is named who may sign in: …" — the list is empty outside development; name a domain or an address, or set `Anyone` on purpose.
- `oauth.FromSettings: OIDC needs an issuer, a client id and a client secret` at start-up — a provider's settings are half filled (Step 18).
- `oauthdev: the stand-in provider approves anyone, so it is built only for an app that states it runs in development: …` at start-up — `oauthdev.New` without `Development(true)`; in production that is the point (Step 19).
- `400 unknown client or redirect_uri` on the stand-in's consent page — `CallbackOrigin` moved the stand-in's redirect URI too; keep it on the base URL with `oauth.CallbackOrigin(origin, oauthdev.ProviderID)`.
- `403 oauth.profile_refused` "This account cannot sign in here." — a `ValidateProfile` hook refused with a plain error; the reason is in the log. A hook that returns an `*auth.Error` is answered with that error instead.
- `404 oauth.cannot_refresh` from `Refresh` — the account has no refresh token, or the provider is not an `oauth.Refresher`.
- `404 oauth.profile_unsupported` from `Profile` — the provider is not an `oauth.ProfileFetcher`, or its profile exists only in the exchange's ID token.
- `400 oauth.state_invalid` on a callback that looks right — the provider sends RFC 9207 `iss` and the value did not match `AuthorizationIssuer`; the log says nothing more, on purpose.
- `auth.New` fails with "oauth: ClientAssertion goes with TokenAuth PrivateKeyJWT, and PrivateKeyJWT needs one" — set both or neither; a `ClientSecret` beside `PrivateKeyJWT` is `ErrProviderIncomplete`.

- `400 oauth.state_invalid` "This sign-in link has expired. Start again." — the state is missing, was already used, expired (`WithStateTTL`), belongs to another provider, or the browser has no flow cookie (the callback URL was opened elsewhere). Also a link flow finished by a browser that is no longer signed in as the user who started it.
- `400 oauth.denied` "Sign-in was cancelled at the provider." — the provider sent `error=access_denied`.
- `502 oauth.provider_failed` "The provider could not be reached. Try again." — discovery or the code exchange failed. The log has the reason (`oauth: exchange failed provider=… error=…`); the client never does. A wrong client secret, a redirect URL that does not match the registered one, and an unreachable issuer all end here.
- `409 oauth.account_exists` — the provider's address matches an existing identity, but the provider did not mark it verified. The user signs in normally and links from settings.
- `409 oauth.linked_elsewhere` — this provider account already belongs to another user.
- `403 oauth.sign_up_disabled` — `oauth.NoSignUp` is set and nothing matched: the person needs an invitation or an existing account.
- `403 oauth.email_unverified` — `oauth.RequireVerifiedEmail` is set and the provider did not vouch for the address.
- `409 oauth.email_mismatch` — `oauth.RequireSameEmailOnLink` is set and the provider account's address is not one of the user's identities.
- `400 oauth.bad_scope` — `/start?scopes=` named a scope the provider does not list in `OptionalScopes`.
- `400 oauth.bad_param` — `/start?params=` named a parameter the provider does not list in `OptionalParams`, or did not parse; or `maxAge` is not a plain non-negative number of seconds, or `max_age` came both as `maxAge` and inside `params`.
- `403 oauth.email_not_found` — `RequireEmail` or `VerifyEmailBeforeSignIn` is set and the provider shared no address; ask for the email scope, or let the person allow it at the provider.
- `?error=oauth.email_not_verified` — not a failure: `VerifyEmailBeforeSignIn` created the user and is waiting for the address to be verified.
- `400 oauth.params_unsupported` — `prompt`, `loginHint` or `scopes` were sent to a custom `Provider` that does not implement `oauth.ParamsProvider`, or `params` or `maxAge` to one that does not implement `oauth.ParamsAllowLister`.
- `401 oauth.id_token_invalid` "The sign-in token was not accepted." — the ID token is malformed, forged, expired, for another issuer or audience, or its nonce does not match what the app sent. The log says which (`oauth: id token refused provider=… error=…`).
- `401 oauth.id_token_replayed` "This sign-in token was already used. Sign in with the provider again." — the ID token was already accepted once, by a sign-in or a re-authentication ([replay protection](#replay-protection)). The app asks the SDK for a new token; one that keeps its last token must refresh it. Repeated from devices you do not know, it is a stolen token: watch for `token.replay` on the security stream.
- `auth.New` fails with `oauth.ErrIDTokenReplayConfig` — `WithIDTokenReplayGuard` and `AllowIDTokenReplay` are both set, or the verification store cannot refuse a duplicate (a custom store without `auth.ExclusiveVerificationStore`, or a key-value storage without `SetIfAbsent`).
- `400 oauth.id_token_unsupported` — the provider has no key set: an issuer whose discovery document lacks `jwks_uri`, or an `*oauth.OAuth2` without `IDToken`.
- `401 oauth.nonce_required` — the request carries no nonce, where the provider needs one this server issued (the default); or, under `AllowClientNonces`, `IDToken.RequireNonce` is set and the token carries no nonce.
- `401 oauth.nonce_invalid` "The sign-in nonce is unknown, expired or already used. Ask for a new one." — the nonce beside the ID token is not one `POST /auth/oauth/id-token-nonce` issued for this provider, or it expired, or a token already spent it. The app asks for a new nonce and runs the SDK again.
- `auth.New` fails with `oauth.ErrClientNoncesConfig` — `AllowClientNonces` names a provider that is not configured or verifies no ID tokens.
- `404 oauth.logout_unsupported` — the provider has no end-session endpoint; on `POST /auth/oauth/logout`, also a provider that is not configured.
- `400 oauth.logout_provider` "Name the provider to sign out of." — `POST /auth/oauth/logout` without a `provider`, or a provider's own logout route with another provider in the body.
- `400 oauth.state_invalid` on a dashboard tile — the provider is named in neither `oauth.RestartProviderInitiated` nor `oauth.AllowProviderInitiated`, so its state-less callback is refused as login forgery would be (Step 16).
- `auth.New` fails with `oauth.ErrProviderInitiatedConfig` — a provider-initiated option names a provider that is not configured, both name the same one, or `AllowProviderInitiated` names one that cannot verify ID tokens.
- `auth.New` fails with `oauth.ErrFallbackIncomplete` — an OIDC `Fallback` sets some endpoints but not `AuthURL`, `TokenURL` and `UserInfoURL`.
- `auth.New` fails with `oauth.ErrAllProvidersBroken` — `SkipBrokenProviders` left every provider out; the error names each one's reason.
- `400 oauth.data_too_long` — `data=` on the start link is longer than 1024 characters.
- `auth.New` fails with "oauth: IDToken needs JWKSURL and Issuers (ProfileFromToken needs both)" — an `IDToken` configuration is half filled.
- `auth.New` fails with "oauth: a provider needs AuthURL, TokenURL (or GetToken), ClientID, FetchProfile (or IDToken.ProfileFromToken) and a known TokenAuth (no secret for a PublicClient)" — an `*oauth.OAuth2` is incomplete or contradictory.
- `409 auth.last_sign_in_method` — unlinking would leave no way in.
- `404 oauth.not_linked` — unlinking a provider the user does not have.
- `403 oauth.reauth_not_linked` "Continue with the provider account that is linked to this account." — a re-authentication named a provider the user has no account at, or the person picked another account at the provider (someone else's, or one never linked). Nothing changed; the session stays signed in and stale.
- `400 oauth.state_invalid` after a re-authentication — the callback arrived on another session than the one that started it (a sign-out and sign-in in between, or the URL opened in another browser); `auth.signed_out` when it arrived with no session at all, which is what `authhttp.SameSiteStrict` causes.
- `404 oauth.no_tokens` — `Tokens` without `StoreTokens`, for a user who has not linked the provider, or for an account linked before tokens were stored.
- `502 oauth.refresh_failed` — the provider refused the refresh; the user links again.
- `auth.New` fails with "oauth: provider name "…" must match …" — provider names are lowercase letters, digits and underscores, up to 31 characters, because they are route segments and stored values.
- A callback that lands on your app over plain HTTP sets no session: the `__Host-` cookie needs HTTPS. Development on `localhost` works because browsers treat it as secure.

## Next

- [Sessions](../concepts/sessions.md): what the callback issued.
- [Security](../concepts/security.md): the state, the flow cookie and the origin check in one place.
- [Password](password.md) and [Email](email.md): the "other way in" that makes unlinking possible.
- Reference: [plugin/oauth/README.md](../../plugin/oauth/README.md), [pkg.go.dev](https://pkg.go.dev/github.com/ubgo/auth/plugin/oauth).
