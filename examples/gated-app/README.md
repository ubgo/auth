# A gated app: closed by default, a list of who may sign in, a stand-in provider for development

An app where every route needs a signed-in user unless a written list says otherwise, sign-in goes through providers built from plain settings, only the people a list names get in, and development needs no client registered anywhere. Five pieces of the library do it, each replacing glue an app used to write itself:

- `authhttp.Gate`: one check in front of every route, the library's own included, with a public list whose every entry carries its reason.
- `oauth.FromSettings`: Google and an OpenID Connect issuer from strings, refused by name when half-set.
- `oauth.AllowList`: allowed email domains and addresses, enforced at every sign-up, sign-in, link and re-authentication.
- `oauthdev`: a provider the app serves itself that signs in made-up people, built only when the app says it runs in development.
- `oauth.CallbackOrigin` and `CallbackRelay`: the redirect URI on another origin, for a provider that refuses the app's own.

Why it exists: an app installed for one company must not be open to every account of its provider because a setting was forgotten, a route added next month must not be public because nobody thought of it, and a developer must be able to walk the whole provider sign-in on a laptop without a client at Google.

## Run it

```sh
cd examples
APP_ENV=dev go run ./gated-app
```

It creates `gated-app.db` (SQLite) and listens on `http://localhost:8081`. Open `http://localhost:8081/sign-in` and click "Continue with Dev sign-in (development)". Run the tests with `go test ./gated-app`.

Outside development it needs a provider and a list, or it does not start:

```sh
GOOGLE_CLIENT_ID=… GOOGLE_CLIENT_SECRET=… ALLOWED_EMAIL_DOMAINS=example.com go run ./gated-app
```

| Variable | What it sets |
|---|---|
| `APP_ENV` | `dev` is development: the stand-in provider exists, and a list that names nobody is allowed. Anything else is not development |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Google sign-in |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_NAME` | One OpenID Connect issuer, at `/auth/oauth/sso/…`, shown under `OIDC_NAME` ("Single sign-on" when empty) |
| `ALLOWED_EMAIL_DOMAINS`, `ALLOWED_EMAILS` | Who may sign in through a real provider, separated by commas |
| `ALLOW_ANYONE` | `true` opens the app to every account of the provider, on purpose |
| `ACCESS_CONTACT` | Whom a refused person is told to ask |
| `CALLBACK_ORIGIN` | The origin of the redirect URI registered at the providers, when it is not the app's own |
| `BACKEND_URL` | Where the server reaches itself for the stand-in's token exchange, when it cannot use its public URL |
| `PORT` | The port, 8081 when unset |

## Walkthrough

Signed out, everything is closed: the app's route, and a route nobody has written yet.

```sh
curl -s localhost:8081/api/me
curl -s -o /dev/null -w '%{http_code}\n' localhost:8081/a-route-added-tomorrow
```

```text
{"error":{"code":"auth.signed_out","message":"Sign in to continue."}}
401
```

The sign-in page's data is on the public list. It names the buttons and the sentence for a refused person (run with `ACCESS_CONTACT=it@example.com`):

```sh
curl -s localhost:8081/api/sign-in
```

```json
{"providers":[{"id":"dev","name":"Dev sign-in","icon":"sso","development":true}],"refusals":{"oauth.email_not_allowed":"This email address is not allowed to sign in. Ask it@example.com to add your address or its domain."}}
```

The start sends the browser to the stand-in's consent page, on the app itself, which offers four made-up people:

```sh
curl -s -c jar.txt -o /dev/null -w '%{redirect_url}\n' localhost:8081/auth/oauth/dev/start
```

```text
http://localhost:8081/dev/oauth/authorize?client_id=oauthdev&code_challenge=…&code_challenge_method=S256&redirect_uri=http%3A%2F%2Flocalhost%3A8081%2Fauth%2Foauth%2Fdev%2Fcallback&response_type=code&scope=openid+profile+email&state=…
```

Clicking Alice (`/dev/oauth/approve?persona=alice&…`) comes back through the library's own callback, which exchanges the code, creates her user with `alice@example.com` verified, and sets the session:

```sh
curl -s -b jar.txt -c jar.txt -o /dev/null -w '%{http_code} %{redirect_url}\n' 'http://localhost:8081/auth/oauth/dev/callback?code=…&state=…'
curl -s -b jar.txt localhost:8081/api/me
```

```text
302 http://localhost:8081/
{"id":"usr_3bugm7zufo2l6ubcoemt5yi7","name":"Alice Example"}
```

Outside development the mistakes that would open or break the app stop it at start-up, each with a sentence:

```sh
GOOGLE_CLIENT_ID=id GOOGLE_CLIENT_SECRET=secret go run ./gated-app
OIDC_CLIENT_ID=id ALLOW_ANYONE=true go run ./gated-app
```

```text
auth: plugin "oauth": oauth.AllowList: a provider is set but nobody is named who may sign in: list Domains or Emails, or set Anyone on purpose (provider "google")
oauth.FromSettings: OIDC needs an issuer, a client id and a client secret
```

With a provider, a list and the redirect URI on another origin (`ALLOWED_EMAIL_DOMAINS=example.com CALLBACK_ORIGIN=http://127.0.0.1:8081`), the app prints the address to register, sends it to Google with the account chooser narrowed to the one Workspace, and relays a callback that arrives there to its own origin. The stand-in does not exist:

```text
register this redirect URI for Google: http://127.0.0.1:8081/auth/oauth/google/callback
```

```sh
curl -s -o /dev/null -w '%{redirect_url}\n' localhost:8081/auth/oauth/google/start
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' 'http://127.0.0.1:8081/auth/oauth/google/callback?code=c&state=s'
curl -s -o /dev/null -w '%{http_code}\n' localhost:8081/dev/oauth/authorize
```

```text
https://accounts.google.com/o/oauth2/v2/auth?client_id=id&code_challenge=…&code_challenge_method=S256&hd=example.com&redirect_uri=http%3A%2F%2F127.0.0.1%3A8081%2Fauth%2Foauth%2Fgoogle%2Fcallback&response_type=code&scope=openid+email+profile&state=…
302 http://localhost:8081/auth/oauth/google/callback?code=c&state=s
401
```

A Google account outside `example.com`, or a personal account that carries an `example.com` address, lands on `/sign-in?error=oauth.email_not_allowed` with no session and nothing written.

## The code

Sign-in is wired in one function. The settings become providers; the stand-in is added only in development; one rule says who may sign in:

```go
providers, err := oauth.FromSettings(cfg.Providers...)

dev, err = oauthdev.New(base, oauthdev.Development(cfg.Development), oauthdev.BackendURL(cfg.BackendURL))
providers = append(providers, dev.Provider())

allow := cfg.Allow
allow.Exempt = []string{oauthdev.ProviderID}
allow.Development = cfg.Development

op := oauth.New(
	oauth.WithProviders(providers...),
	oauth.AllowList(allow),
	oauth.CallbackOrigin(cfg.CallbackOrigin, oauthdev.ProviderID),
	oauth.ErrorURL(signInPage),
)
```

The gate goes in front of every route, and the relay in front of the gate:

```go
gate, err := authhttp.Gate(p.auth, p.publicRoutes(), opts...)
return p.oauth.CallbackRelay(gate(mux)), nil
```

What to know before using them:

- The gate is deny by default for the library's routes too: `GET /auth/oauth/{provider}/start` and the callback are on the list because a signed-out browser must reach them, and `/auth/session` is not. An entry without a reason fails start-up.
- A pattern is matched as `net/http` matches it, method included: `GET /healthz` being public says nothing about `POST /healthz`.
- The list of who may sign in is applied at every sign-in, not only the first: remove a domain and its people are refused at their next sign-in. A session they already hold lives until it ends; revoke it if it must end now.
- With exactly one domain and no address, a Google account must belong to that Google Workspace. A personal Google account with the domain's address is refused.
- The stand-in approves whoever clicks. `oauthdev.New` builds it only for `Development(true)`, so pass the app's own environment setting, never the constant `true`.
- The relay redirects nowhere but the app's base URL, and only a provider's callback path.

`main_test.go` walks all of this: every route closed when signed out, the stand-in's sign-in end to end, the stand-in absent outside development, a refused and an admitted person through an OpenID Connect issuer with the callback relayed from another origin, and the three start-up refusals.

## What this used

- [`authhttp`](https://pkg.go.dev/github.com/ubgo/auth/authhttp): `Gate`, `Public`, `Handler`, `MustUser`
- [`plugin/oauth`](https://pkg.go.dev/github.com/ubgo/auth/plugin/oauth): `FromSettings`, `Settings`, `AllowList`, `Allow`, `CallbackOrigin`, `CallbackRelay`, `RedirectURI`, `Providers`, `ErrorURL`
- [`plugin/oauth/oauthdev`](https://pkg.go.dev/github.com/ubgo/auth/plugin/oauth/oauthdev): `New`, `Development`, `BackendURL`, `Provider`, `Public`
- Related: [oauth](../oauth) (providers wired by hand), [oauth-rules](../oauth-rules) (a `ValidateProfile` hook of the app's own), [login-gate](../login-gate) (a gate with no database, for an internal tool), [quickstart](../quickstart) (`RequireUser` per route).
