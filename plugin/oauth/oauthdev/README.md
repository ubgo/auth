# github.com/ubgo/auth/plugin/oauth/oauthdev

A stand-in OAuth 2.0 provider an app serves itself in development. The whole provider sign-in (start, redirect, consent, code, token exchange, profile, callback, session) runs on a laptop and in browser tests with no client registered anywhere: the consent page lists a few made-up people, and a click signs in as one.

It approves whoever clicks, so it is development only and guarded: `New` refuses to build it unless the app states it runs in development.

For testing a `Provider` implementation use [`oauthtest`](../oauthtest/) instead; this package is for running an app.

## Install

```sh
go get github.com/ubgo/auth
```

It is part of the core module and adds no dependency.

## Use it

From [examples/gated-app](../../../examples/gated-app/main.go):

```go
dev, err := oauthdev.New(baseURL, oauthdev.Development(cfg.Development))
if err != nil {
	return nil, err // oauthdev.ErrNotDevelopment outside development
}

op := oauth.New(oauth.WithProviders(append(providers, dev.Provider())...))

mux.Handle(oauthdev.PathPrefix+"/", dev)
```

`cfg.Development` is the app's own environment setting. Never pass the constant `true`: the point of the argument is that the same line in production is a start-up error.

## API

| API | What it does |
|---|---|
| [`New(baseURL, opts...) (*Issuer, error)`](ds:block?id=oauthdev-new-4wk9nq3x) | Builds the stand-in for the app at `baseURL`, the origin given to `auth.WithBaseURL`. Refuses with `ErrNotDevelopment` unless `Development(true)` is among the options, with `ErrBaseURL` for a base URL that is not an http(s) origin, with an error naming the option for a bad `Personas` list, and with `ErrPath` for a bad `Mount` or `AuthPrefix` |
| [`(*Issuer).Provider() oauth.Provider`](ds:block?id=oauthdev-provider-7nk2wq5x) | The provider for `oauth.WithProviders`, after the real ones so its button comes last. Named [`dev`](ds:block?id=oauthdev-names-6wq3nk8x), shown as "Dev sign-in" with `oauth.IconSSO`, and marked `"development": true` in the providers list |
| `(*Issuer).ServeHTTP` | The stand-in's pages, to mount at [`(*Issuer).Path()`](ds:block?id=oauthdev-issuer-path-vxanww8f) `+ "/"` (`oauthdev.PathPrefix + "/"`, `/dev/oauth/`, unless `Mount` names another path): `GET authorize` (the consent page; each button carries `data-persona="<key>"`), `GET approve` (issues a code that works once and redirects to the app's callback) and `POST token` (exchanges the code). Another method is 405, another page 404 |
| `(*Issuer).RedirectURI() string` | The only redirect URI the stand-in accepts: `baseURL + "/auth/oauth/dev/callback"` (the auth prefix is `AuthPrefix`'s when given). `authorize` and `approve` refuse any other, and any client id but the stand-in's own, with 400, so it cannot send a browser to another site |
| [`(*Issuer).Public() []authhttp.Public`](ds:block?id=oauthdev-public-3wq8nk6x) | The three request shapes for `authhttp.Gate`'s public list, each with its reason, under `Path()` |
| [`DefaultPersonas() []Persona`](ds:block?id=oauthdev-defaultpersonas-8wk2nq4x) | The people on the consent page unless `Personas` names others: alice, bob, carol and erin at `example.com`. A fresh slice each call |

## Options

| Option | What it does | Default |
|---|---|---|
| [`Development(on bool)`](ds:block?id=oauthdev-development-5nq8wk2x) | The app's statement of whether it runs in development. Required: `New` builds the stand-in only for `true` | none: `New` refuses without it |
| [`Personas(list ...Persona)`](ds:block?id=oauthdev-personas-2wq7nk9x) | The people the consent page lists. [`Persona`](ds:block?id=oauthdev-persona-3nk8wq5x) is `{Key, Name, Email}`; `Key` is the rest of the account's subject and the `data-persona` value, so it must not change once accounts exist. An empty list, a persona without a key or an address, and a key used twice are refused | `DefaultPersonas()` |
| [`BackendURL(u string)`](ds:block?id=oauthdev-backendurl-9kq3wn6x) | Where the app reaches its own server for the token exchange when that is not the base URL (an app behind a development proxy whose public name the server cannot resolve) | the base URL |
| [`Mount(path string)`](ds:block?id=oauthdev-mount-nd7aegpp) | Where the stand-in's pages live, for an app whose top-level paths are not its own (`/-/dev/oauth`); the provider's URLs, `Public` and `ServeHTTP` follow it. A path that does not start with `/`, ends with one, or holds a query, fragment or space is refused (`ErrPath`) | `PathPrefix` (`/dev/oauth`) |
| [`AuthPrefix(prefix string)`](ds:block?id=oauthdev-authprefix-fgygywpe) | Where the app mounts the oauth plugin's handler (the value of `authhttp.Prefix` and `oauth.MountPrefix`), so `RedirectURI` is `baseURL + prefix + "/oauth/dev/callback"`; refused like `Mount` | `oauth.DefaultMountPrefix` (`/auth`) |

## What to know

- A persona's profile is `{Subject: "dev|<key>", Email, EmailVerified: true, Name}`. The account is stored under the provider `dev`, so it never collides with a real provider's account in the same database, and the verified address links to an existing user with that verified address, as any provider's does.
- With `oauth.AllowList`, name it in `Exempt` (`oauthdev.ProviderID`): its people are made up and on no list.
- With `oauth.CallbackOrigin`, keep it on the base URL: `oauth.CallbackOrigin(origin, oauthdev.ProviderID)`. It accepts only the base URL's callback.
- Codes and tokens are held in memory. A restart forgets them, which only cancels sign-ins in flight.

## Tests

| What is pinned | Test |
|---|---|
| The stand-in is built only for `Development(true)`: no statement, `false`, or `false` after `true` is `ErrNotDevelopment` naming the option; a base URL that is not an origin is `ErrBaseURL` | `TestNew_OnlyInDevelopment` |
| The default people, a fresh slice each call; `Personas` replaces them; an empty list, a persona without a key or an address and a key used twice are refused naming the option | `TestPersonas` |
| The provider's name, display name, icon key and development mark; the consent page on the base URL and the token exchange on the backend URL; the one accepted redirect URI; the three public request shapes with their reasons | `TestProvider_NamesAndAddresses` |
| Consent, a code that works once, the token and the persona's verified profile under `dev\|<key>`; another client, another redirect URI, an unknown persona, a spent or unknown code, an unknown token, a wrong method and an unknown page are refused; the state is escaped on the page | `TestServeHTTP_ConsentCodeAndToken` |
| Personas sign in through the oauth plugin's own flow behind a gate on SQLite, Postgres and MySQL: a verified email identity, the account under `dev` and `dev\|alice`, the same user at the next sign-in, exempt from an allow list | `TestOAuthDev_SignsInThroughTheRealFlow` (integration) |

## Example

- [examples/gated-app](../../../examples/gated-app/): the stand-in beside real providers from settings, behind `authhttp.Gate`.
- Guide: [OAuth › Step 19](../../../docs/plugins/oauth.md#step-19--sign-in-with-a-stand-in-provider-in-development).
- API reference: https://pkg.go.dev/github.com/ubgo/auth/plugin/oauth/oauthdev
