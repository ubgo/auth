# The auth handler under "/-/": an app whose top-level paths belong to its users

An app where `/acme` is the acme workspace's page and `/acme/<anything>` is that workspace's own content, so the app keeps every path of its own under `/-/`: the auth handler at `/-/auth`, its API at `/-/api/…`, and, in development, the stand-in provider's pages at `/-/dev/oauth`. If the handler stayed at `/auth`, a workspace named `auth` would lose `/auth/…` to the library, and a provider's callback would land on a workspace page.

- `oauth.MountPrefix("/-/auth")` tells the plugin where the handler is mounted: the redirect URI it sends to every provider, `RedirectURI` and the callback relay of `CallbackOrigin` follow it. Give the same value to `authhttp.Prefix`.
- `oauthdev.Mount("/-/dev/oauth")` moves the stand-in's pages, and `oauthdev.AuthPrefix("/-/auth")` the one callback it accepts. Mount the issuer at `dev.Path() + "/"`.
- `oauth.NewCallbacksAt(prefix, baseURL, origin)` answers the same for an app that has no provider configured yet (not used here).

## Run it

```sh
cd examples
APP_ENV=dev go run ./dash-mount
```

It creates `dash-mount.db` (SQLite) and listens on `http://localhost:8081` (`PORT` changes it). Open `http://localhost:8081/-/auth/oauth/dev/start`, pick a person, then `http://localhost:8081/-/api/me` answers who you are. `http://localhost:8081/acme` and `http://localhost:8081/auth/oauth/dev/start` are workspace pages. Run the tests with `go test ./dash-mount`.

## The code

| What | Where |
|---|---|
| The stand-in at `/-/dev/oauth` with the plugin's prefix, and the plugin told where the handler is | `newApp` |
| The handler at `/-/auth`, the stand-in at its path, one gate, and every other path a workspace's | `(*app).handler` |

## Tests

| Promise | Test |
|---|---|
| The redirect URI is under `/-/auth`; the stand-in sign-in runs start, consent, approve and callback under `/-/`; `/-/api/me` needs the session and then answers the person; `/auth/…` and `/acme/…` are workspace paths | `TestDashMount_SignsInUnderTheAppPrefix` |
| Outside development the example does not start: it signs in through the stand-in only | `TestDashMount_OnlyInDevelopment` |
