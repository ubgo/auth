# Bearer SPA: a browser app without a session cookie

Use this when a browser app must not hold a session cookie: the API returns the tokens, the page sends `Authorization: Bearer …`, and sign-out drops them. One option, `auth.WithTokenDelivery(auth.DeliveryRefresh)`, turns session cookies off for the deployment: every sign-in answers a short-lived access token and a refresh token in response headers (`auth.WithRefreshTokens`), a session cookie is never set and never read, and a sign-in that is a browser navigation (OAuth, a signed link) ends with a single-use code in the URL fragment instead of a cookie. The guide is [Sessions without a cookie](../../docs/concepts/sessions.md#turn-session-cookies-off-withtokendelivery).

The only provider here is the development stand-in (`oauthdev`), which signs in made-up people; it is built only with `Development(true)`.

## Run it

```sh
cd examples
go run ./bearer-spa
```

It creates `bearer-spa.db` (SQLite) and listens on `http://localhost:8081` (`PORT` moves it). Open it and press the buttons in order. `AUTH_SECRET` replaces the development secret the access tokens are sealed with. Run the tests with `go test ./bearer-spa`; they move a test clock instead of waiting.

## What happens

1. Sign in: the page makes a random verifier, keeps it in `sessionStorage`, and navigates to `/auth/oauth/dev/start?delivery=handoff&challenge=<base64url SHA-256 of the verifier>&returnTo=/`.
2. The stand-in's consent page signs alice in and sends the browser to the callback. The callback sets no cookie: it redirects to `/#handoff=<code>`. The code works once, for one minute.
3. The page takes the code out of the address bar and posts `{"code": "…", "verifier": "…"}` to `/auth/redeem`. The answer carries `Set-Auth-Token` (the access token, five minutes here), `Set-Auth-Refresh-Token` and their expiries. A code without the right verifier is refused, so a code copied out of a URL is useless.
4. `/me` is called with `Authorization: Bearer <access token>`.
5. When the access token expires, the page posts `{"refreshToken": "…"}` to `/auth/token/refresh` and gets a new pair; the old refresh token answers `409 auth.refresh_token_superseded` for a minute of grace (two tabs refreshing at once), and presented later it ends the session (a stolen copy is caught).
6. Sign out posts the refresh token to `/auth/token/revoke`: the session ends, and the access token stops at its next request.

The page serves a strict `Content-Security-Policy` (no inline script, no other origin): a token in a page's memory is only as safe as the page's script, and that policy is the app's half of the bargain.

## What the tests check

- `TestSignInRedeemRefreshSignOut`: the whole story with no session cookie at any step, the code refused the second time, the access token refused after its five minutes, a refresh, and the revoke reaching the live access token.
- `TestCodeWithoutTheVerifier`: the code is refused without the verifier and with a wrong one, and redeemed with the right one.
