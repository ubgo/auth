# Sessions bound to their tenant

One origin serves many tenants, a path per tenant (`/t/acme/…`, `/t/globex/…`), with one session cookie for the origin. `auth.WithScopedSessions()` binds each session to the tenants its user has an identity in: alice, who signed up at acme, is signed in at `/t/acme/` and signed out at `/t/globex/`. A tenant's members-only page can then trust "the signed-in user plus the tenant in the path" without a membership check of its own.

The guide is [Scoped sessions per tenant](../../docs/concepts/scoped-sessions.md); [concepts-tenancy](../concepts-tenancy) is the same app without the option.

## Run it

```sh
cd examples
go run ./scoped-sessions
```

It creates `scoped-sessions.db` (SQLite) in the current directory and listens on `http://localhost:8081`. Run the tests with `go test ./scoped-sessions`.

## Walkthrough

alice signs up at acme:

```sh
curl -s -c c.txt -X POST localhost:8081/t/acme/auth/password/sign-up -H 'Origin: http://localhost:8081' \
  -d '{"identifier":"alice@example.com","password":"correct horse battery"}'
```

```json
{"user":{"id":"usr_xpiwkohyciw5qpmxclbodphn","name":"","image":""},"verificationRequired":false,"secondFactorRequired":false}
```

Her cookie reaches acme's workspace, and globex's answers as if she were signed out:

```sh
curl -s -i -b c.txt localhost:8081/t/acme/workspace
curl -s -i -b c.txt localhost:8081/t/globex/workspace
```

```text
HTTP/1.1 200 OK
{"tenant":"acme","userId":"usr_xpiwkohyciw5qpmxclbodphn"}

HTTP/1.1 401 Unauthorized
{"error":{"code":"auth.signed_out","message":"Sign in to continue."}}
```

## What the tests check

- `TestScopedSessions_SignedOutInAnotherTenant`: the acme session reaches acme's page, is signed out at globex's page and at a library route there, and still reaches acme afterwards.
- `TestScopedSessions_WithoutTheOption`: with the option off, globex's page answers as alice's acme user: the hole the option closes.
- `TestScopedSessions_OneCookieOneTenantAtATime`: alice signs up at globex too; the origin's one cookie now holds her globex session, so she is signed out at acme until she signs in there again.

## What this used

- [`auth`](https://pkg.go.dev/github.com/ubgo/auth): `WithScopedSessions`, `WithScope`, `ScopeFrom`
- [`plugin/email`](https://pkg.go.dev/github.com/ubgo/auth/plugin/email): `ScopedByTenant`
- [`authhttp`](https://pkg.go.dev/github.com/ubgo/auth/authhttp): `Middleware`, `RequireUser`
