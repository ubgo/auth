# Scoped sessions per tenant

You will bind each session to the tenants its user belongs to, for an app that serves several tenants on one origin: a path per tenant (`/t/acme/…`, `/t/globex/…`) and one session cookie for the whole origin. With `auth.WithScopedSessions()`, alice, who signed up at acme, is signed in at `/t/acme/` and signed out at `/t/globex/`, so a tenant's members-only page can trust "the signed-in user plus the tenant in the path".

Use it when tenants share an origin. Without it a session is a session everywhere: alice's acme cookie reaches `/t/globex/` as her acme user, and a page that reads the signed-in user and the tenant from the path, and checks no membership of its own, lets her into globex. Tenants on separate hosts (`acme.example.com`, `globex.example.com`) have separate cookies already, unless the cookie is set on their parent domain, which the option then covers too. Off by default.

## Before you start

- [Multi-tenancy](multi-tenancy.md): `auth.WithScope`, identifier kinds unique per tenant (`ScopedByTenant`), and what stays shared. A scoped session is judged by those identities.
- The example is [`examples/scoped-sessions`](../../examples/scoped-sessions/), the [concepts-tenancy](../../examples/concepts-tenancy/) app with the option on. `go run ./scoped-sessions` in `examples/` serves it on `localhost:8081`; `go test ./scoped-sessions` runs the checks below.

## Step 1 — Make the identifier kind unique per tenant

A session is judged by whether its user has an identity in the request's tenant, so every user must get one there: the kind they sign up with is `ScopedByTenant`.

<!-- ds:block id=scopedsessions-plugins-5kw2nq8v -->
**plugins** · [`examples/scoped-sessions/main.go:92-97`](../../examples/scoped-sessions/main.go#L92-L97)

```go
func plugins(m email.Mailer) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.ScopedByTenant(), email.WithMailer(m)),
		password.New(),
	}
}
```
<!-- /ds:block hash=58b0d0 -->

## Step 2 — Turn the option on

<!-- ds:block id=scopedsessions-appoptions-9qm3wk7d -->
**appOptions** · [`examples/scoped-sessions/main.go:104-106`](../../examples/scoped-sessions/main.go#L104-L106)

```go
func appOptions() []auth.Option {
	return []auth.Option{auth.WithScopedSessions()}
}
```
<!-- /ds:block hash=c0f393 -->

With it, a request whose context names a tenant sees the session only when the session's user has an identity in that tenant. In any other tenant the request is signed out: `CurrentUser` reports nobody, `SignedIn` and `FreshSignIn` operations answer `auth.signed_out`, and `authhttp.RequireUser` answers 401. The session and its cookie are left alone, so the user's own tenant still finds them signed in. A request with no tenant in its context is not judged, and an API key is judged by its user. It costs one indexed query per request that names a tenant and resolves a session.

## Step 3 — Put the tenant in the context before the session is resolved

Your tenant middleware runs first, then `authhttp.Middleware` and the library's routes:

<!-- ds:block id=scopedsessions-newhandler-3vn8kq5w -->
**newHandler** · [`examples/scoped-sessions/main.go:115-127`](../../examples/scoped-sessions/main.go#L115-L127)

```go
func newHandler(a *auth.Auth) http.Handler {
	inner := http.NewServeMux()
	inner.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	inner.Handle("/workspace", authhttp.Middleware(a)(authhttp.RequireUser(workspaceHandler())))

	mux := http.NewServeMux()
	mux.Handle(tenantPrefix+"{tenant}/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant := r.PathValue("tenant")
		r = r.WithContext(auth.WithScope(r.Context(), tenant))
		http.StripPrefix(tenantPrefix+tenant, inner).ServeHTTP(w, r)
	}))
	return mux
}
```
<!-- /ds:block hash=5005ad -->

The order matters. An operation judges the session again when it runs, but `CurrentUser` never queries: a session resolved before the tenant was in the context is reported as it was. A middleware that resolves the session for the whole site at the top of the stack, before any tenant routing, defeats the option for your own pages.

## Step 4 — Trust the user and the tenant on your pages

A members-only page reads the user and the tenant and checks nothing more; a user who is not in the tenant never reaches it:

<!-- ds:block id=scopedsessions-workspacehandler-7wd4kn2q -->
**workspaceHandler** · [`examples/scoped-sessions/main.go:141-147`](../../examples/scoped-sessions/main.go#L141-L147)

```go
func workspaceHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant, _ := auth.ScopeFrom(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(workspaceResponse{Tenant: tenant, UserID: authhttp.MustUser(r).ID}) // a client that hung up cannot be told
	})
}
```
<!-- /ds:block hash=3f0d01 -->

[`TestScopedSessions_SignedOutInAnotherTenant`](ds:block?id=testscopedsessions-signedoutinanothertenant-2kq9wn4d&assert=true) signs alice up at acme, reaches acme's page, is signed out at globex's page and at a library route there, and still reaches acme afterwards. [`TestScopedSessions_WithoutTheOption`](ds:block?id=testscopedsessions-withouttheoption-6vm3kq8w&assert=true) shows the hole the option closes: with it off, globex's page answers as alice's acme user.

What "a member" means beyond holding an identity there (a role, a plan, an organization) stays your app's to check; the option answers only whether this session belongs in this tenant at all.

## Step 5 — One cookie, one tenant at a time

The origin has one session cookie. A person with an account at two tenants who signs in at globex replaces the acme session in that browser, so they are signed out at acme until they sign in there again. [`TestScopedSessions_OneCookieOneTenantAtATime`](ds:block?id=testscopedsessions-onecookie-8nw5kq3v&assert=true) pins it. When people work in several tenants side by side, give each tenant its own host, or turn on several sessions per browser (`auth.WithMultiSession`) and switch between them.

## Try it

```sh
cd examples
go run ./scoped-sessions
```

```sh
curl -s -c c.txt -X POST localhost:8081/t/acme/auth/password/sign-up -H 'Origin: http://localhost:8081' \
  -d '{"identifier":"alice@example.com","password":"correct horse battery"}'
curl -s -i -b c.txt localhost:8081/t/acme/workspace
curl -s -i -b c.txt localhost:8081/t/globex/workspace
```

```text
{"user":{"id":"usr_xpiwkohyciw5qpmxclbodphn","name":"","image":""},"verificationRequired":false,"secondFactorRequired":false}
HTTP/1.1 200 OK
{"tenant":"acme","userId":"usr_xpiwkohyciw5qpmxclbodphn"}

HTTP/1.1 401 Unauthorized
{"error":{"code":"auth.signed_out","message":"Sign in to continue."}}
```

```sh
go test -v ./scoped-sessions
```

```text
--- PASS: TestScopedSessions_SignedOutInAnotherTenant (0.29s)
--- PASS: TestScopedSessions_WithoutTheOption (0.17s)
--- PASS: TestScopedSessions_OneCookieOneTenantAtATime (0.27s)
PASS
ok  	github.com/ubgo/auth/examples/scoped-sessions	0.751s
```

## What can go wrong

| Symptom | Cause | Fix |
|---|---|---|
| A guest, a wallet or passkey account without an address, or an account with only unscoped identities is signed out in every tenant | The user has no identity of a `ScopedByTenant` kind, so no tenant claims them | Use such sign-in methods only where each user also gets a scoped identity, or leave the option off |
| Your page still shows alice at globex | The session was resolved before the tenant was in the context | Put the tenant middleware before `authhttp.Middleware` |
| `400 auth.no_scope` | A scoped kind was used with no tenant in the context | The tenant middleware is missing on that route ([Multi-tenancy › Step 4](multi-tenancy.md#step-4--fail-closed-without-a-tenant)) |
| A person working in two tenants keeps getting signed out | One cookie per origin holds one session | A host per tenant, or `auth.WithMultiSession` |

## Next

- [Multi-tenancy](multi-tenancy.md): scoped identifier kinds and what stays shared.
- [Sessions](sessions.md): how a request's session is resolved and cached.
- [Organizations](../plugins/organization.md): roles and membership inside one tenant.
