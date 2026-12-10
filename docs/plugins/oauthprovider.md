# OAuth provider: let other apps sign in with your app

You will have an OAuth 2.1 authorization server and OpenID Connect provider inside your app. Another application (a partner's web app, your own mobile app, a CLI, an MCP client) registers itself, sends its users to you to sign in and consent, and gets back an authorization code, then an access token, a refresh token and an ID token. Your API, or an MCP server, accepts those access tokens.

Use this plugin when third parties, or your own separate apps, need user-delegated access to your API, a "Sign in with <your app>" button, or an MCP server that MCP clients can connect to. Don't use it to sign users into your own app (use a sign-in method), to sign them in with Google or GitHub (that is [OAuth sign-in](oauth.md), the client side), for a script acting as its owner ([API keys](apikey.md)), or for an AI agent with per-capability grants ([agent auth](agentauth.md)).

## Before you start

- An app with a sign-in method, as in [your first app](../start/first-app.md): users sign in to approve a client.
- The [JWT plugin](jwt.md), or any other `oauthprovider.Signer`. It signs ID tokens and JWT access tokens, and its public keys are published at the provider's key-set URL.
- A deployment secret (`auth.WithSecret`, at least 32 random bytes): the sign-out confirmation in [Step 9](#step-9--sign-the-user-out-from-the-client) travels in a signed cookie. The example reads it from `AUTH_SECRET`.
- The module: `go get github.com/ubgo/auth/plugin/oauthprovider`. It depends on the core module and sqlb only. Its [README](../../plugin/oauthprovider/README.md) is the reference for every option, endpoint and error.
- The example program this guide is built from, with a `main_test.go` that plays a third-party MCP client through every step and a `README.md` with the same transcript: [`examples/oauth-provider`](../../examples/oauth-provider/).

## Step 1 — Wire the provider

The provider needs an issuer: the URL that names your app in every ID token and starts every endpoint URL in discovery. It must be https, or http on a loopback host while you develop. It also needs a login page, and usually a consent page. The example declares two protected resources, its MCP server and an invoices API that runs in another process ([Step 8](#step-8--tokens-for-an-api-verified-elsewhere)), links every client that registers itself to both, opens registration to callers without a session, which is how MCP clients register, and accepts clients that describe themselves with a metadata document ([Step 10](#step-10--let-clients-describe-themselves-cimd)). `CacheResources(0)` keeps the resource policies in memory for [a minute](ds:block?id=oauthprovider-resourcecache-ttl-5vq8mz2k), so issuing a token does not read them from the database each time:

<!-- ds:block id=newprovider-oauthprovider-example -->
**newProvider** · [`examples/oauth-provider/main.go:217-230`](../../examples/oauth-provider/main.go#L217-L230)

```go
func newProvider(jw *jwt.Plugin, cimd ...oauthprovider.CIMDOption) *oauthprovider.Plugin {
	return oauthprovider.New(jw,
		oauthprovider.Issuer(baseURL),
		oauthprovider.LoginPage(loginPath),
		oauthprovider.ConsentPage(consentPath),
		oauthprovider.Scopes(append(slices.Clone(oauthprovider.DefaultScopes), scopeMCPTools, scopeInvoicesRead)...),
		oauthprovider.ProtectedResource(mcpURL, scopeMCPTools),
		oauthprovider.ProtectedResource(invoicesURL, scopeInvoicesRead),
		oauthprovider.RegistrationDefaultResources(mcpURL, invoicesURL),
		oauthprovider.MCP(),
		oauthprovider.CacheResources(0),
		oauthprovider.ClientIDMetadataDocuments(append(slices.Clone(cimd), oauthprovider.CIMDProfileMCP())...),
	)
}
```
<!-- /ds:block hash=ddc616 -->

The scopes are the OpenID ones ([`DefaultScopes`](ds:block?id=oauthprovider-defaultscopes-k3n8vq2m)) plus your own. The jwt plugin is the signer here. Give it the same issuer, and list it before the provider:

<!-- ds:block id=newauth-oauthprovider-example -->
**newAuth** · [`examples/oauth-provider/main.go:239-249`](../../examples/oauth-provider/main.go#L239-L249)

```go
func newAuth(db *sql.DB, m email.Mailer, key ed25519.PrivateKey, secret []byte, cimd ...oauthprovider.CIMDOption) (*auth.Auth, *oauthprovider.Plugin, error) {
	jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(baseURL), jwt.SignOnly())
	op := newProvider(jw, cimd...)
	a, err := auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithSecret(secret),
		auth.WithPlugins(email.New(email.Login(), email.Recover(), email.WithMailer(m)), password.New(), jw, op),
	)
	return a, op, err
}
```
<!-- /ds:block hash=9acfbc -->

A signer is anything with `Sign(ctx, jwt.SignRequest)` and `PublicKeys() jwt.JWKS`: the jwt plugin, or your own type around a KMS or an HSM. One that is not a plugin needs no registration, and the jwt plugin's own token route is then not mounted at all.

> **Build the jwt plugin that signs ID tokens with `jwt.SignOnly()`**, as the example does. Without it the jwt plugin also serves `POST /auth/jwt/token` (and its template route) to every signed-in user, signed with the ID-token key, with your issuer and no audience you chose; a relying party that checks only the signature and issuer would take such a token for one the provider issued. `auth.New` refuses that combination with [`ErrSignerServesTokens`](ds:block?id=errsignerservestokens-9836k8kj). The provider publishes the keys at its own `/oauth2/jwks`, so `SignOnly` loses nothing. If you really want first-party JWTs from the jwt plugin's routes as well, use a second, separate key for them; [`AllowSignerRoutes()`](ds:block?id=allowsignerroutes-j684c89m) keeps the routes on the shared key and is only for an app whose every relying party checks the audience.

Mount the provider's handler for discovery and the protocol endpoints, beside the library's routes and your two pages:

<!-- ds:block id=newhandler-oauthprovider-example -->
**newHandler** · [`examples/oauth-provider/main.go:255-266`](../../examples/oauth-provider/main.go#L255-L266)

```go
func newHandler(a *auth.Auth, op *oauthprovider.Plugin) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.Handle("/.well-known/", op.Handler())
	mux.Handle(oauthprovider.DefaultBasePath+"/", op.Handler())
	mux.Handle("GET "+loginPath, loginPage(op))
	mux.HandleFunc("GET "+consentPath, consentPage)
	mux.Handle(mcpPath, op.RequireToken(oauthprovider.RequireOptions{
		Resource: mcpURL, Scopes: []string{scopeMCPTools}, JSONRPC: true,
	})(http.HandlerFunc(mcpServer)))
	return mux
}
```
<!-- /ds:block hash=12c088 -->

`op.Handler()` serves discovery, authorize, token, userinfo, introspection, revocation, registration, end-session and the key set under [`/oauth2`](ds:block?id=oauthprovider-defaultbasepath-p2v6mz9c) (`BasePath` moves it), in the form the RFCs require: form bodies, HTTP Basic client authentication, and `{"error": "invalid_grant"}` answers. Underneath, each endpoint is an operation marked [`SelfServed`](ds:block?id=core-opinfo-selfserved-m4q8xk2w). It runs the same pipeline as every other operation, but no other transport mounts it. If `authhttp.Handler` uses options such as a cookie prefix, pass the same ones to `op.Handler`, so the authorize endpoint reads the same session. The provider's user-facing operations (consent, the client registry, the consent list) are ordinary operations under `/auth/oauthprovider/`.

Check: discovery names every endpoint under the issuer.

```sh
curl -s localhost:8081/.well-known/openid-configuration | jq "{issuer, authorization_endpoint, token_endpoint, registration_endpoint, jwks_uri}"
```

```json
{
  "issuer": "http://localhost:8081",
  "authorization_endpoint": "http://localhost:8081/oauth2/authorize",
  "token_endpoint": "http://localhost:8081/oauth2/token",
  "registration_endpoint": "http://localhost:8081/oauth2/register",
  "jwks_uri": "http://localhost:8081/oauth2/jwks"
}
```

## Step 2 — Register clients

There are three ways in, from most to least trusted.

From Go, at deploy time or in an admin screen, with `op.CreateClient`. The example registers a resource server this way: a confidential client of another process that checks tokens by introspection. `IntrospectAny` lets it see tokens issued to every client; any other client sees only its own. The secret is in this answer only:

<!-- ds:block id=registerresourceserver-oauthprovider-example -->
**registerResourceServer** · [`examples/oauth-provider/main.go:274-282`](../../examples/oauth-provider/main.go#L274-L282)

```go
func registerResourceServer(ctx context.Context, op *oauthprovider.Plugin) (oauthprovider.Registration, error) {
	return op.CreateClient(ctx, oauthprovider.ClientSpec{
		ClientMetadata: oauthprovider.ClientMetadata{
			Name:       resourceServerName,
			GrantTypes: []string{oauthprovider.GrantClientCredentials},
		},
		IntrospectAny: true,
	})
}
```
<!-- /ds:block hash=de881a -->

```sh
go run ./oauth-provider resource-server
```

```text
client_id=oac_jutoc55mx6i5fghct2yc4w4p
client_secret=ubos_MmWfxip…
```

A first-party client of yours gets `SkipConsent: true`, so your users are never asked. A browser or mobile app cannot keep a secret: register it with `AuthMethod: oauthprovider.AuthMethodNone`, and it gets no secret and must use PKCE.

By a signed-in user, for clients they own, through `POST /auth/oauthprovider/create-client`, which needs a fresh sign-in. The owner lists, updates, rotates and deletes their own clients only (`/auth/oauthprovider/clients`, `update-client`, `rotate-secret`, `delete-client`). These six owner routes are **closed by default**: they answer 404 [`oauthprovider.owner_clients_off`](ds:block?id=errownerclientsoff-7mgfz63k) until you pass [`OwnerClients()`](ds:block?id=ownerclients-5xxegav7) (every signed-in user manages their own clients) or `ClientPrivileges(fn)` (your function decides each action). A client a person makes can carry any name and link, so an app that lists or names its clients would otherwise show a stranger's client as one of its own. The operator manages every client from Go or the command line instead: `PatchClient`, `RotateClientSecret`, `DeleteClient` and `auth oauth-client` ([SSO login server › Step 5](../integrations/sso-server.md#step-5--change-an-app-later)). Those operator methods are not affected by the closed owner routes.

By the client itself, with dynamic client registration (RFC 7591) at `/oauth2/register`. It is closed until you pass `AllowDynamicRegistration`; a caller without a session needs `AllowUnauthenticatedRegistration` too, and `MCP()` turns on both. The example's MCP client registers as a public native client:

```sh
curl -s localhost:8081/oauth2/register -H 'Content-Type: application/json' -d '{
  "client_name":"Desktop MCP client","redirect_uris":["http://127.0.0.1:33418/callback"],
  "token_endpoint_auth_method":"none","application_type":"native",
  "grant_types":["authorization_code","refresh_token"],"response_types":["code"],
  "scope":"openid profile email offline_access mcp:tools"}'
```

```json
{
  "client_name": "Desktop MCP client",
  "redirect_uris": [
    "http://127.0.0.1:33418/callback"
  ],
  "grant_types": [
    "authorization_code",
    "refresh_token"
  ],
  "response_types": [
    "code"
  ],
  "token_endpoint_auth_method": "none",
  "scope": "openid profile email offline_access mcp:tools",
  "application_type": "native",
  "client_id": "oac_ogewizq6nrlo4etugdo4fjxr",
  "public": true,
  "skip_consent": false,
  "require_pkce": true,
  "introspect_any": false,
  "enable_end_session": false,
  "disabled": false,
  "created_at": "2026-10-09T03:08:56.944568Z",
  "updated_at": "2026-10-09T03:08:56.944568Z",
  "client_id_issued_at": 1791515336,
  "client_secret_expires_at": 0
}
```

Only `redirect_uris` is required. `client_name`, `grant_types`, `response_types`, `token_endpoint_auth_method` and `scope` may be left out, and the provider fills in its defaults (grants `authorization_code`, plus `refresh_token` when it serves it; response type `code`; `client_secret_basic`; an empty `scope`, which allows every scope the provider supports; an empty name). The answer always carries all five, empty or not, with the values the client got, as RFC 7591 section 3.2.1 requires. In Go the input is `oauthprovider.ClientMetadata` and the answer's `Client` embeds `oauthprovider.RegisteredMetadata`, the same fields with the defaulted ones always present; `oauthprovider.RegisteredMetadata(m)` converts one to the other.

A redirect URI is matched as an exact string, never by prefix. A web client (the default `application_type`) needs https; a `native` one may also use http on `localhost`, `127.0.0.1` or `[::1]`, or a reverse-domain private-use scheme such as `com.example.app:/cb`. On `127.0.0.1` and `[::1]` the port may differ at authorize (RFC 8252 section 7.3); [`LoopbackLocalhostAnyPort()`](ds:block?id=oauthprovider-loopbacklocalhostanyport-6dk2wn9r) lets `localhost` do the same, for desktop tools that register `http://localhost/callback` and listen on a port the system picks (off by default: RFC 8252 section 8.3 prefers the IP literal). A client registered without an owner, as here, can only be managed from Go.

Check: `TestOAuthProvider_ThirdPartyClientEndToEnd` registers the client with no session and gets a client id and no secret.

## Step 3 — Build the login and consent pages

A signed-out browser at `/oauth2/authorize` lands on your login page with the authorize parameters in the query. The page signs the user in with any of your sign-in methods, then sends the browser back to `op.ResumeURL(r.URL.Query())`, the authorize URL rebuilt from that query:

<!-- ds:block id=loginpage-oauthprovider-example -->
**loginPage** · [`examples/oauth-provider/main.go:378-386`](../../examples/oauth-provider/main.go#L378-L386)

```go
func loginPage(op *oauthprovider.Plugin) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		data := loginPageData{Resume: op.ResumeURL(r.URL.Query()), Prefix: authPrefix}
		if err := loginPageTemplate.Execute(w, data); err != nil {
			log.Printf("login page: %v", err)
		}
	})
}
```
<!-- /ds:block hash=7e11cd -->

<!-- ds:block id=loginpagetemplate-oauthprovider-example -->
**loginPageTemplate** · [`examples/oauth-provider/main.go:349-364`](../../examples/oauth-provider/main.go#L349-L364)

```go
var loginPageTemplate = template.Must(template.New("login").Parse(`<!doctype html>
<meta charset="utf-8">
<title>Sign in</title>
<form id="f"><input name="identifier" type="email"> <input name="password" type="password"> <button>Sign in</button></form>
<pre id="out"></pre>
<script>
const resume = {{.Resume}};
document.getElementById("f").onsubmit = async (e) => {
  e.preventDefault();
  const body = Object.fromEntries(new FormData(e.target));
  const res = await fetch("{{.Prefix}}/password/sign-in", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)});
  if (res.ok) { location.href = resume; return; }
  document.getElementById("out").textContent = (await res.json()).error.message;
};
</script>
`))
```
<!-- /ds:block hash=63c6fa -->

A user who has not yet consented to this client and these scopes lands on your consent page with a signed copy of the same parameters. With `auth.WithSecret` that copy also carries `ba_cs`, a marker of the session it was shown to, and the consent answer is taken only from that session: a query copied out of one browser (a log line, a `Referer`, a shared link) cannot be approved by anyone else, who would otherwise get a code for themselves to a client they never chose. Without a secret nothing is signed or bound, and `auth.New` logs a warning when a consent page is set. The page shows the client from `GET /auth/oauthprovider/public-client?client_id=…` and posts the user's answer with the query unchanged:

<!-- ds:block id=consentpagehtml-oauthprovider-example -->
**consentPageHTML** · [`examples/oauth-provider/main.go:394-414`](../../examples/oauth-provider/main.go#L394-L414)

```go
const consentPageHTML = `<!doctype html>
<meta charset="utf-8">
<title>Allow access</title>
<p><b id="client"></b> asks for: <span id="scope"></span></p>
<button id="allow">Allow</button> <button id="deny">Deny</button>
<script>
const q = new URLSearchParams(location.search);
document.getElementById("scope").textContent = q.get("scope");
fetch("` + authPrefix + `/oauthprovider/public-client?client_id=" + encodeURIComponent(q.get("client_id")))
  .then(r => r.json()).then(c => document.getElementById("client").textContent = c.client_name);
const answer = async (accept) => {
  const res = await fetch("` + authPrefix + `/oauthprovider/consent", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({oauth_query: location.search.slice(1), accept}),
  });
  location.href = (await res.json()).redirect_to;
};
document.getElementById("allow").onclick = () => answer(true);
document.getElementById("deny").onclick = () => answer(false);
</script>
`
```
<!-- /ds:block hash=93cb4a -->

The query is signed and validated again in full, so the page cannot widen anything: a changed query is refused with `oauthprovider.invalid_signature`. `scope` in the body grants fewer scopes than were asked for, and a scope outside the request is `invalid_scope`. A denial sends the client `error=access_denied` with its `state`. The user's consents are listed at `/auth/oauthprovider/consents` and withdrawn with `/auth/oauthprovider/revoke-consent`, which also revokes the tokens issued under them.

Check: `TestOAuthProvider_DenyReachesTheClient` posts `accept: false` and the client's callback gets `error=access_denied&state=st-1`.

## Step 4 — Run the code flow with PKCE

The client makes a PKCE verifier and its S256 challenge, and sends the browser to authorize with `resource` naming the MCP server it wants a token for. Signed out, the browser is sent to the login page:

```sh
curl -si "localhost:8081/oauth2/authorize?response_type=code&client_id=…&redirect_uri=…&scope=…&state=st-1&nonce=n-1&code_challenge=…&code_challenge_method=S256&resource=http%3A%2F%2Flocalhost%3A8081%2Fmcp" | grep Location
```

```text
Location: /login?client_id=oac_ogewizq6nrlo4etugdo4fjxr&code_challenge=mmLOCfFmXuGNd8RTPBeQban0aHJdFAFAWxUCqWFwIus&code_…
```

Alice signs up on that page, and the same authorize URL now asks for her consent:

```sh
O='Origin: http://localhost:8081'
curl -s -c jar -X POST localhost:8081/auth/password/sign-up -H "$O" -d '{"identifier":"alice@example.com","password":"correct horse battery staple","name":"Alice"}'
curl -si -b jar "localhost:8081/oauth2/authorize?…" | grep Location
```

```text
Location: /consent?client_id=oac_ogewizq6nrlo4etugdo4fjxr&code_challenge=mmLOCfFmXuGNd8RTPBeQban0aHJdFAFAWxUCqWFwIus&cod…
```

She allows it, and the answer sends the browser to the client's callback with the code, the `state` and the issuer (`iss`, RFC 9207):

```sh
curl -s -b jar -X POST localhost:8081/auth/oauthprovider/consent -H "$O" -d "{\"oauth_query\":\"$Q\",\"accept\":true}"
```

```json
{
  "redirect_to": "http://127.0.0.1:33418/callback?code=uboc_r0WAG8hjcd31fXlFqjG6sKzT7V-qzSb0aqw5VuDbyGo&iss=http%3A%2F%2Flocalhost%3A8081&state=st-1"
}
```

The client checks `state` and `iss`, then posts the code with its verifier to the token endpoint. A public client sends only its `client_id`; a confidential one authenticates with HTTP Basic, a form secret or a `private_key_jwt` assertion, whichever it registered:

```sh
curl -s localhost:8081/oauth2/token -d grant_type=authorization_code -d code=$CODE \
  -d redirect_uri=http://127.0.0.1:33418/callback -d code_verifier=$VERIFIER -d client_id=$CLIENT_ID -d resource=http://localhost:8081/mcp
```

```json
{
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "openid profile email offline_access mcp:tools",
  "access_token": "eyJhbGciOiJFZERTQSIsInR5…",
  "refresh_token": "ubor_5PLkdIg…",
  "id_token": "eyJhbGciOiJFZERTQSIsInR5…"
}
```

The access token lives [one hour](ds:block?id=oauthprovider-defaultaccessttl-h4k9zt3p) (`AccessTokenTTL`) and the code [ten minutes](ds:block?id=oauthprovider-defaultcodettl-r5m2qw8x) (`CodeTTL`). Because `resource` was sent, the access token is a JWT (type [`at+jwt`](ds:block?id=oauthprovider-accesstokentype-k9w2mq4x)) whose `aud` is the MCP server; without it, it is an opaque `uboa_…` string. A refresh token (`ubor_…`) comes only when `offline_access` was granted, and an ID token only with `openid`.

A code works once. Presenting it again is `invalid_grant`, and it also revokes every token the first exchange issued, because only a thief would hold an old code. A failed exchange spends the code as well: after a wrong verifier, redirect URI or client, or a client that fails to authenticate, the right request gets `invalid_grant`, so a stolen code gets one guess. A refresh rotates the same way: every refresh token works once, and a spent one revokes its whole family. A refused refresh [revokes the family too](ds:block?id=oauthprovider-burnrefresh-q5x7kd3n) when the token's bindings failed: another client, an expired token, a user that is gone, a DPoP proof of another key, or a client that fails to authenticate. A scope or resource the grant does not cover, or a DPoP proof to redo, is refused and leaves the token. [`TestOAuthProvider_FailedRefreshRevokesFamily`](ds:block?id=testoauthprovider-failedrefreshrevokesfamily-m6t3wq8z&assert=true) checks each refusal, then the right request.

Check: `TestOAuthProvider_ThirdPartyClientEndToEnd` drives this flow over HTTP, refreshes, and replays the code last.

## Step 5 — Verify the ID token and read userinfo

The ID token is signed by the signer and carries `iss`, `aud` (the client), `sub`, `nonce`, `auth_time` and the claims the scopes release. A client verifies it with the keys at `/oauth2/jwks`; in Go that is `jwt.Verifier{Keys: jwt.KeysFromJWKS(keys), Issuer: issuer, Audience: clientID}`, with `jwt.NewRemoteKeys` to fetch and cache the set. Userinfo answers the same claims for the access token:

```sh
curl -s localhost:8081/oauth2/userinfo -H "Authorization: Bearer $ACCESS_TOKEN"
```

```json
{
  "email": "alice@example.com",
  "email_verified": false,
  "name": "Alice",
  "sub": "usr_zcvw7pa32jgsjjfwaezsaytj"
}
```

A JWT access token for a resource also names the userinfo endpoint as an audience when it carries `openid`, so the same token works at both. `Claims(fn)` adds your own claims to the ID token and userinfo.

## Step 6 — Guard an MCP server

An MCP client finds your provider from the MCP server's protected-resource metadata (RFC 9728). `ProtectedResource` declares the server's URL and scopes, the handler serves its metadata, and `op.RequireToken` guards the route: the token must be live, issued for that resource, and carry the scopes. Inside, `oauthprovider.TokenFrom` hands over what it verified:

<!-- ds:block id=mcpserver-oauthprovider-example -->
**mcpServer** · [`examples/oauth-provider/main.go:435-443`](../../examples/oauth-provider/main.go#L435-L443)

```go
func mcpServer(w http.ResponseWriter, r *http.Request) {
	at, ok := oauthprovider.TokenFrom(r.Context())
	if !ok {
		http.Error(w, "no token", http.StatusUnauthorized) // unreachable behind RequireToken
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(mcpAnswer{UserID: at.UserID, ClientID: at.ClientID, Scopes: at.Scopes}) // a client that hung up cannot be told
}
```
<!-- /ds:block hash=022448 -->

A call without a token gets the challenge an MCP client follows, with a JSON-RPC error body because `JSONRPC` is set:

```sh
curl -si -X POST localhost:8081/mcp
```

```text
HTTP/1.1 401 Unauthorized
Content-Type: application/json
Www-Authenticate: Bearer scope="mcp:tools", resource_metadata="http://localhost:8081/.well-known/oauth-protected-resource/mcp"

{"jsonrpc":"2.0","error":{"code":-32000,"message":"Authentication required."},"id":null}
```

```sh
curl -s localhost:8081/.well-known/oauth-protected-resource/mcp
```

```json
{"resource":"http://localhost:8081/mcp","authorization_servers":["http://localhost:8081"],"bearer_methods_supported":["header"],"scopes_supported":["mcp:tools"],"dpop_signing_alg_values_supported":["EdDSA","ES256","ES512","PS256","RS256"]}
```

The client reads that document, finds the issuer, registers (Step 2) and runs the code flow (Step 4). With its token the call goes through:

```sh
curl -s -X POST localhost:8081/mcp -H "Authorization: Bearer $ACCESS_TOKEN"
```

```json
{
  "user_id": "usr_zcvw7pa32jgsjjfwaezsaytj",
  "client_id": "oac_ogewizq6nrlo4etugdo4fjxr",
  "scopes": [
    "openid",
    "profile",
    "email",
    "offline_access",
    "mcp:tools"
  ]
}
```

A token without the scope is 403 with `error="insufficient_scope"`, and a token issued for no resource, or for another one, is 401. `RequireOptions.ChallengeScopes` names other scopes in the 401 (say, `offline_access` too) than the ones the route checks.

An MCP server in another process uses `oauthprovider.ResourceGuard` instead: `Issuer`, `Audience` (the MCP server's URL), `Keys` (`jwt.NewRemoteKeys(issuer+"/oauth2/jwks", nil).Lookup`) for JWT access tokens, and `IntrospectURL` with a resource-server client for opaque ones. `Issuer` and `Audience` are both required: a guard missing either refuses every request with 500 and logs the reason once (`Logger`), where before v0.1.17 it skipped that check and took tokens meant for another resource (v0.1.17 answered 401 `invalid_token`); there is no option to skip them. Call `guard.Validate()` where the guard is built: it reports an empty `Issuer` or `Audience`, neither `Keys` nor `IntrospectURL`, and `Force` without `IntrospectURL`, so a misconfigured resource server fails at start. An introspected token that names no audience is refused unless `AllowMissingAudience` is set. `oauthprovider.ProtectedResourceMetadata` builds the RFC 9728 document for such a server. [Protect MCP servers with oauthprovider](../integrations/mcp-servers.md) walks through that setup end to end, with MCP servers as programs of their own, and [examples/mcp-remote-server](../../examples/mcp-remote-server) runs it.

Check: `TestOAuthProvider_ThirdPartyClientEndToEnd` calls `/mcp` without a token, with the token, and after revocation.

## Step 7 — Introspect and revoke

Your own API, in the same process, verifies an access token without a round trip: `op.VerifyAccessToken(ctx, token)` returns the user, the client, the scopes and the resource, and `t.HasScope("invoices:read")` checks one. Access tokens are not sessions: `authhttp.Middleware` does not accept them, or a third-party client a user approved for `openid` could call every route of your app as that user.

A resource server in another process introspects (RFC 7662) with the client from Step 2:

```sh
curl -s -u "$RS_ID:$RS_SECRET" localhost:8081/oauth2/introspect -d token=$ACCESS_TOKEN
```

```json
{
  "active": true,
  "scope": "openid profile email offline_access mcp:tools",
  "client_id": "oac_ogewizq6nrlo4etugdo4fjxr",
  "sub": "usr_zcvw7pa32jgsjjfwaezsaytj",
  "token_type": "access_token",
  "exp": 1791518937,
  "iat": 1791515337,
  "iss": "http://localhost:8081",
  "aud": "http://localhost:8081/mcp"
}
```

The client revokes its refresh token (RFC 7009). That ends the whole family, the access token with it:

```sh
curl -s localhost:8081/oauth2/revoke -d token=$REFRESH_TOKEN -d token_type_hint=refresh_token -d client_id=$CLIENT_ID -w "%{http_code}\n"
curl -s -u "$RS_ID:$RS_SECRET" localhost:8081/oauth2/introspect -d token=$ACCESS_TOKEN
```

```text
200
{"active":false}
```

Revoking a JWT access token takes effect at once in this process (`VerifyAccessToken`, `RequireToken`, introspection). A resource server that verifies JWTs offline sees it only when the token expires, so keep `AccessTokenTTL` short for those.

An operator ends everything one user holds at one client with `op.RevokeUserForClient(ctx, oauthprovider.RevokeUserRequest{ClientID: …, UserID: …})`, or `myapp auth oauth-client revoke-user <client> <user-id|email>`: every token, unredeemed code and the consent, in one transaction, then a back-channel logout to the client when it registered one. It does not stop the user from authorizing again, so change the [access rule](#step-14--decide-who-may-use-each-client) first. [OIDC client › Step 5](../integrations/oidc-client.md#step-5--take-someone-out) shows the app side.

To end one session only, say from a "your sessions" page where a user signs out one device, call `op.RevokeUserFamily(ctx, oauthprovider.RevokeFamilyRequest{UserID: …, Family: …})`. It revokes one token family (the tokens of one sign-in at one client: the code's tokens and every rotation of its refresh token) in one transaction and sends the client one back-channel logout for that family's session; the user's other sessions at that client go on. The family id is the token rows' `family` column (`oauthprovider.TokenFamily` in `oauthprovider.TableToken`). A family that is not that user's, or does not exist, is `ErrTokenFamilyNotFound` (404 `oauthprovider.family_not_found`), and the two are not told apart, so a page that passes the signed-in user's own id can never end someone else's session. A second call returns all zero. It is a plain Go method like `RevokeUserForClient`: your page decides who may end which family.

## Step 8 — Tokens for an API verified elsewhere

When the API that receives tokens runs in another process and should not call the provider for every request, declare it with another `ProtectedResource(url, scopes...)` and link clients to it. The example's invoices API listens on its own port, and `newProvider` in Step 1 declares it next to the MCP server and links every self-registered client to both (`RegistrationDefaultResources(mcpURL, invoicesURL)`); a client created with `CreateClient` is linked per client instead. The client sends `resource=<url>` at authorize and again at the token exchange. The access token is then a JWT (`typ: at+jwt`) whose `aud` names that URL, and the userinfo endpoint too when the client asked for `openid`.

The API needs no database and no `Plugin`. `oauthprovider.ResourceGuard` checks each token against the provider's published keys, the issuer, its own URL as the audience, and the scopes it requires. `jwt.NewRemoteKeys` fetches the key set once and again when a token names a key it does not hold, so a key rotation needs no deploy:

<!-- ds:block id=invoicesapi-oauthprovider-example -->
**invoicesAPI** · [`examples/oauth-provider/main.go:327-342`](../../examples/oauth-provider/main.go#L327-L342)

```go
func invoicesAPI(keys *jwt.RemoteKeys) (http.Handler, error) {
	guard := oauthprovider.ResourceGuard{
		Issuer:   baseURL,
		Audience: invoicesURL,
		Keys:     keys.Lookup,
		Scopes:   []string{scopeInvoicesRead},
	}
	if err := guard.Validate(); err != nil {
		return nil, err
	}
	return guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := oauthprovider.GuardedTokenFrom(r.Context()) // always set behind the guard
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(invoicesAnswer{UserID: tok.Subject, Invoices: sampleInvoices}) // a client that hung up cannot be told
	})), nil
}
```
<!-- /ds:block hash=7de137 -->

The test gets a token for the invoices API and calls it on a separate server, which answers with the user's invoices. A token issued for the MCP server is refused with 401 `invalid_token`, because its audience is the MCP server; a token without `invoices:read` is refused with 403 `insufficient_scope`. A `ResourceGuard` with `IntrospectURL`, `ClientID` and `ClientSecret` set also accepts opaque tokens by introspection, and `Force: true` introspects JWTs too, so a revoked token is refused at once rather than when it expires.

A client may ask for several resources at once (repeat `resource`); the token then names each in `aud`. Resources declared in configuration are written with `op.SeedResources(ctx, mode, seeds...)` after migrations (`SeedInsertOnly`, `SeedMerge`, `SeedOverwrite`), and `op.PatchResource` changes only the named fields.

The scopes `ProtectedResource` declares are advertised in the resource's metadata; a registry row's `AllowedScopes` narrows a token's scopes, user scopes included. [`ResourceScopePolicy(ResourceScopeRules{...})`](ds:block?id=resourcescopepolicy-494udx8x) makes a token for resources carry only the scopes they serve (the row's list, else the declared one; every scope served by every requested resource that has a list), grants `openid`, `profile`, `email` and `offline_access` beside them unless `UserScopes: UserScopesListed`, refuses a scope it would not grant (`ScopeRefuse`, the default) or leaves it out (`ScopeDrop`), and, when no served scope is left, refuses (`ScopeFallbackRefuse`, the default) or grants what the resources serve within the client's registration (`ScopeFallbackServed`). The consent page is shown the scopes as granted; the code exchange and refresh only ever narrow. Off by default; [Protect MCP servers › Only the scopes each server serves](../integrations/mcp-servers.md#only-the-scopes-each-server-serves) has every rule and its test.

## Step 9 — Sign the user out from the client

A client that signs its users in through your app usually wants to sign them out through it too, so that "Sign out" in the client also ends the session at the provider. Create it with `EnableEndSession: true` and the URIs it may send the browser back to:

<!-- ds:block id=registerwebapp-oauthprovider-example -->
**registerWebApp** · [`examples/oauth-provider/main.go:290-300`](../../examples/oauth-provider/main.go#L290-L300)

```go
func registerWebApp(ctx context.Context, op *oauthprovider.Plugin) (oauthprovider.Registration, error) {
	return op.CreateClient(ctx, oauthprovider.ClientSpec{
		ClientMetadata: oauthprovider.ClientMetadata{
			Name:                   webAppName,
			RedirectURIs:           []string{webAppRedirect},
			PostLogoutRedirectURIs: []string{webAppSignedOut},
			AuthMethod:             oauthprovider.AuthMethodNone,
		},
		EnableEndSession: true,
	})
}
```
<!-- /ds:block hash=15183b -->

On sign-out the client sends the browser to `/oauth2/end-session?id_token_hint=<its ID token>&post_logout_redirect_uri=<registered>&state=<its value>`. When the hint names the browser's session, the provider ends it, clears the session cookie and redirects to the post-logout URI with the client's `state`. A URI the client never registered is not used: the browser sees a success page that says so. Without a hint, or with one for a different user, the browser is shown a confirmation page instead, so a link on another site cannot sign anyone out silently; the user's click on that page posts to `/oauth2/end-session/confirm`. The confirmation state travels in a signed cookie, so this step needs `auth.WithSecret` (the example reads it from `AUTH_SECRET`). Without one, `auth.New` refuses a trusted client with `EnableEndSession`, `CreateClient` and `UpdateClient` refuse it with `oauthprovider.ErrNoSecret`, and discovery leaves out `end_session_endpoint`; `AllowPublicClientPrelogin` and `PostLogin` are refused at start-up the same way, since both sign. A client with a `backchannel_logout_uri` also gets a logout token when the user's session ends anywhere. That URI must be https on a public host: delivery goes only to public addresses (checked after DNS, no redirects, no proxy), so a client cannot point the provider at an address inside its network; `AllowPrivateBackchannel()` lifts this, for local development or clients on the provider's own network, and `BackchannelHTTPClient(c)` delivers through a client of your own (an egress proxy), which then owns the address check.

Only a browser navigation (one that accepts HTML) can be shown the confirmation page; a request without a valid hint from anything else is refused with `invalid_request`. The test runs both paths: the confirmation page leaves Alice signed in, and the hinted request signs her out and lands on `https://invoices.example.com/signed-out?state=st-1`.

## Step 10 — Let clients describe themselves (CIMD)

Many MCP clients identify themselves with a client ID metadata document instead of registering: the `client_id` is the https URL of a JSON document the client hosts, holding the same metadata as a registration plus its own URL. `oauthprovider.ClientIDMetadataDocuments(...)` accepts such ids; `newProvider` in Step 1 turns it on with `CIMDProfileMCP()`, which also requires `client_name` and `redirect_uris` as the MCP specification does. A document like this is all the client needs:

<!-- ds:block id=desktopdocument-oauthprovider-example -->
**desktopDocument** · [`examples/oauth-provider/main_test.go:376-390`](../../examples/oauth-provider/main_test.go#L376-L390)

```go
func desktopDocument(t *testing.T, clientID string) string {
	t.Helper()
	doc, err := json.Marshal(metadataDocument{ClientID: clientID, ClientMetadata: oauthprovider.ClientMetadata{
		Name:            "Desktop agent",
		RedirectURIs:    []string{clientRedirect},
		ApplicationType: applicationNative,
		AuthMethod:      oauthprovider.AuthMethodNone,
		GrantTypes:      []string{oauthprovider.GrantAuthorizationCode},
		ResponseTypes:   []string{responseCode},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return string(doc)
}
```
<!-- /ds:block hash=fba59d -->

The provider fetches the document the first time the id reaches authorize, stores it as a client, and fetches it again after [an hour](ds:block?id=oauthprovider-defaultcimdrevalidate-h3w8kq5n) (`CIMDRevalidate`). From then on the consent page's `public-client` call shows the document's name. A document is refused when it claims anything only the server may decide, in either spelling (`skip_consent` or `skipConsent`, `client_secret`, `resources`, …): the test's second document sets `skip_consent` and authorize answers 400. `CIMDOriginBoundFields` chooses which URLs must sit on the document's own origin (by default `client_uri` and the post-logout URIs); a `jwks_uri` always must. A document needs only one grant the provider serves, and one without redirect URIs keeps only the grants that need none. `op.ValidateCIMDDocument(url, body)` runs the same checks from Go.

Documents are fetched only from public addresses, with no redirects, within 5 seconds and 5 KB. That makes the provider fetch URLs a caller chooses, so admit only hosts you trust with `CIMDAllow(func(clientID string) bool)` when you can. The test's document is served by a local test server, which the default fetcher refuses as not public, so the test passes `CIMDFetch` with a fetcher that reaches it; replace the fetcher only in tests or behind an egress proxy that applies the same rules.

## Step 11 — Client keys at a URL, and other algorithms

A `private_key_jwt` client may register `jwks_uri` instead of an inline `jwks` (never both): an https URL on an origin the app trusts. The provider fetches the set on first use from public addresses only (`ClientJWKSFetch` replaces the fetcher in tests), keeps it 5 minutes, serves it up to 10 minutes while the client's host is down, and fetches it again when an assertion fails to verify, at most every 30 seconds, so a client that rotated its keys is not locked out. Assertions may use any of `EdDSA`, `RS256`/`384`/`512`, `PS256`/`384`/`512` and `ES256`/`384`/`512`, and need no `typ` header; an RSA key with no `alg` verifies under any RSA algorithm, an EC key only under its curve's.

DPoP proofs take a default list (`EdDSA ES256 ES512 PS256 RS256`); `DPoPSigningAlgorithms(...)` replaces it. A DPoP-bound token is presented with the `DPoP` scheme and a proof; `RequireToken` and userinfo check both. [`DisableDPoP()`](ds:block?id=oauthprovider-disabledpop-4nk8vq2x) turns DPoP off for a provider whose resource servers cannot check proofs, such as MCP servers behind `ResourceGuard`: nothing advertises it, a proof or `dpop_jkt` is ignored and a Bearer token issued, and nothing registers as DPoP-bound. [`DisableDPoPForResources(ids...)`](ds:block?id=oauthprovider-disabledpopforresources-7mz2kq4w) and [`DisableDPoPWhen(rule)`](ds:block?id=oauthprovider-disabledpopwhen-3hw9tn6c) turn it off only for token requests whose resources are all named, so the app's own clients keep DPoP ([Protect MCP servers › DPoP](../integrations/mcp-servers.md#dpop-and-mcp-servers-that-check-tokens-themselves)).

## Step 12 — Storage and minting hooks

`HashStoredSecrets(fn)` replaces SHA-256 for every stored client secret, code, access and refresh token (an HMAC with a pepper from your secret store, say; 32 bytes, deterministic). `GenerateAccessToken` and `GenerateRefreshToken` replace the random parts. `op.IssueTokens(ctx, IssueRequest{GrantType: …})` mints a token set outside the token endpoint for a grant your app runs itself, `op.HashToken` gives the stored hash of a token, and `op.ConsumeClientAssertion` checks and spends a client assertion at your own endpoint. `WithGrant` adds a whole extension grant to the token endpoint; the [device authorization grant](deviceauth.md) is one, through the `oauthdevice` module.

### A custom store

By default the provider keeps its clients, codes, tokens and consents in its own tables on `auth.WithDB`. [`WithStore(s)`](ds:block?id=oauthprovider-withstore-3nd8kv5q) keeps them in any [`oauthprovider.Store`](ds:block?id=oauthprovider-store-7kq3vn2x) instead: Redis, a document database, a database of their own. The resource registry and the replay caches of `private_key_jwt` assertions and DPoP proofs stay on the app's database, which the provider needs for users anyway. The tables are still created, so leaving `WithStore` out again needs no migration, but the rows do not move by themselves.

<!-- ds:block id=withstore-provider-example-8wm3qk5v -->
**newProvider** · [`plugin/oauthprovider/storetest/example_test.go:29-35`](../../plugin/oauthprovider/storetest/example_test.go#L29-L35)

```go
func newProvider(jw *jwt.Plugin, store oauthprovider.Store) *oauthprovider.Plugin {
	return oauthprovider.New(jw,
		oauthprovider.Issuer("https://app.example.com"),
		oauthprovider.LoginPage("/login"),
		oauthprovider.WithStore(store),
	)
}
```
<!-- /ds:block hash=766634 -->

The provider keeps every rule: lifetimes, PKCE, scopes, the reuse window, what a refused request revokes, who is notified. A store saves and finds, and keeps the few rules that need one atomic step, each written into its method's contract: a code is redeemed by exactly one of any number of racing requests (`RedeemCode`), a refresh token is rotated by exactly one, and every loser sees that rotation, so the reuse window is judged on it (`RotateRefresh`), a family revoke counts each token once and a repeat counts none, so nobody is notified twice (`RevokeTokens`), a filter that selects nothing is refused rather than read as "every token", and a client update writes only the fields it names, so an edit racing a disable never enables the client again (`UpdateClient`). A store sees no usable secret: hashes, the `EncryptClientSecrets` ciphertext and the sealed `RefreshReplay` answer only.

`storetest.Run` checks all of it, races included, in one call from the store's own tests; the SQL store passes it on SQLite, Postgres and MySQL, with and without a table prefix. `storetest.NewMemoryStore` is the reference store the suite proves itself against, for an app's tests, not for production:

<!-- ds:block id=storetest-run-example-5kq2wn8d -->
**TestMemoryStore_Conforms** · [`plugin/oauthprovider/storetest/example_test.go:19-23`](../../plugin/oauthprovider/storetest/example_test.go#L19-L23)

```go
func TestMemoryStore_Conforms(t *testing.T) {
	storetest.Run(t, func(*testing.T) oauthprovider.Store {
		return storetest.NewMemoryStore()
	})
}
```
<!-- /ds:block hash=fe67a7 -->

A store may also have the optional [`LiveTokenLister`](ds:block?id=livetokenlister-g9wcmgas) method (one page of live tokens ordered by id), which `RevokeRefused` walks; it is apart from `Store` so a store written before it keeps compiling, and `RevokeRefused` answers `ErrLiveTokensUnsupported` on a store without it. `storetest.Run` checks it on a store that has it.

What a store outside the database gives up is the transaction. When a request that redeemed a code or rotated a refresh token then fails, the SQL rollback puts the grant back; with another store the provider puts it back itself once the request's transaction ends without a commit (`RestoreCode`, `RestoreRefresh`), so a refused refresh for a scope the grant lacks still leaves the token to the client. Until then a second request presenting the same grant sees it spent, where the database would have made it wait. A token written by an issuance that then fails stays, unreachable because nobody received it, until `Sweep`; `RevokeUserForClient` and `RevokeUserFamily` are not all-or-nothing across the store and the database. `auth.DeleteUser` reaches the store through the plugin's data hook and removes the user's rows there too.

## Step 13 — Error codes, and the opt-ins that relax a default

Error codes and the userinfo answer are fixed (`invalid_redirect`, `invalid_user`, `not_found`, `unsupported_prompt_select_account`, 400 `invalid_scope` without `openid`). Each less strict behaviour is an opt-in that logs a warning at every start: `RevokeAccessTokenOnly()` (revoking an access token keeps its refresh token), `RefuseJWTRevocation()` (`unsupported_token_type` for a live JWT access token), `EncryptClientSecrets(enc)` (a recoverable copy of each secret, read with `op.RevealClientSecret`) and `RefreshReplay(enc)` (a reused refresh token gets the first answer again inside `RefreshReuseInterval`). `enc` is an authenticated cipher (AES-GCM) under a key from your secret store. Only turn one on when a client depends on it.

## Step 14 — Decide who may use each client

A company login usually lets everyone into one app and only a few people into another. `oauthprovider.ClientAccess` is that rule: it gets the client and the signed-in user with their verified addresses, and refuses with an error. It is asked at authorize, on continue and consent, when a code is issued and at every token grant for a user, so taking someone off a list also stops their next refresh. A refused user lands on `NoAccessPage` and the client gets no code. `AllowList{Domains, Emails}` with `AllowListAccess` covers the common case of per-app lists keyed by the client's name; the lists are plain Go values the app loads from its own configuration.

A banned or deactivated user needs no `ClientAccess` rule: every grant for a user (a code exchange, a refresh, an extension grant, `IssueTokens`) asks the app's session checks through `auth.Auth.CheckedUser`, so a user that `plugin/admin`'s ban, `plugin/scim`'s deactivation or the app's own `SessionChecker` refuses gets `invalid_grant` and their refresh token's family is revoked; their access tokens stop at userinfo, `VerifyAccessToken` and introspection at once ([session rules](../extending/07-session-rules.md)).

The rule gets the client as `Client` returns it, with its `ReferenceID`, owner and redirect addresses, not only its name and id. An app that registers one client per tenant keys its lists on the reference, and a client of another tenant, or of none, lets nobody in:

<!-- ds:block id=testoauthprovider-clientaccessfullclient-k7v2qd9m -->
**TestOAuthProvider_ClientAccessSeesWholeClient** · [`integration/clientaccess_test.go:125-155`](../../integration/clientaccess_test.go#L125-L155)

```go
func TestOAuthProvider_ClientAccessSeesWholeClient(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var seen []oauthprovider.Client
		o := newOPEnv(t, e,
			oauthprovider.ClientAccess(oauthprovider.AllowListAccess(func(_ context.Context, c oauthprovider.Client) (oauthprovider.AllowList, bool) {
				seen = append(seen, c)
				if c.ReferenceID != "tenant_1" {
					return oauthprovider.AllowList{}, false
				}
				return oauthprovider.AllowList{Emails: []string{alice}}, true
			})),
			oauthprovider.NoAccessPage("/no-access"))
		reg := o.client(t, oauthprovider.ClientSpec{SkipConsent: true, ReferenceID: "tenant_1"})
		code := o.code(t, authzReq(reg.ClientID))
		if _, err := o.op.Token(anon(o.a), exchange(reg, code, opVerifier)); err != nil {
			t.Fatalf("exchange for a client allowed by its reference: %v", err)
		}
		want, err := o.op.Client(context.Background(), reg.ClientID)
		if err != nil {
			t.Fatal(err)
		}
		if len(seen) < 2 {
			t.Fatalf("ClientAccess asked %d times; want authorize and the exchange", len(seen))
		}
		for i, c := range seen {
			if c.ReferenceID != want.ReferenceID || !slices.Equal(c.RedirectURIs, want.RedirectURIs) || len(c.RedirectURIs) == 0 || c.OwnerID != want.OwnerID {
				t.Fatalf("decision %d saw %+v; want the client as Client returns it", i, c)
			}
		}
	})
}
```
<!-- /ds:block hash=d6224a -->

When users sign in only through `plugin/oauth` (no password, no email plugin), register `email.New(email.NoMail())` so the provider's address is stored without a mailer: the ID token's email claim and the allow lists both read it. `authui/social` serves the matching sign-in, no-access and consent pages without pulling in the password plugin, and `auth oauth-client create|list|show|update|delete|revoke-user` manages clients from the app's own command line. [examples/sso-server](../../examples/sso-server) puts all of it together with Google as the only way in, and the [SSO login server](../integrations/sso-server.md) guide builds it step by step.

### Who may reach which resource, when clients register themselves

MCP clients register themselves, so each person who adds a connector gets a new client nobody knew before. A rule per client cannot say who may reach which MCP server then. acme runs one login server for two MCP servers, `https://docs.acme.example/mcp` and `https://billing.acme.example/mcp`: Alice may use docs, only Bob may use billing. `oauthprovider.AccessRule` is the rule for that: it gets the whole request (client, person, the resources the token is for, the scopes as they will be granted, and the stage), and `ResourceAllowList` turns a list per resource into one. Alice's client gets a token for docs and is refused for billing; Bob's gets one token for both; each MCP server's `RequireToken` accepts only tokens for itself:

<!-- ds:block id=testoauthprovider-accessruleacme-5q8vn2kd -->
**TestOAuthProvider_AccessRuleAcme** · [`integration/accessrule_test.go:216-246`](../../integration/accessrule_test.go#L216-L246)

```go
func TestOAuthProvider_AccessRuleAcme(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		access := map[string]oauthprovider.AllowList{
			acmeDocs:    {Emails: []string{alice, bobAddress}},
			acmeBilling: {Emails: []string{bobAddress}},
		}
		x := newAccessEnv(t, e, oauthprovider.AccessRule(oauthprovider.ResourceAllowList(func(_ context.Context, r oauthprovider.Resource) (oauthprovider.AllowList, bool) {
			l, ok := access[r.Identifier]
			return l, ok
		})))
		docs, billing := x.mcpServer(t, acmeDocs), x.mcpServer(t, acmeBilling)

		// Alice's client registers itself and gets a token for docs.
		aliceClient := x.register(t)
		tok := must[oauthprovider.TokenResponse](t)(x.exchange(aliceClient, x.codeFor(t, x.token, aliceClient, acmeDocs), ""))
		if callMCP(t, docs, tok.AccessToken) != http.StatusNoContent || callMCP(t, billing, tok.AccessToken) != http.StatusUnauthorized {
			t.Fatal("alice's docs token must reach docs only")
		}
		// Billing refuses her at authorize: no code, no token.
		if _, err := x.op.Authorize(request(x.a, x.token), authzFor(aliceClient, acmeBilling)); !errors.Is(err, oauthprovider.ErrNoAccess) {
			t.Fatalf("alice for billing: %v", err)
		}

		// Bob's client, a different one, gets one token for both.
		bobClient := x.register(t)
		both := must[oauthprovider.TokenResponse](t)(x.exchange(bobClient, x.codeFor(t, x.bobToken, bobClient, acmeDocs, acmeBilling), ""))
		if callMCP(t, docs, both.AccessToken) != http.StatusNoContent || callMCP(t, billing, both.AccessToken) != http.StatusNoContent {
			t.Fatal("bob's token must reach docs and billing")
		}
	})
}
```
<!-- /ds:block hash=54c4a2 -->

The rule is asked wherever `ClientAccess` is (authorize, continue, consent, the code's issue, the code exchange, a refresh, an extension grant, `IssueTokens`) and again whenever the provider checks an issued token (introspection, `VerifyAccessToken`, so `RequireToken` and userinfo), so taking Bob off billing cuts his billing tokens off at once and stops his next refresh. A request it allows for docs but not billing is refused whole. A refusal is the no-access page, or `invalid_grant` at the token endpoint, never `invalid_target`, which would tell a person which resources exist. The audit log names the client, the resources and the person of each refusal. `op.RevokeUserForResource(ctx, oauthprovider.RevokeResourceRequest{UserID, Resource})` revokes the stored tokens too, for a JWT access token that a resource server in another process checks by signature alone and that otherwise lives until it expires.

[examples/mcp-access-rules](../../examples/mcp-access-rules) is this setup as a program: the two MCP servers, clients that register themselves, and the lists in a table of the app's own that the rule reads on every request:

<!-- ds:block id=mcpaccessrules-resourcerule-5n8wq3xk -->
**app.resourceRule** · [`examples/mcp-access-rules/main.go:195-197`](../../examples/mcp-access-rules/main.go#L195-L197)

```go
func (a *app) resourceRule() oauthprovider.Option {
	return oauthprovider.AccessRule(oauthprovider.ResourceAllowList(a.allowList))
}
```
<!-- /ds:block hash=bfd787 -->

Its operator takes a person off one server with one command, which removes the address from the list and revokes the tokens already issued for that server, in one transaction; tokens for the other server keep working:

<!-- ds:block id=mcpaccessrules-deny-2v7kz9qm -->
**app.deny** · [`examples/mcp-access-rules/main.go:357-374`](../../examples/mcp-access-rules/main.go#L357-L374)

```go
func (a *app) deny(ctx context.Context, address, resource string) (int64, error) {
	var revoked int64
	err := a.auth.Tx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, deleteAccess, resource, address); err != nil {
			return err
		}
		idn, err := a.auth.FindIdentity(ctx, email.KindEmail, address, true)
		if errors.Is(err, auth.ErrIdentityNotFound) {
			return nil // nobody has verified this address, so no token exists
		}
		if err != nil {
			return err
		}
		revoked, err = a.provider.RevokeUserForResource(ctx, oauthprovider.RevokeResourceRequest{UserID: idn.UserID, Resource: resource})
		return err
	})
	return revoked, err
}
```
<!-- /ds:block hash=c85dbb -->

Check: `TestAccessRule_EachPersonReachesOnlyTheirServers` (Alice's docs token is refused at billing, and asking for billing, or for both, ends on the no-access page; Bob's one token reaches both), `TestAccessRule_DenyOneServerLeavesTheOther` and `TestAccessRule_RefusalsNameTheClientTheResourceAndThePerson` in the example.

When the MCP servers run in their own processes and check tokens by signature alone, a removed person keeps an access token they already hold until it expires: [Protect MCP servers › Removing a person](../integrations/mcp-servers.md#removing-a-person) weighs a shorter lifetime per resource against introspecting every call.

When the app does not know whom a change affects (lists edited on an admin page, a ban, a connector turned off), [`op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{Resource, ClientID, UserID})`](ds:block?id=plugin-revokerefused-yjtjf6s4) asks `ClientAccess` and `AccessRule` again (`AccessStageTokenCheck`) about every live token it selects and revokes the refused ones with their refresh tokens, in batches of their own transaction, returning counts per resource and client and the people and clients that lost a grant. Only `ErrNoAccess` (or an error wrapping it) revokes there: a rule that could not decide returns `oauthprovider.ErrUndecided`, and that answer, or any other error, rolls the batch back and stops the call with an error wrapping `ErrUndecided`, so a transient failure never revokes a batch of tokens. Every other check refuses on any error, `ErrUndecided` included. `RevokeOnRuleError()` makes a plain error a refusal there again, for a rule that refuses with errors of its own; `ErrUndecided` still revokes nothing. Run it every minute as a revoke loop, and for one person right before any change that lets them back in, so a token a racing refresh issued while they were refused cannot come back to life with the change: [Protect MCP servers › The revoke loop and the stale-token guard](../integrations/mcp-servers.md#the-revoke-loop-and-the-stale-token-guard).

### Check what registers itself, and tell the server who it is

Two options for the same setup. [`RegistrationPolicy(fn)`](ds:block?id=oauthprovider-registrationpolicy-6vk3qw9n) sees every dynamic registration that was let in (anonymous ones with no `c.User`), before the provider's own registration rules, and may refuse it with an `*auth.Error` (`ErrInvalidClientMetadata`, `ErrInvalidRedirectURI`) or rewrite `*ClientMetadata`: refuse a name that imitates one of your own apps, allow only the connector hosts you know, force a public client with PKCE, drop a home page you do not want shown. What it leaves is checked as every registration is, it cannot give the client a `client_credentials` ceiling, and it does not run for your own `CreateClient` or for client ID metadata documents (those have `CIMDPolicy`).

[`ConnectorRegistrationPolicy(cfg)`](ds:block?id=connectorregistrationpolicy-kp9m6rmn) builds such a policy for MCP connectors from a [`ConnectorRegistration`](ds:block?id=connectorregistration-ueutcydt): callbacks only on the AI tools' hosts (`RedirectHosts`, exact `RedirectURIs`) or, with `AllowLoopback`, on the person's machine; always a public client with PKCE; a name cleaned of control, bidirectional and zero-width characters, capped at [40 runes](ds:block?id=oauthprovider-defaultconnectornamerunes-4wq8zn2v) and kept clear of `ReservedNames` and of the names `ReservedNamesFunc` reads at every registration (your clients' names as they change), optionally compared by skeleton (`FoldConfusables`) and with names mixing Latin, Cyrillic, Greek or Armenian refused (`RefuseMixedScripts`); no display URLs, contacts, keys, logout URIs, software statement or unknown members; an optional scope cap and a `Then` for your own rules. A configuration that allows no callback fails at construction ([`ErrBadConnectorRegistration`](ds:block?id=errbadconnectorregistration-bttzgvm9)). [`CIMDAllowOrigins(origins...)`](ds:block?id=cimdalloworigins-kzr7zcr3) does the same for client ID metadata documents: only documents on the listed https origins are fetched or used. [Protect MCP servers › A ready-made policy for connectors](../integrations/mcp-servers.md#a-ready-made-policy-for-connectors) has every field and default.

[`AccessTokenEmail()`](ds:block?id=oauthprovider-accesstokenemail-2hx7nm4c) puts the user's primary address into JWT access tokens and introspection answers as `email` with `email_verified: true`, only while that address is verified, so an MCP server that decides by address reads it from the token it already verifies and never trusts an address someone typed at sign-up. Off by default: every resource the token is sent to reads it. [`AccessTokenEmailForResources(ids...)`](ds:block?id=oauthprovider-accesstokenemailforresources-6tn3vk8q) and [`AccessTokenEmailWhen(rule)`](ds:block?id=oauthprovider-accesstokenemailwhen-2mc8wr5k) put it only into tokens whose resources are all chosen, so your own clients' tokens stay as they were ([Protect MCP servers › The person's address in the token](../integrations/mcp-servers.md#the-persons-address-in-the-token)).

### Know where each client came from, and clear out the ones nobody uses

When every AI tool that adds your MCP server registers itself, clients pile up: a tool that registered and never signed anyone in, a laptop that was wiped, a connector someone removed. The provider records two facts per client so you can tell them apart from your own apps, and can remove them for you.

- **Origin.** Every client carries a [`ClientOrigin`](ds:block?id=oauthprovider-clientoriginoperator-5qw8nv2k), written once when it is stored and never changed (except once from `unknown`, below): [`operator`](ds:block?id=oauthprovider-clientoriginoperator-5qw8nv2k) for the ones you made (`CreateClient`, `create-client`, `auth oauth-client create`), [`registration`](ds:block?id=oauthprovider-clientoriginregistration-8kd3mw7x) for dynamic registration, [`cimd`](ds:block?id=oauthprovider-clientorigindocument-2vn6qk9d) for a client ID metadata document, `discovered` for an extension's discoverer. A row stored before the column existed reads [`unknown`](ds:block?id=oauthprovider-clientoriginunknown-7hx4pd3w): it is never cleaned up, so upgrading never makes an old client deletable, until you record its origin (moving clients from an older store, below).
- **Last use.** `Client.LastUsedAt` is when a token was last issued to the client (a code exchange, a refresh, any other grant), written in the token request's own transaction, and at most once per [`ClientLastUsedWriteInterval`](ds:block?id=oauthprovider-clientlastusedwriteinterval-6tq3vn8w) ([five minutes](ds:block?id=oauthprovider-defaultclientlastusedwriteinterval-4mv9kq2t) by default) so a busy client does not write its row on every refresh.

Neither appears in an answer a client or an owner reads (`json:"-"`); they are for you. [`ListClients(ctx, ClientQuery{...})`](ds:block?id=oauthprovider-listclients-7vk2nq4w) lists stored clients by origin, with a never-used filter and pages, as a plain Go method like `DeleteClient` (never a route); `auth oauth-client list --origin registration --never-used` is the same from the shell, and `list` alone now shows each client's origin and last use.

Two clean-up rules, both off by default, delete self-registered clients (`registration` or `cimd`) that nobody owns (no owner and no reference: a client a signed-in person registered is theirs to delete):

- [`SweepNeverUsedClients(ttl)`](ds:block?id=oauthprovider-sweepneverusedclients-3kx7wq5m): no token in `ttl` since it registered.
- [`SweepIdleClients(ttl)`](ds:block?id=oauthprovider-sweepidleclients-8nv4kd2q): its last token is older than `ttl`. A dormancy guard holds this rule back when no self-registered client got a token within `ttl`, or when that check fails, so a service that was off for a month comes back without deleting every connector.

Either rule keeps a client that still has a live token or an unspent code (a person in the middle of signing in), and both refuse a TTL under [`MinClientSweepTTL`](ds:block?id=oauthprovider-minclientsweepttl-9wd2kv6n). They run from `auth.Sweep` (your scheduled job or `auth sweep`), from [`SweepClients(ctx, ClientSweepOptions{DryRun})`](ds:block?id=oauthprovider-sweepclients-2qm8wk5v), and from `auth oauth-client sweep [--dry-run]`: one code path for all three. Each client is judged again and deleted in a transaction of its own, under a lock on its row, through `DeleteClient`, so its codes, tokens, consents and resource links go with it; a token request that races the deletion either commits first (the client counts as used and stays) or finds no client and fails. [`OnClientSwept(fn)`](ds:block?id=oauthprovider-onclientswept-5pw2mx8k) hears each deletion once it commits, for your audit log.

A connector server would pass `MCP()`, `SweepNeverUsedClients(24*time.Hour)`, `SweepIdleClients(90*24*time.Hour)` and an `OnClientSwept` that writes the client id, name and `Rule` to its audit log, and run `auth.Sweep` hourly.

**Moving clients from an older store.** A database taken over from an older login service, or kept from a release before origins were recorded, holds AI tools' clients that read `unknown`, so the rules, the budgets and the self-registered filters pass them by. When the move knows which clients registered themselves and when each last got a token, [`AdoptClient(ctx, clientID, ClientAdoption{Origin, LastUsedAt})`](ds:block?id=oauthprovider-adoptclient-4nq7kw2v) records it, a Go method like `DeleteClient`, never a route. It writes the origin only over `unknown`; the same origin again writes nothing but a later last use (a second run of the move changes nothing), and another one is [`ErrClientOriginSet`](ds:block?id=oauthprovider-errclientoriginset-7wn3kq8d) with nothing written. The last use only moves forward, at microseconds, and a time after now is written as now. It runs in one transaction under a lock on the client's row. `ErrBadClientOrigin` for `unknown`, `""` or a value outside `ClientOriginValues`, `ErrClientNotFound` for an unknown client, `ErrForbidden` for a trusted one. [Self-registered clients › Moving clients from an older store](../integrations/self-registered-clients.md#moving-clients-from-an-older-store) has the whole list.

With a store of your own (`WithStore`), the rules and `ListClients` need it to be a `ClientUseStore` (`ClientInUse`, and every `ClientFilter` field honoured); `auth.New` refuses the rules otherwise. A store that does not know `ClientFieldLastUsedAt` keeps no last use and tokens are issued as before. `AdoptClient` needs a `ClientUseStore` whose `UpdateClient` writes `ClientFieldOrigin` (`ClientUpdate.Apply` does); one that does not know it fails only that call, with `ErrBadClientField`, writing nothing.

Check: [`TestClientUse_EveryWayInRecordsItsOrigin`](ds:block?id=testclientuse-origins-4kq8wn2v&assert=true), [`TestClientUse_LastUseIsWrittenAtMostOncePerInterval`](ds:block?id=testclientuse-lastuse-7vn3qk5w&assert=true), [`TestClientUse_ListClientsByOriginAndUse`](ds:block?id=testclientuse-list-2wk9mv4q&assert=true), [`TestClientUse_NoTokenOutlivesItsClient`](ds:block?id=testclientuse-nooutlive-5kv8wq3n&assert=true), [`TestClientSweep_NeverUsedSelfRegisteredClientsGo`](ds:block?id=testclientsweep-neverused-6mq2kw8v&assert=true), [`TestClientSweep_IdleClientsGoUnlessTheServiceWasDormant`](ds:block?id=testclientsweep-idle-9kd4wq2m&assert=true) [`TestClientSweep_RulesHoldWhateverTheStoreReturns`](ds:block?id=testclientsweep-liar-3wn7kq5d&assert=true), [`TestClientAdopt_AnOldClientJoinsTheSweep`](ds:block?id=testclientadopt-sweep-6kw3nq8v&assert=true), [`TestClientAdopt_ARecordedOriginNeverChanges`](ds:block?id=testclientadopt-origin-3vq8kw5n&assert=true), [`TestClientAdopt_LastUseNeverMovesBack`](ds:block?id=testclientadopt-lastuse-8nm2wq4k&assert=true) and [`TestClientAdopt_Refusals`](ds:block?id=testclientadopt-refusals-5wk9mv2q&assert=true).

### Budget the clients that wait for their first sign-in

Anonymous registration lets anyone add a client, and a per-address rate limit slows one caller down but lets the table grow across hours and instances. Two budgets, both off by default, count the self-registered clients nobody owns that never got a token, in the database, so they hold however many instances run:

- [`MaxUnusedRegistrations(n)`](ds:block?id=oauthprovider-maxunusedregistrations-3nv8kq2w): at most `n` such clients in all.
- [`MaxNewRegistrations(n, window)`](ds:block?id=oauthprovider-maxnewregistrations-8rk3vq5m): at most `n` self-registered clients nobody owns registered within the last `window`, used or not (a daily total with `24*time.Hour`). At the cap the window's oldest never-used client that is not in the middle of a sign-in makes room, the address's own first when `MaxUnusedRegistrationsPerSource` tags it; the registration is `ErrRegistrationLimit` when every client of the window is used or in use. A client registered before the window, or deleted since, does not count.
- [`MaxUnusedRegistrationsPerSource(n)`](ds:block?id=oauthprovider-maxunusedregistrationspersource-7kd2wm5q): at most `n` from one registering address, an IPv6 address counted by the block `auth.WithIPv6Prefix` sets for the app's `ByIP` rules, a /64 by default (the address the core resolved, so behind a proxy set `authhttp.TrustedProxies`). The address is kept only as a keyed tag (HMAC-SHA256 under a key derived from `auth.WithSecret`, which it needs), stored on the client and never returned by any answer; a secret rotation keeps counting the old tags.

At a budget the registration is not refused: the oldest never-used client makes room, deleted through `DeleteClient` and reported to `OnClientSwept` with the rule `evicted`. Under the per-source budget it is the address's own oldest; under the total budget the address's own oldest goes first, then the oldest of all, so a caller that floods mostly evicts its own clients. Only never-used self-registered clients nobody owns are counted or evicted (never yours, an owned one, or one that got a token), and one in the middle of a sign-in (an unspent code) is skipped. When nothing can go, the registration is [`ErrRegistrationLimit`](ds:block?id=oauthprovider-errregistrationlimit-6qw2nk8v), answered `temporarily_unavailable` (HTTP 429).

The count, the eviction and the insert are one transaction under a lock row every instance takes ([`auth_oauth_locks`](ds:block?id=oauthprovider-tablelock-8vq3wn5k), seeded by the migration), so parallel registrations never pass a budget on SQLite, Postgres or MySQL. The budgets need the plugin's own tables: with `WithStore`, `auth.New` refuses them. Registrations by a signed-in person or with an initial access token make owned clients and are not counted.

Check: [`TestRegistrationBudget_PerSourceEvictsTheSourcesOwnOldest`](ds:block?id=testregistrationbudget-persource-5nq8wk2v&assert=true), [`TestRegistrationBudget_TotalEvictsTheSourceFirstThenTheOldest`](ds:block?id=testregistrationbudget-total-8kw3nq5d&assert=true), [`TestRegistrationBudget_OnlyNeverUsedSelfRegisteredClientsCountOrGo`](ds:block?id=testregistrationbudget-onlyunused-3vk9wm2q&assert=true), [`TestRegistrationBudget_TheSourceIsNeverShown`](ds:block?id=testregistrationbudget-hidden-6wq2kv8n&assert=true) and [`TestRegistrationBudget_ParallelRegistrationsNeverExceedIt`](ds:block?id=testregistrationbudget-parallel-9mv4kw3x&assert=true).

## Try it

Run the example and the transcript above is what you get, one step at a time:

```sh
cd examples
export AUTH_SECRET=$(openssl rand -base64 32)
go run ./oauth-provider
```

The test plays the whole client, from registration to revocation, against an HTTPS test server:

```sh
go test ./oauth-provider/
```

```text
ok  	github.com/ubgo/auth/examples/oauth-provider	1.035s
```

## Options you may want

| Situation | Option | What it changes |
|---|---|---|
| Your own apps should never show a consent screen | `ClientSpec{SkipConsent: true}` | Authorize issues the code at once |
| Signed-in users create and manage their own clients | `OwnerClients()`, or `ClientPrivileges(fn)` | Opens the six owner routes (`create-client`, `clients`, `client`, `update-client`, `rotate-secret`, `delete-client`); closed by default |
| Third parties register themselves | `AllowDynamicRegistration()` | Opens `/oauth2/register` to signed-in users; the client gets an owner |
| MCP clients, which register with no session | `MCP()`, or `AllowUnauthenticatedRegistration()` | Anonymous registration, plus a refresh reuse window for clients that refresh concurrently |
| A relying party refreshes twice at once (several instances, serverless workers, several tabs) | `RefreshReuseInterval(10 * time.Second)` | A just-rotated refresh token works again inside the window instead of revoking the family; [the default, 0](ds:block?id=oauthprovider-refreshreuseinterval-y84nezrp), is strict rotation |
| Clients that registered themselves must reach your MCP server | `RegistrationDefaultResources(url)` | Links each new client to the resource; without it, authorize answers `invalid_target` |
| Self-registered clients nobody uses should go | `SweepNeverUsedClients(ttl)`, `SweepIdleClients(ttl)` | `auth.Sweep` deletes them with their tokens and links; off by default ([clean-up](#know-where-each-client-came-from-and-clear-out-the-ones-nobody-uses)) |
| Anonymous registration must not fill the database | `MaxUnusedRegistrations(n)`, `MaxUnusedRegistrationsPerSource(n)`, `MaxNewRegistrations(n, window)` | At a budget the oldest never-used client makes room, the address's own first; off by default ([budgets](#budget-the-clients-that-wait-for-their-first-sign-in)) |
| Any client may ask for any resource | `EnforcePerClientResources(false)` | Drops the client-resource link check |
| Only some people may reach a resource, whatever client they come through | `AccessRule(ResourceAllowList(lookup))` | Refuses a person not on the resource's list at every code, token, refresh and token check |
| Fewer database reads per token | [`CacheResources(ttl)`](ds:block?id=oauthprovider-cacheresources-8xk2wq4n) | Keeps resource policies in this process for `ttl` (0 is one minute, at most 15); this instance's own writes are seen at once, another instance's after `ttl`. Default off: every issuance reads the resource's row |
| The same, shared by every instance | [`CacheResourcesIn(kv, ttl)`](ds:block?id=oauthprovider-cacheresourcesin-4nw7qk2z) | Keeps them in any `auth.SecondaryStorage` (contrib/redis's `NewStorage`, or the one given to `auth.WithSecondaryStorage`), so a write on any instance drops the entry for all; a failing store is logged and the database is read |
| An API in another process checks tokens | `ClientSpec{IntrospectAny: true}` on its client | It may introspect tokens issued to every client |
| Short-lived tokens for offline verification | `AccessTokenTTL(d)` | Default [one hour](ds:block?id=oauthprovider-defaultaccessttl-h4k9zt3p) |
| Refresh tokens that end sooner | `RefreshTokenTTL(d)` | Default [30 days](ds:block?id=oauthprovider-defaultrefreshttl-b8x3nq6v) |
| Users must sign in again at least every so often, however active | `MaxAuthAge(d)` | A hard stop behind the sliding refresh token: no refresh token outlives the user's sign-in (`auth_time`) by more than `d`, and a refresh at or after it is `invalid_grant` and revokes the family, tokens issued before the option was set included. Default 0, off: a refresh token keeps sliding for as long as the client uses it |
| Endpoints somewhere other than `/oauth2` | `BasePath("/oidc")` | Every protocol path and discovery value |
| Extra claims in ID tokens and userinfo | `Claims(fn)` | Adds what `fn` returns for the user and scopes |
| Your app's server refreshes tokens for many users from one address | `RateLimit(oauthprovider.EndpointToken, n, time.Minute)` | The token endpoint allows 300 a minute per address by default; set about one request per active user per refresh interval ([rate limits](#rate-limits-and-a-server-that-refreshes-for-many-users)) |
| Different rate limits | `RateLimit(endpoint, limit, window)`, `NoDefaultRateLimits()`, `ClientAuthFailureLimit(n, window)` | Per-IP limits on token, authorize, introspect, revoke, register, userinfo, end-session; failed client authentications per address |
| Signing keys in a KMS or HSM | your own `oauthprovider.Signer` passed to `New` | Signs ID tokens and JWT access tokens and publishes the keys |

## Every lifetime, limit and hook

Every timing and limit the provider applies is an option, with today's value as the default. Where a value can be switched off, the table says what 0 means; where it cannot, the last table says why. [Limits and options](../reference/options.md) lists every provider option, next to the OIDC clients'.

| Option | Default | 0 means | What it bounds |
|---|---|---|---|
| `CodeTTL(d)` | [10m](ds:block?id=oauthprovider-defaultcodettl-r5m2qw8x) | refused | How long a code waits to be exchanged |
| `AccessTokenTTL(d)` | [1h](ds:block?id=oauthprovider-defaultaccessttl-h4k9zt3p) | refused | An access token's lifetime (`M2MAccessTokenTTL`, `ScopeExpirations` and a resource's own TTL can shorten it) |
| `RefreshTokenTTL(d)` | [30d](ds:block?id=oauthprovider-defaultrefreshttl-b8x3nq6v) | refused | The idle limit: each rotation starts a new one |
| `MaxAuthAge(d)` | 0 | no cap | The absolute limit: no refresh token outlives the sign-in by more than `d` |
| `IDTokenTTL(d)` | 10h | refused | An ID token's lifetime |
| `RefreshReuseInterval(d)` | [0](ds:block?id=oauthprovider-refreshreuseinterval-y84nezrp) | strict rotation | How long a just-rotated refresh token may be presented again |
| [`ConsentTTL(d)`](ds:block?id=oauthprovider-consentttl-2dhamaaw) | 0 | never expires | How long a stored consent holds before the user is asked again |
| [`ConsentEveryTime()`](ds:block?id=oauthprovider-consenteverytime-8rm3kq6v), [`ConsentEveryTimeWhen(rule)`](ds:block?id=oauthprovider-consenteverytimewhen-4tz9ph2c) | off | a stored consent is reused | Ask at every authorization, as `prompt=consent` would, for every client or those the rule names; `SkipConsent` clients are never asked; each approval is still recorded for the consent list and `revoke-consent` ([Protect MCP servers › Consent](../integrations/mcp-servers.md#consent)) |
| `EndSessionConfirmTTL(d)` | [5m](ds:block?id=oauthprovider-defaultendsessionconfirmttl-337cbwz6) | refused | How long the logout confirmation page stays valid |
| [`EndSessionHintGrace(d)`](ds:block?id=oauthprovider-endsessionhintgrace-9ut43fa7) | 0 | off | How long past its `exp` an `id_token_hint` still ends a session at end-session |
| `BackchannelLogoutTokenTTL(d)` | [2m](ds:block?id=oauthprovider-defaultbackchannellogouttokenttl-wyrq8uee) | refused | A logout token's lifetime |
| `BackchannelTimeout(d)` | [5s](ds:block?id=oauthprovider-defaultbackchanneltimeout-na9cwfke) | no bound of the plugin's own | One logout delivery; the core still ends background work after `auth.DeliveryTimeout` |
| `ClockSkew(d)` | [30s](ds:block?id=oauthprovider-defaultclockskew-hujzr276) | no skew | Clock difference on a `private_key_jwt` assertion and an end-session hint |
| `AssertionMaxLifetime(d)` | 5m | refused | How far ahead a client assertion's `exp` may be |
| `DPoPClockSkew(d)` | [5s](ds:block?id=oauthprovider-defaultdpopclockskew-rattkq5w) | no skew | How far ahead a DPoP proof's `iat` may be |
| `DPoPProofMaxAge(d)` | 300s | refused | How old a DPoP proof may be |
| `ClientJWKSCacheTTL(d)` | [5m](ds:block?id=oauthprovider-defaultclientjwkscachettl-pygnhbvn) | refused | How long a client's `jwks_uri` keys are used before a refetch |
| `ClientJWKSFetchLimits(t, n)` | [5s](ds:block?id=oauthprovider-defaultclientjwksfetchtimeout-qrmbwraj), [64 KiB](ds:block?id=oauthprovider-defaultclientjwksmaxbytes-d2q4yrh4) | refused | The default `jwks_uri` fetch |
| `CIMDFetchLimits(t, n)`, `CIMDRevalidate(d)` | [5s](ds:block?id=oauthprovider-defaultcimdfetchtimeout-nbbp2ekj), [5 KB](ds:block?id=oauthprovider-defaultcimdmaxdocumentbytes-yhuej2dr), [1h](ds:block?id=oauthprovider-defaultcimdrevalidate-h3w8kq5n) | refused | A client metadata document's fetch, size and freshness |
| `MaxRequestBytes(n)` | [64 KiB](ds:block?id=oauthprovider-defaultmaxrequestbytes-zew63u39) | refused | A protocol request's body |
| `RateLimit(endpoint, n, window)` | [per endpoint](ds:block?id=oauthprovider-defaultratelimits-q7v3mx2k) | removes that limit | Calls per client IP; see [rate limits](#rate-limits-and-a-server-that-refreshes-for-many-users) |
| `ClientAuthFailureLimit(n, window)` | [20 a minute](ds:block?id=oauthprovider-defaultclientauthfailures-r6m2kx9p) per address | refused | Failed client authentications per address before every client authentication from it is refused for the window |
| [`ClientLastUsedWriteInterval(d)`](ds:block?id=oauthprovider-clientlastusedwriteinterval-6tq3vn8w) | [5m](ds:block?id=oauthprovider-defaultclientlastusedwriteinterval-4mv9kq2t) | write on every issuance | How often a client's last use is written ([clean-up](#know-where-each-client-came-from-and-clear-out-the-ones-nobody-uses)) |
| [`SweepNeverUsedClients(ttl)`](ds:block?id=oauthprovider-sweepneverusedclients-3kx7wq5m), [`SweepIdleClients(ttl)`](ds:block?id=oauthprovider-sweepidleclients-8nv4kd2q) | 0 | off | How long a self-registered client may go unused before the sweep deletes it; at least [one hour](ds:block?id=oauthprovider-minclientsweepttl-9wd2kv6n), and the idle TTL longer than the write interval |
| [`MaxUnusedRegistrations(n)`](ds:block?id=oauthprovider-maxunusedregistrations-3nv8kq2w), [`MaxUnusedRegistrationsPerSource(n)`](ds:block?id=oauthprovider-maxunusedregistrationspersource-7kd2wm5q) | 0 | no budget; negative refused | How many self-registered clients may wait for their first token, in all and per address ([budgets](#budget-the-clients-that-wait-for-their-first-sign-in)) |
| [`MaxNewRegistrations(n, window)`](ds:block?id=oauthprovider-maxnewregistrations-8rk3vq5m) | 0 | no cap; negative refused; a positive `n` needs a positive window | How many self-registered clients may be registered within a window, used or not ([budgets](#budget-the-clients-that-wait-for-their-first-sign-in)) |

A "refused" 0 fails `auth.New` with `ErrBadTTL` or `ErrBadLimit`, naming the option, so an unset setting read as 0 never starts a provider with no limit.

### Rate limits, and a server that refreshes for many users

Every protocol endpoint has a per-address limit ([the defaults](ds:block?id=oauthprovider-defaultratelimits-q7v3mx2k)). The token endpoint's is 300 a minute, because its busiest caller is usually not a browser but your app's own server: an app that redeems each active user's refresh token about once a minute, all from one address, makes one token request per user per minute. With a lower limit (the provider shipped with 20 before) its 21st user is refused with `auth.rate_limited`, and every user after that is signed out of the app at the next refresh. Behind a proxy or load balancer the limit is per proxy unless the core is told the real client address (`authhttp.TrustedProxies`), which makes it far tighter.

Guessing a client secret is held separately: [`ClientAuthFailureLimit`](ds:block?id=oauthprovider-defaultclientauthfailures-r6m2kx9p) counts only failed client authentications ([20 a minute](ds:block?id=oauthprovider-defaultclientauthfailures-r6m2kx9p) per address, an IPv6 address by the block `auth.WithIPv6Prefix` sets, a /64 by default), and once an address uses them up, every request from it that authenticates a client (token, introspect, revoke) is refused for the rest of the window, the right secret included, so a lucky guess past the limit learns nothing. A server with the right secret never counts toward it. It needs a rate store that can read a count (`auth.RatePeeker`; every store the library ships is one): with one that cannot, the guard is off, the token endpoint keeps 20 a minute, and a warning says so at start. The guard reads the count through the request's own transaction and writes a failure once that transaction ends, so a refusal that rolls back still counts and the guard never waits for a second pool connection: on `auth.WithDBRateStore` a pool of N serves N token requests at once.

Size the token limit to your own traffic: about one request per active user per refresh interval from each app server, plus headroom. 2,000 active users refreshing once a minute from one server is `oauthprovider.RateLimit(oauthprovider.EndpointToken, 3000, time.Minute)` in `oauthprovider.New`.

`RateLimit(endpoint, n, window)` replaces one endpoint's default (`n` 0 removes it), `NoDefaultRateLimits()` drops every default so only your own `auth.WithRateRules` apply, and the rules count in the core's rate store, so several instances share one count only with a shared store (`auth.WithDBRateStore`, `auth.WithRateStore`).

The hooks, for an app that decides or watches:

| Hook | Runs | Can refuse |
|---|---|---|
| `ClientAccess(fn)` | before every code and every token for a user, refresh included | yes |
| `AccessRule(fn)` | wherever `ClientAccess` is, with the resources, scopes and stage, and at every token check (introspection, `VerifyAccessToken`) | yes |
| `TokenResponseFields(fn)` | before a token response is stored | yes, an error fails the issuance |
| `Claims(fn)`, `AccessTokenClaims(fn)`, [`ScopeClaims(map)`](ds:block?id=oauthprovider-scopeclaims-ukr5yn84) | when ID tokens, userinfo and JWT access tokens are built | no, they shape claims |
| `ValidateRedirectURI(fn)`, `ValidatePostLogoutRedirectURI(fn)` | at authorize, at end-session | yes, and may widen the exact match |
| [`OnTokenEvent(fn)`](ds:block?id=oauthprovider-ontokenevent-kzgnhsu3) | after every issuance commits and after every revocation (client request, reuse, refused binding, session end, consent withdrawn, admin) | no, it observes |
| [`BackchannelDelivery(fn)`](ds:block?id=oauthprovider-backchanneldelivery-cxz4bac5) | for each signed logout token | no, it delivers (queue, retry) |
| [`RenderPage(fn)`](ds:block?id=oauthprovider-renderpage-rmzvn2hv) | for the error, logout confirmation and logged-out pages | no, it renders |
| an `auth.OperationHook` on `EndpointToken`, `EndpointRevoke`, `EndpointEndSession` | before and after each operation, every transport | yes |

A rotated refresh token or a spent code presented again also reaches the core's security stream as `auth.SecurityTokenReplay` (alert, blocked) when the app registered a sink (`auth.WithSecuritySink`), with `client_id` and `grant_kind` in its attributes.

Kept fixed on purpose:

| Rule | Why it is not an option |
|---|---|
| PKCE uses S256 only | `plain` sends the verifier through the browser, which PKCE exists to prevent (OAuth 2.1) |
| PKCE is required for public clients, and for a refresh token unless a confidential client sends `openid` with a nonce | nothing else proves the token request comes from whoever started the flow |
| A code works once, and its reuse revokes what it issued | RFC 6749 section 4.1.2; a second use means a stolen code |
| A refresh token always rotates, and reuse outside `RefreshReuseInterval` revokes the family | OAuth 2.1 section 4.3.1; the interval is the supported relaxation |
| No "never expires" for codes, access tokens, ID tokens or refresh tokens | each needs an `exp`; `MaxAuthAge` 0 and a long `RefreshTokenTTL` cover long-lived access. A refresh token that never expires would also keep every rotated row forever, since reuse detection needs them |
| A redirect URI matches exactly (any port on a loopback IP, and on `localhost` with `LoopbackLocalhostAnyPort`) | RFC 9700 section 4.1.3; `ValidateRedirectURI` is the escape hatch |
| `client_credentials` never carries `openid`, `profile`, `email` or `offline_access` | there is no user behind the token |
| `iss`, `sub`, `aud`, `exp`, `iat`, `nonce`, `auth_time`, `azp`, `at_hash` and the other protected claims are the provider's | they make an ID token valid for this issuer and request |
| `state` at most 1024 bytes, `nonce` 512 | both are echoed into URLs or signed into tokens |
| Plugin cookie attributes (HttpOnly, Secure, SameSite) | the core owns them for every plugin; the name prefix and domain are core options |
| Signing keys and their rotation | the `Signer`'s job (the jwt plugin by default); the provider publishes whatever it lists |
| A store's single use, rotation and family revoke are one atomic method each (`RedeemCode`, `RotateRefresh`, `RevokeTokens`) | the provider never builds them from a read and a write, so no store can break them by accident; `storetest.Run` pins each with racing callers. Where the state lives is an option ([`WithStore`](#a-custom-store)) |
| The resource registry and the `private_key_jwt` and DPoP replay caches stay on `auth.WithDB` | operator configuration and short-lived replay records; the provider needs the app's database for users anyway |

## From TypeScript

The protocol side of this plugin is not called through the [typed client](../client/README.md): `/oauth2/authorize`, `/oauth2/token`, userinfo, introspection and the discovery documents are standard OAuth 2.1 and OpenID Connect endpoints that a relying party reaches with its own OAuth library, and the authorize step is a browser navigation. The client covers the pages of your app that the provider sends a browser to, and the user's own management pages: list `oauthprovider()` in `plugins`.

The consent page (Step 3). It shows the client from `publicClient`, posts the answer (the client adds the signed query the page was given as `oauth_query`, from `location.search`), and navigates to `redirect_to`:

<!-- ds:block id=tsp-oauthprovider-consent-4kq8wm2x -->
**onConsentPage** · [`clients/ts/examples/plugin-protocols.ts:16-26`](../../clients/ts/examples/plugin-protocols.ts#L16-L26)

```typescript
export async function onConsentPage(ask: (clientName: string, scope: string) => Promise<boolean>): Promise<void> {
  const query = new URLSearchParams(location.search);
  const client = await auth.oauthprovider.publicClient({ client_id: query.get("client_id") ?? "" });
  if (client.error) return; // auth.signed_out: the login page comes first
  const accept = await ask(client.data.client_name, query.get("scope") ?? "");
  // Without scope the consent grants every scope the client asked for; a
  // space-separated subset in scope narrows it. The client posts the signed
  // query back itself (oauth_query, from location.search).
  const { data } = await auth.oauthprovider.consent({ accept });
  if (data) location.assign(data.redirect_to);
}
```
<!-- /ds:block hash=11bfc0 -->

A "connected apps" page lists the user's consents and revokes one:

<!-- ds:block id=tsp-oauthprovider-consents-7wn3kx5q -->
**disconnectApp** · [`clients/ts/examples/plugin-protocols.ts:31-37`](../../clients/ts/examples/plugin-protocols.ts#L31-L37)

```typescript
export async function disconnectApp(clientName: string): Promise<boolean> {
  const { data } = await auth.oauthprovider.listConsents();
  const consent = (data?.consents ?? []).find((c) => c.client_name === clientName);
  if (!consent) return false;
  const { error } = await auth.oauthprovider.revokeConsent({ client_id: consent.client_id });
  return error === null;
}
```
<!-- /ds:block hash=5a373a -->

Registering clients from a developer page is `createClient` (a fresh session; its answer carries the `client_secret` once, and every defaulted field: the input `OauthproviderClientMetadata` needs only `redirect_uris`), with `listClients`, `getClient`, `updateClient`, `rotateSecret` and `deleteClient` beside it. The login page needs nothing from this namespace: it signs the user in with any sign-in plugin and navigates to the resume URL (Step 3).

The codes a frontend handles, explained in [What can go wrong](#what-can-go-wrong): `oauthprovider.invalid_signature` and `oauthprovider.invalid_request` on the consent post (a query that was changed, expired or is for another user: start the authorization again from the client), `oauthprovider.not_found`, `oauthprovider.invalid_client_metadata` on registration, `oauthprovider.registration_closed`, `auth.fresh_session_required` on `createClient`, `updateClient` and `rotateSecret`.

There is no runnable TypeScript example for the provider's pages; the blocks above are type-checked by `task ts:check`, and the example's consent page in Step 3 runs the same calls with `fetch`.

Pitfalls:

- **Post `oauth_query` exactly as it arrived.** It is a signed copy of the authorize parameters; reordering or re-encoding it breaks the signature.
- **Navigate to `redirect_to`, never `fetch` it.** It is the client's redirect URI with the code (or the error) and belongs to another site.
- **Field names here are the protocol's snake_case** (`client_id`, `redirect_uris`, `oauth_query`), unlike the camelCase of the other namespaces, because the Go types follow RFC 7591 and the OAuth parameters.

Every method with its route and types: [TypeScript client reference › oauthprovider](../reference/ts-client.md#oauthprovider).

## What can go wrong

| Symptom | Cause | Fix |
|---|---|---|
| `auth.New`: jwt plugin's Issuer must equal the provider's | `jwt.Issuer` differs from `oauthprovider.Issuer`, or it is unset and the BaseURL differs | Pass the same string to both |
| `auth.New`: a signer is required (`ErrNoJWT`) | No signer was passed to `New`, or the signer is a plugin (`jw`) that is missing from `WithPlugins` or listed after the provider | Pass a signer; list `jw` before `op` |
| `auth.New`: Issuer is required (`ErrNoIssuer`) | Not an absolute https URL (http only on a loopback host), or it has a query or fragment | Use the app's public origin |
| `auth.New`: no identifier can recover an account | The password plugin with `email.New(email.Login())` alone | Add `email.Recover()`, or pass `password.WithoutRecovery()` |
| Registration answers `invalid_redirect_uri` for `http://127.0.0.1:…/callback` | A loopback http URI is allowed only for `"application_type": "native"`; the default is `web` | Register the client as native, or use https; for a client that exists, patch `ApplicationType` to native together with the redirect URIs (`auth oauth-client update … --application-type native`) |
| Registration answers 403 `registration_closed` | Registration is closed, or open only to signed-in users and the caller has no session | `AllowDynamicRegistration`, or `MCP()` for anonymous clients |
| The callback gets `error=invalid_target` | The client asked for a `resource` it is not linked to, or one never declared with `ProtectedResource` | `RegistrationDefaultResources`, or link the client; declare the resource |
| Authorize answers `invalid_client` or `client_disabled` instead of redirecting (an HTML page for a browser) | The client is unknown or an admin disabled it | Check the `client_id`; enable the client |
| Authorize answers `invalid_redirect` instead of redirecting | A redirect URI that is not registered exactly (a trailing slash counts) | Register the exact URI the client sends |
| The callback gets `error=invalid_request` for `offline_access` | No PKCE challenge: a refresh token needs one unless a confidential client sends `openid` and a `nonce` | Send `code_challenge` |
| The client's callback gets `error=consent_required` | No `ConsentPage`, or `prompt=none` without a stored consent | Set `ConsentPage`, or make the client `SkipConsent` |
| Consent answers `oauthprovider.invalid_signature` | The consent page changed the query it was sent, or the answer came from another session than the one the page was shown to (another browser, a sign-in in between) | Post `location.search` back unchanged; narrow with `scope` |
| `invalid_client` at the token endpoint | Wrong secret, a disabled client, or the wrong method (Basic versus form) for the registered `token_endpoint_auth_method` | Use the registered method |
| Userinfo and the MCP server answer 401 right after a successful exchange | The client exchanged the same code twice; the second exchange revoked what the first issued | Exchange each code once |
| `invalid_grant` on a refresh | The refresh token was already used, or an earlier refresh with it was refused for another client, an expired token or a DPoP proof of another key, so the family was revoked | Start again from authorize, or allow `RefreshReuseInterval` for clients that refresh concurrently |
| `invalid_target` at the token endpoint | A different `resource` at the exchange than at authorize | Send the same value |
| A resource disabled, changed or deleted on one instance still issues tokens on another | `CacheResources` keeps the policy in each process for its TTL; only the instance that wrote drops it at once | Use `CacheResourcesIn` with a shared store, wait out the TTL, lower it, or leave the cache off |
| `oauthprovider: resource cache get` warnings in the log | The store given to `CacheResourcesIn` is failing | Fix the store; meanwhile every issuance reads the database, so nothing is refused |
| `auth.New`: the CacheResources TTL is between 0 and 15m0s (`ErrBadResourceCacheTTL`) | A negative TTL, or one above `MaxResourceCacheTTL` | Pass 0 for the default, or at most 15 minutes |
| `auth.New` or `CreateClient` fails with `oauthprovider: auth.WithSecret is required by this feature`, or `/oauth2/end-session` answers `invalid_request` and discovery has no `end_session_endpoint` | No `auth.WithSecret`: the end-session confirmation, the pre-login lookup and the post-login gate all sign | Pass a secret of at least 32 random bytes |
| `/oauth2/end-session` answers `invalid_client` | The client was not created with `EnableEndSession: true`, or the hint's client is gone | Enable it on the client |
| The post-logout redirect does not happen; a page says it was not registered | `post_logout_redirect_uri` is not one of the client's `PostLogoutRedirectURIs`, exactly | Register the exact URI |
| Your API answers 401 `invalid_token` for a token that works elsewhere | The token was issued for another `resource` (its `aud`), was opaque (no `resource` asked), or the guard's `Issuer` differs | Ask for `resource=<the API's URL>`; set `IntrospectURL` for opaque tokens |
| Authorize answers `invalid_client` for an https `client_id` | `ClientIDMetadataDocuments` is off, the document could not be fetched (not a public address, a redirect, over 5 KB, not 200 JSON), `CIMDAllow` said no, or the document sets a member only the server decides | Serve the document publicly; remove the forbidden member |
| Authorize answers 429 `temporarily_unavailable` for a metadata document | The CIMD fetch governor refused: too many fetches in flight or in the last minute | Retry; raise `CIMDPolicy` limits |
| `invalid_client` with a `private_key_jwt` assertion | The `aud` is not the endpoint or issuer URL, `exp` is more than 5 minutes ahead, the `jti` was used before, or the key's `alg` (or curve) is not the header's | Fix the assertion; mint a fresh `jti` per request |
| A refresh answers `invalid_grant` (and userinfo `invalid_token`) for a user who still exists | A session check refuses the user: an admin ban, a SCIM deactivation or the app's own `SessionChecker`; the refused refresh token's family is revoked, so it does not come back when the ban lifts | Lift the ban, then the user signs in again through the client for new tokens |

## Next

- [Protect MCP servers with oauthprovider](../integrations/mcp-servers.md) for MCP servers in their own processes: the flow, the four parties, the audience check and removing a person.
- [JWT](jwt.md) for the signing key and its rotation.
- [Device authorization](deviceauth.md) for CLIs and TVs that get these tokens without a browser on the device, with [`examples/device-oauth-tokens`](../../examples/device-oauth-tokens/).
- [Agent auth](agentauth.md) when the client is an AI agent that needs per-capability grants.
- [Errors](../concepts/errors.md) for every `oauthprovider.*` code.
- [Security](../concepts/security.md) for how the pipeline's checks apply to the provider's endpoints.
