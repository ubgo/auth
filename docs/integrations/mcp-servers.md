# Protect MCP servers with oauthprovider

You will have a login server, your app with [`plugin/oauthprovider`](../plugins/oauthprovider.md), and one or more MCP servers that run as programs of their own. A person adds one of those MCP servers to their AI tool as a connector. The tool registers itself with your login server, sends the person to sign in and approve, and gets an access token that only that one MCP server accepts. The MCP server checks every token itself, with no database and no call to the login server: the signature against the login server's published keys, the expiry, the issuer, that the audience is this server, and the scope.

Use this guide when the MCP servers live on other hosts or in other processes than the login server, which is how they are usually deployed. An MCP server inside the login server's own process is simpler, `op.RequireToken` in [oauthprovider › Step 6](../plugins/oauthprovider.md#step-6--guard-an-mcp-server).

The example this guide is built from is [`examples/mcp-remote-server`](../../examples/mcp-remote-server/): a login server and two MCP servers, docs and billing, each started as its own program. Alice may use docs; Bob may use docs and billing. Its `main_test.go` runs the three as separate HTTP servers and plays the AI tool through every step below.

## The four parties

| Party | What it is | What it holds | What it trusts |
|---|---|---|---|
| AI tool (MCP client) | The connector inside an AI tool, desktop app or agent | Its own registration (a client id, no secret), the person's tokens | The MCP server's metadata to find the login server, the login server's discovery document |
| Person | Alice or Bob at a browser | Their account and a session at the login server | The consent page, which names the client and what it asks for |
| Authorization server | Your app with `oauthprovider`: the login server | Users, clients, consents, tokens, the signing key | Nothing the client says about itself beyond what its checks allow |
| MCP server (resource server) | docs or billing, another program on its own host | The login server's address, its own URL and scopes | Only a token signed by the login server's key, issued by that login server, for its own URL, unexpired, with its scope |

The client is never trusted for who the person is (the login server decides), and the MCP server never trusts the client: it trusts the token, and only the parts the login server signed.

## The flow end to end

1. The AI tool calls the MCP server with no token. The MCP server answers 401 with `WWW-Authenticate: Bearer … resource_metadata="<its metadata URL>"` (RFC 9728 section 5.1), in the JSON-RPC envelope MCP clients read.
2. The tool reads that protected-resource metadata document from the MCP server's own host. It names the MCP server's URL (`resource`), the login server (`authorization_servers`) and the scopes.
3. The tool reads the login server's discovery document (`/.well-known/oauth-authorization-server`, RFC 8414): the authorize, token and registration endpoints, `S256` as the only PKCE method.
4. The tool registers itself. Either by dynamic client registration (RFC 7591), a `POST /oauth2/register` with no session, which gives it a client id and no secret, or by a client ID metadata document (CIMD): its `client_id` is the https URL of a JSON document it hosts, which the login server fetches.
5. The tool sends the person's browser to `/oauth2/authorize` with a PKCE challenge and `resource=<the MCP server's URL>` (RFC 8707). The person signs in on your login page; your access rule decides whether this person may reach this MCP server; your consent page asks them to approve the client.
6. The browser lands on the tool's redirect URI with a code, the tool's `state` and the issuer (`iss`, RFC 9207).
7. The tool posts the code, its PKCE verifier and the same `resource` to `/oauth2/token`. It gets a JWT access token (type `at+jwt`, RFC 9068) whose audience is that MCP server, and a refresh token when it asked for `offline_access`.
8. The tool calls the MCP server with `Authorization: Bearer <token>`. The MCP server verifies the signature with the keys from the login server's `/oauth2/jwks`, the type, the expiry, the issuer, that its own URL is in the audience, and the scope, then serves the call.

[`TestMCPRemote_ConnectorEndToEnd`](ds:block?id=testmcpremote-connectorendtoend-vfmx9yak&assert=true) runs these steps across the three programs, and [`TestMCPRemote_NoTokenNamesTheMetadata`](ds:block?id=testmcpremote-notokennamesthemetadata-3q5gy3ma&assert=true) the first two.

## Step 1 — Configure the login server

The login server is an ordinary `oauthprovider` setup, as in [oauthprovider › Step 1](../plugins/oauthprovider.md#step-1--wire-the-provider), with four MCP choices:

<!-- ds:block id=mcpremote-newprovider-9wd4kz7m -->
**app.newProvider** · [`examples/mcp-remote-server/main.go:294-305`](../../examples/mcp-remote-server/main.go#L294-L305)

```go
func (a *app) newProvider(jw *jwt.Plugin) *oauthprovider.Plugin {
	return oauthprovider.New(jw,
		oauthprovider.Issuer(baseURL),
		oauthprovider.LoginPage(loginPath),
		oauthprovider.ConsentPage(consentPath),
		oauthprovider.NoAccessPage(noAccessPath),
		oauthprovider.Scopes(append(slices.Clone(oauthprovider.DefaultScopes), scopeMCPTools)...),
		oauthprovider.RegistrationDefaultResources(docs.url, billing.url),
		oauthprovider.MCP(),
		oauthprovider.AccessRule(oauthprovider.ResourceAllowList(a.allowList)),
	)
}
```
<!-- /ds:block hash=77a503 -->

- `MCP()` opens registration to callers with no session, which is how MCP clients register, and sets a refresh reuse window of [30 seconds](ds:block?id=mcprefreshreuseinterval-qctadmdh), since a tool often refreshes from several processes at once.
- `RegistrationDefaultResources(docs, billing)` links every new client to both MCP servers. A client may only ask for a resource it is linked to; without the link authorize answers `invalid_target`.
- `AccessRule(ResourceAllowList(lookup))` decides per person and MCP server, whatever client the person comes through ([who may reach which server](#who-may-reach-which-server)).
- The MCP servers are not declared with `ProtectedResource`. That option also makes the login server's handler serve the server's metadata document from the login server's own host, which is right for an MCP server in the same process and wrong for one on another host (RFC 9728 puts the document on the resource's host, and two MCP servers that both answer at `/mcp` would share one path there). The login server knows them as resources in its registry instead, written at start-up, with their token lifetime:

<!-- ds:block id=mcpremote-migrate-4hx9mq2t -->
**app.migrate** · [`examples/mcp-remote-server/main.go:312-324`](../../examples/mcp-remote-server/main.go#L312-L324)

```go
func (a *app) migrate(ctx context.Context) error {
	if _, err := a.auth.Migrate(ctx); err != nil {
		return err
	}
	ttl := int64(mcpAccessTTL / time.Second)
	lifetime := &ttl
	var seeds []oauthprovider.ResourceSeed
	for _, s := range []mcpSite{docs, billing} {
		name := s.name
		seeds = append(seeds, oauthprovider.ResourceSeed{Identifier: s.url, ResourcePatch: oauthprovider.ResourcePatch{Name: &name, AccessTTL: &lifetime}})
	}
	return a.provider.SeedResources(ctx, oauthprovider.SeedMerge, seeds...)
}
```
<!-- /ds:block hash=cc941c -->

A resource row's `AccessTTL` replaces the provider's [one hour](ds:block?id=oauthprovider-defaultaccessttl-h4k9zt3p) for tokens issued for it; the example sets [five minutes](ds:block?id=mcpremote-mcpaccessttl-7kq2wn5d), for the reason in [removing a person](#removing-a-person). `SeedResources` with `SeedMerge` sets the named fields on every start and leaves the rest to an admin; `SeedInsertOnly` (the default) leaves an existing row alone, `SeedOverwrite` makes the configuration the only source.

The resource's identifier is the MCP server's canonical URL, exactly as the client will send it in `resource` and as the MCP server will check it as its audience: same scheme, host, port and path, no trailing slash added or dropped.

## Step 2 — Guard the MCP server

The MCP server is a separate program with no database and no provider. It knows the login server's URL, its own URL and its scope, and it fetches the login server's public keys:

<!-- ds:block id=mcpremote-mcpserver-3vn8qk2x -->
**mcpServer** · [`examples/mcp-remote-server/main.go:210-231`](../../examples/mcp-remote-server/main.go#L210-L231)

```go
func mcpServer(s mcpSite, keys func(kid string) (crypto.PublicKey, bool), now func() time.Time) (http.Handler, error) {
	meta, err := oauthprovider.ProtectedResourceMetadata(s.url, []string{baseURL}, []string{scopeMCPTools})
	if err != nil {
		return nil, err
	}
	guard := oauthprovider.ResourceGuard{
		Issuer:              baseURL,
		Audience:            s.url,
		Keys:                keys,
		Scopes:              []string{scopeMCPTools},
		ResourceMetadataURL: s.metadataURL(),
		JSONRPC:             true,
		Now:                 now,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+s.metadataPath(), func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(meta) // a client that hung up cannot be told
	})
	mux.Handle(mcpPath, guard.Middleware(tools(s)))
	return mux, nil
}
```
<!-- /ds:block hash=b65c8d -->

`main` builds it with `jwt.NewRemoteKeys(jwksURL, nil).Lookup` as the keys: the set is fetched on first use, fetched again when a token names a key id it does not know (at most once a [minute](ds:block?id=remoteminrefresh-c6vw2kzp), so forged key ids cannot make it hammer the login server) and when it is older than [a day](ds:block?id=remotemaxage-t9hr4nxb), each fetch bounded by [10 seconds](ds:block?id=defaultremotetimeout-w3jq8mdf). A key the login server rotates in is picked up at the first token that uses it.

[`ResourceGuard`](ds:block?id=resourceguard-up4s3xy5) checks, for a JWT access token:

| Check | Field | A failure is |
|---|---|---|
| The scheme is `Bearer` and a token is there | | 401 with the challenge, no `error` |
| The signature, with a key the login server publishes | `Keys` | 401 `invalid_token` |
| The type header is `at+jwt`, so an ID token or another JWT the same key signed is not taken for an access token | | 401 `invalid_token` |
| `exp` and `nbf`, with [30 seconds](ds:block?id=defaultleeway-sq3t3z4e) of clock skew | `Leeway`, `Now` | 401 `invalid_token` |
| `iss` is the login server | `Issuer` | 401 `invalid_token` |
| `aud` holds this MCP server's URL | `Audience` | 401 `invalid_token` |
| The token is not bound to a DPoP key (the guard checks no DPoP proofs) | | 401 `invalid_token` |
| Every scope in `Scopes` was granted | `Scopes`, `ScopeSatisfied` | 403 `insufficient_scope` naming the missing scopes |

Every refusal names the metadata document (`ResourceMetadataURL`) and, for a 401, the scopes to ask for (`ChallengeScopes`, by default `Scopes`); `JSONRPC` puts the body in the JSON-RPC error envelope. Behind the guard, `oauthprovider.GuardedTokenFrom(ctx)` hands the handler the subject, the client id, the scopes and every claim. A token for the docs server that also carries `openid` names the login server's userinfo endpoint as a second audience; the guard needs only its own to be there.

Check: [`TestMCPRemote_WrongIssuerIsRefused`](ds:block?id=testmcpremote-wrongissuerisrefused-f2m75unp&assert=true) signs the same token with the same key under another issuer, [`TestMCPRemote_ExpiredTokenIsRefused`](ds:block?id=testmcpremote-expiredtokenisrefused-5tkpsrqf&assert=true) moves the clock past the resource's lifetime, and [`TestMCPRemote_MissingScopeIs403`](ds:block?id=testmcpremote-missingscopeis403-yhawk8et&assert=true) presents a docs token granted without `mcp:tools`.

## Why the audience check matters

Every MCP server trusts the same key, so the signature alone says only that the login server issued the token, not for which server. Without the audience check, a token Alice's tool got for docs would also open billing; worse, any MCP server that receives tokens (one you run for a partner, one that was compromised, one that logs headers) could replay them at every other server that trusts the key. The audience is what makes a token good at one place only.

So each MCP server checks for its own URL, never a shared audience for all of them, and the login server puts in the audience exactly the resources the client asked for and the access rule allowed. Bob may use both servers, and still the token his tool got for docs is refused by billing with billing's own challenge, so his tool asks for a billing token instead:

<!-- ds:block id=testmcpremote-tokenforoneserverisrefusedatanother-9nrsw29y -->
**TestMCPRemote_TokenForOneServerIsRefusedAtAnother** · [`examples/mcp-remote-server/main_test.go:290-304`](../../examples/mcp-remote-server/main_test.go#L290-L304)

```go
func TestMCPRemote_TokenForOneServerIsRefusedAtAnother(t *testing.T) {
	a := newTestApp(t)
	bob := a.person(t, "Bob", bobEmail)
	docsTok := bob.token(docs.url, clientScope)
	if got := call(t, a.docs, docsTok.AccessToken); got.status != http.StatusOK {
		t.Fatalf("bob's docs token at docs = %+v", got)
	}
	got := call(t, a.billing, docsTok.AccessToken)
	if got.status != http.StatusUnauthorized || !strings.Contains(got.challenge, `error="invalid_token"`) || !strings.Contains(got.challenge, `resource_metadata="`+billing.metadataURL()+`"`) {
		t.Fatalf("bob's docs token at billing = %+v", got)
	}
	if got := call(t, a.billing, bob.token(billing.url, clientScope).AccessToken); got.status != http.StatusOK {
		t.Fatalf("bob's billing token at billing = %+v", got)
	}
}
```
<!-- /ds:block hash=54457e -->

The same holds at the guard level for opaque tokens, which the guard introspects: an introspected token for another audience is refused, and one that names no audience is refused unless `AllowMissingAudience` is set ([`TestOAuthProvider_ResourceGuard`](ds:block?id=testoauthprovider-resourceguard-pfa5wqu3&assert=true)). An MCP server also never forwards the token it received to another service: that service would be one more place a token for this server is accepted. When it calls another API for the person, it gets a token for that API.

## Who may reach which server

MCP clients register themselves, so every connector is a new client nobody knew before, and a rule per client (`ClientAccess`) cannot say who may use which MCP server. [`AccessRule`](../plugins/oauthprovider.md#who-may-reach-which-resource-when-clients-register-themselves) gets the whole request: the client, the person with their verified addresses, the resources the token is for, the scopes as they will be granted, and the stage. `ResourceAllowList` turns a list per resource into such a rule: every resource of the request must list one of the person's verified addresses, and a resource the lookup does not know lets nobody in.

The rule is asked at authorize, after a gate's page, at consent, before a code is stored, at the code exchange, at every refresh, for extension grants and `IssueTokens`, and whenever the provider checks an issued token (introspection, `VerifyAccessToken`). A refused person lands on `NoAccessPage` and the client gets no code; at the token endpoint the answer is `invalid_grant`, never `invalid_target`, so a refusal does not tell anyone which MCP servers exist. A request for two servers where only one is allowed is refused whole. [examples/mcp-access-rules](../../examples/mcp-access-rules) keeps the lists in a table of the app's own and records each refusal in the audit log.

## Removing a person

Taking a person off an MCP server's list has two parts: the rule stops their next code, refresh and token check at once, and `RevokeUserForResource` revokes the tokens already issued for that server at every client, with their refresh tokens, leaving their tokens for other servers alone:

<!-- ds:block id=mcpremote-removeaccess-6tm3vx8q -->
**app.removeAccess** · [`examples/mcp-remote-server/main.go:341-346`](../../examples/mcp-remote-server/main.go#L341-L346)

```go
func (a *app) removeAccess(ctx context.Context, userID, address, resource string) (int64, error) {
	a.mu.Lock()
	a.access[resource] = slices.DeleteFunc(a.access[resource], func(e string) bool { return e == address })
	a.mu.Unlock()
	return a.provider.RevokeUserForResource(ctx, oauthprovider.RevokeResourceRequest{UserID: userID, Resource: resource})
}
```
<!-- /ds:block hash=ee5cfa -->

The MCP server checks tokens by signature alone and asks the login server nothing, so neither part reaches an access token it already holds: that token keeps working until it expires. How long that is, is your choice:

| Choice | A removed person is cut off | Cost |
|---|---|---|
| The provider's `AccessTokenTTL` (default [one hour](ds:block?id=oauthprovider-defaultaccessttl-h4k9zt3p)) | Within the hour | None |
| A shorter `AccessTTL` on the resource (the example's [five minutes](ds:block?id=mcpremote-mcpaccessttl-7kq2wn5d)) | Within that lifetime | One refresh per lifetime per connector at the token endpoint ([300 a minute per address](ds:block?id=oauthprovider-defaultratelimits-q7v3mx2k) by default) |
| `ResourceGuard.Force` with `IntrospectURL` and a resource-server client created with `IntrospectAny` | At once, since every call asks the login server, which applies the rule and the revocation | One introspection per call; the MCP server needs the login server reachable and a client secret |

A per-resource lifetime is usually the right balance: refreshes are cheap, and the refresh is where the rule refuses. [`TestMCPRemote_RemovedPersonLastsAtMostTheTokenLifetime`](ds:block?id=testmcpremote-removedpersonlastsatmostthetokenlifetime-9evshxrh&assert=true) takes Bob off docs: his refresh is refused at once, his billing token keeps working, and the docs server accepts the docs token it already has until its five minutes are over, and not a moment later.

Change the rule first, then revoke: a token issued between the two would otherwise outlive the revoke. `RevokeUserForClient` ends what one person holds at one client, and `DeleteClient` removes a client with its codes, tokens and consents; an MCP server that checks signatures alone sees either only when the access token expires.

## Consent

Each connector is a new client, so each person approves it once on your consent page. The page gets a signed copy of the authorization request; with `auth.WithSecret` it is also bound to the session that saw it, so a consent URL copied out of one browser cannot be approved in another ([oauthprovider › Step 3](../plugins/oauthprovider.md#step-3--build-the-login-and-consent-pages)). The page may grant fewer scopes than asked, never more, and a denial sends the client `error=access_denied`.

The client's name is one it chose when it registered itself, with no session, so the page should show it as such ("a client that calls itself …") next to the MCP servers and scopes from the query, never as something your app vouches for. A `RegistrationPolicy` can refuse names that imitate your own apps before they are stored ([oauthprovider › Step 14](../plugins/oauthprovider.md#check-what-registers-itself-and-tell-the-server-who-it-is)).

A stored consent is reused for the same client and scopes; `ConsentTTL(d)` makes it expire `d` after the person last approved (default 0: it does not expire), and `prompt=consent` asks again. The person lists and withdraws consents at `/auth/oauthprovider/consents` and `revoke-consent`, which also revokes the tokens issued under them.

## Registration and client ID metadata documents

Registration with no session is what lets any AI tool connect, and it is also open to anyone. What the provider already holds:

- A registered client is public when it asks for `token_endpoint_auth_method: none`: no secret, and PKCE is required. A confidential one registered dynamically needs PKCE as well unless `RegistrationRequirePKCE(false)`.
- Redirect URIs are matched exactly at authorize, never by prefix. A web client needs https; a `native` one may also use http on `localhost`, `127.0.0.1` or `[::1]` (on an IP literal, any port at authorize, RFC 8252 section 7.3) or a private-use scheme.
- A registration may ask for any scope the provider supports, unless `RegistrationDefaultScopes` (what it gets when it names none) and `RegistrationAllowedScopes` (what it may ask for beyond those) narrow it; it may ask for the default resources plus `RegistrationAllowedResources`.
- `/oauth2/register` takes [5 calls a minute per address](ds:block?id=oauthprovider-defaultratelimits-q7v3mx2k) by default (`RateLimit(oauthprovider.EndpointRegister, n, window)`).
- `RegistrationPolicy(fn)` sees every dynamic registration before the provider's own rules and may refuse it or rewrite its metadata: allow only the redirect hosts of the AI tools you support, force a public client, drop a logo or home page you do not want shown.

A client ID metadata document replaces registration: the `client_id` is the https URL of a document the tool hosts. `ClientIDMetadataDocuments(CIMDProfileMCP())` accepts them and requires `client_name` and `redirect_uris` as the MCP specification does. The login server then fetches URLs a caller chooses, from public addresses only, with no redirects, within [5 seconds](ds:block?id=oauthprovider-defaultcimdfetchtimeout-nbbp2ekj) and [5 KB](ds:block?id=oauthprovider-defaultcimdmaxdocumentbytes-yhuej2dr), and fetches each again after [an hour](ds:block?id=oauthprovider-defaultcimdrevalidate-h3w8kq5n); `CIMDAllow(fn)` admits only the document hosts you trust, before any fetch ([oauthprovider › Step 10](../plugins/oauthprovider.md#step-10--let-clients-describe-themselves-cimd)).

## Every option on the way

The login server (`oauthprovider.New`):

| Option | Default | What it does here |
|---|---|---|
| `MCP()` | off | `AllowUnauthenticatedRegistration()` plus `RefreshReuseInterval(`[30 s](ds:block?id=mcprefreshreuseinterval-qctadmdh)`)`; options after it override either |
| `AllowDynamicRegistration()`, `AllowUnauthenticatedRegistration()` | off | Open `/oauth2/register` to signed-in callers, or to anyone |
| `RegistrationDefaultResources(urls...)` | none | Links every new client to these resources; without a link, authorize is `invalid_target` |
| `RegistrationAllowedResources(urls...)` | none | Extra resources a registration may ask for in `resources` |
| `EnforcePerClientResources(on)` | true | `false` lets any client ask for any resource |
| `RegistrationPolicy(fn)` | none | Checks and rewrites each dynamic registration |
| `RegistrationRequirePKCE(on)` | true | Confidential dynamically registered clients need PKCE; public ones always do |
| `RegistrationDefaultScopes`, `RegistrationAllowedScopes` | none: every scope the provider supports | What a registration gets when it names none, and may ask for beyond that |
| `AccessRule(fn)`, `ResourceAllowList(lookup)` | none | Who may reach which resource, asked at every stage |
| `ClientAccess(fn)` | none | A rule per client and person, asked before `AccessRule` |
| `NoAccessPage(url)` | none | Where a refused, signed-in person lands; without it the browser gets the error |
| `AccessTokenTTL(d)` | [1 hour](ds:block?id=oauthprovider-defaultaccessttl-h4k9zt3p) | Every access token's lifetime; a resource's `AccessTTL` is used when shorter |
| `RefreshTokenTTL(d)` | [30 days](ds:block?id=oauthprovider-defaultrefreshttl-b8x3nq6v) | The refresh token's lifetime; `MaxAuthAge(d)` caps it by the sign-in's age |
| `RefreshReuseInterval(d)` | [0](ds:block?id=oauthprovider-refreshreuseinterval-y84nezrp), strict rotation; `MCP()` sets 30 s | A just-rotated refresh token works again inside the window |
| `ConsentTTL(d)` | [0](ds:block?id=oauthprovider-consentttl-2dhamaaw), never expires | A stored consent expires `d` after the last approval |
| `AccessTokenEmail()` | off | Puts the person's verified primary address in the access token, for an MCP server that decides by address |
| `AccessTokenClaims(fn)` | none | Adds your own claims to JWT access tokens |
| `ClientIDMetadataDocuments(...)` with `CIMDProfileMCP()`, `CIMDAllow(fn)`, `CIMDRevalidate(d)` | off | Client ID metadata documents |
| `RateLimit(endpoint, n, window)` | [per endpoint and address](ds:block?id=oauthprovider-defaultratelimits-q7v3mx2k) | Per-address limits, register and token included |
| `CacheResources(ttl)` | off | Keeps resource policies in memory instead of reading them at every issuance |

A resource in the registry (`CreateResource`, `SeedResources`, `PatchResource`): `AccessTTL` and `RefreshTTL` (nil: the provider's), `AllowedScopes` (nil: any; a list keeps only those scopes in the token, so leave `openid` and `offline_access` in it when the tool needs an ID token or a refresh token), `CustomClaims`, `DPoPRequired` (see [what can go wrong](#what-can-go-wrong)), `Disabled` (no new tokens; issued ones keep working until they expire).

The MCP server ([`ResourceGuard`](ds:block?id=resourceguard-up4s3xy5)):

| Field | Default | What it does |
|---|---|---|
| `Issuer`, `Audience` | required | The login server, and this MCP server's URL |
| `Keys` | none: JWTs are not verified offline | Resolves key ids, usually `jwt.NewRemoteKeys(<issuer>/oauth2/jwks, nil).Lookup` |
| `Scopes`, `ScopeSatisfied` | none; exact match | The scopes every call needs, and a matcher for hierarchies or wildcards |
| `ResourceMetadataURL`, `JSONRPC`, `ChallengeScopes` | none; off; `Scopes` | What a refusal names and how its body looks |
| `IntrospectURL`, `ClientID`, `ClientSecret` | none: opaque tokens refused | Introspection, for opaque tokens or every token with `Force` |
| `Force` | off | Introspects JWTs too, so revocation and the access rule count at once |
| `AllowMissingAudience` | off | Accepts an introspected token that names no audience |
| `HTTPClient` | 5-second timeout, no redirects | Makes the introspection request |
| `Leeway`, `Now` | [30 seconds](ds:block?id=defaultleeway-sq3t3z4e), `time.Now` | Clock skew on `exp` and `nbf`, and the clock |

## What can go wrong

- **Every call is 401 `invalid_token` with a fresh token.** The audience does not match: the URL the client sent as `resource`, the resource's identifier at the login server and the guard's `Audience` must be the same string (`http` and `https`, a port, a trailing slash all count). Or the clocks are further apart than the leeway, or `Issuer` has a trailing slash the tokens do not.
- **The token is opaque (`uboa_…`) and the MCP server refuses it.** The client sent no `resource`, so the token was issued for no resource and has no audience. MCP clients send it; a hand-written client must, at authorize and at the token endpoint.
- **Authorize answers `invalid_target`.** The client is not linked to the resource (`RegistrationDefaultResources` or `RegistrationAllowedResources` does not name it), the resource is not in the registry, or it is disabled.
- **The tool used DPoP and the MCP server refuses its token.** The login server advertises DPoP (`dpop_signing_alg_values_supported`), and a client that sends a DPoP proof at the token endpoint gets a DPoP-bound token (`token_type` `DPoP`). `ResourceGuard` checks no proofs, so it refuses every bound token. Do not set `DPoPRequired` on a resource whose MCP server uses `ResourceGuard`.
- **No refresh token.** The client did not ask for `offline_access`, or the resource's `AllowedScopes` left it out.
- **A removed person still reaches the MCP server.** Expected, until their access token expires; see [removing a person](#removing-a-person) for the three choices.
- **The login server serves an MCP server's metadata from its own host.** That resource was declared with `ProtectedResource`; for an MCP server on another host, register it in the registry and let the MCP server serve its own document.
- **A new signing key and the MCP server refuses tokens for a minute.** The key set is fetched again at most once a minute; publish a new key before signing with it.
- **Registration is flooded.** Each anonymous registration is a row; the default limit of five a minute per address holds a single source, and a `RegistrationPolicy` can refuse what you do not expect.

## Try it

```sh
cd examples
export AUTH_SECRET=$(openssl rand -base64 32)
export JWT_SIGNING_KEY=$(openssl rand 32 | basenc --base64url | tr -d =)
go run ./mcp-remote-server           # the login server, on 8081
go run ./mcp-remote-server docs      # in a second terminal: the docs MCP server, on 8082
go run ./mcp-remote-server billing   # in a third: the billing MCP server, on 8083
```

The [example's README](../../examples/mcp-remote-server/README.md) has the requests. The tests run the three programs as separate HTTP servers:

```sh
go test ./mcp-remote-server/
```

## Next

- [oauthprovider](../plugins/oauthprovider.md): every endpoint, option and error of the provider.
- [examples/mcp-access-rules](../../examples/mcp-access-rules): the lists in a table, an operator's `allow` and `deny`, and refusals in the audit log.
- [Other services](other-services.md): services that verify your users' own session tokens, not OAuth access tokens.
