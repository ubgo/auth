# Protect MCP servers with oauthprovider

You will have a login server, your app with [`plugin/oauthprovider`](../plugins/oauthprovider.md), and one or more MCP servers that run as programs of their own. A person adds one of those MCP servers to their AI tool as a connector. The tool registers itself with your login server, sends the person to sign in and approve, and gets an access token that only that one MCP server accepts. The MCP server checks every token itself, with no database and no call to the login server: the signature against the login server's published keys, the expiry, the issuer, that the audience is this server, and the scope.

Use this guide when the MCP servers live on other hosts or in other processes than the login server, which is how they are usually deployed. An MCP server inside the login server's own process is simpler, `op.RequireToken` in [oauthprovider › Step 6](../plugins/oauthprovider.md#step-6--guard-an-mcp-server).

The example this guide is built from is [`examples/mcp-remote-server`](../../examples/mcp-remote-server/): a login server and two MCP servers, docs and billing, each started as its own program. Alice may use docs; Bob may use docs and billing. Each MCP server answers the MCP protocol with two harmless tools, so a real AI tool can add it as a connector, and runs behind any login server that issues JWT access tokens for it ([run an MCP server behind another login server](#run-an-mcp-server-behind-another-login-server)). Its `main_test.go` runs the three as separate HTTP servers and plays the AI tool through every step below.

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

The login server is an ordinary `oauthprovider` setup, as in [oauthprovider › Step 1](../plugins/oauthprovider.md#step-1--wire-the-provider), with six MCP choices:

<!-- ds:block id=mcpremote-newprovider-9wd4kz7m -->
**app.newProvider** · [`examples/mcp-remote-server/main.go:625-640`](../../examples/mcp-remote-server/main.go#L625-L640)

```go
func (a *app) newProvider(jw *jwt.Plugin, registration oauthprovider.RegistrationPolicyFunc) *oauthprovider.Plugin {
	return oauthprovider.New(jw,
		oauthprovider.Issuer(baseURL),
		oauthprovider.LoginPage(loginPath),
		oauthprovider.ConsentPage(consentPath),
		oauthprovider.NoAccessPage(noAccessPath),
		oauthprovider.Scopes(append(slices.Clone(oauthprovider.DefaultScopes), scopeMCPTools)...),
		oauthprovider.RegistrationDefaultResources(docs.url, billing.url),
		oauthprovider.MCP(),
		// Both MCP servers check tokens with ResourceGuard, which checks no
		// DPoP proofs, so the login server issues Bearer tokens only.
		oauthprovider.DisableDPoP(),
		oauthprovider.RegistrationPolicy(registration),
		oauthprovider.AccessRule(oauthprovider.ResourceAllowList(a.allowList)),
	)
}
```
<!-- /ds:block hash=cc7493 -->

- `MCP()` opens registration to callers with no session, which is how MCP clients register, and sets a refresh reuse window of [30 seconds](ds:block?id=mcprefreshreuseinterval-qctadmdh), since a tool often refreshes from several processes at once.
- `RegistrationPolicy(registration)` holds what anyone may register to what a connector needs: callbacks only on the AI tools' hosts or the person's machine, a public client, an honest name ([a ready-made policy for connectors](#a-ready-made-policy-for-connectors)).
- `RegistrationDefaultResources(docs, billing)` links every new client to both MCP servers. A client may only ask for a resource it is linked to; without the link authorize answers `invalid_target`.
- `AccessRule(ResourceAllowList(lookup))` decides per person and MCP server, whatever client the person comes through ([who may reach which server](#who-may-reach-which-server)).
- `DisableDPoP()` keeps every token a plain Bearer token: both MCP servers check tokens with `ResourceGuard`, which checks no DPoP proofs, so a DPoP-bound token would be refused there ([DPoP](#dpop-and-mcp-servers-that-check-tokens-themselves)).
- The MCP servers are not declared with `ProtectedResource`. That option also makes the login server's handler serve the server's metadata document from the login server's own host, which is right for an MCP server in the same process and wrong for one on another host (RFC 9728 puts the document on the resource's host, and two MCP servers that both answer at `/mcp` would share one path there). The login server knows them as resources in its registry instead, written at start-up, with their token lifetime:

<!-- ds:block id=mcpremote-migrate-4hx9mq2t -->
**app.migrate** · [`examples/mcp-remote-server/main.go:647-659`](../../examples/mcp-remote-server/main.go#L647-L659)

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
**mcpServer** · [`examples/mcp-remote-server/main.go:343-367`](../../examples/mcp-remote-server/main.go#L343-L367)

```go
func mcpServer(s mcpSite, keys func(kid string) (crypto.PublicKey, bool), now func() time.Time) (http.Handler, error) {
	meta, err := oauthprovider.ProtectedResourceMetadata(s.url, []string{s.issuer}, s.scopes)
	if err != nil {
		return nil, err
	}
	guard := oauthprovider.ResourceGuard{
		Issuer:              s.issuer,
		Audience:            s.url,
		Keys:                keys,
		Scopes:              s.scopes,
		ResourceMetadataURL: s.metadataURL(),
		JSONRPC:             true,
		Now:                 now,
	}
	if err := guard.Validate(); err != nil {
		return nil, err // an empty Issuer or Audience fails here, at start
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+s.metadataPath(), func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(meta) // a client that hung up cannot be told
	})
	mux.Handle(s.path(), guard.Middleware(mcpHandler(s)))
	return mux, nil
}
```
<!-- /ds:block hash=c0e359 -->

The site `s` carries the login server's issuer, the MCP server's public URL (its resource identifier, its audience and the path it serves) and the scopes, all read at start from the environment or the MCP server's flags ([run an MCP server behind another login server](#run-an-mcp-server-behind-another-login-server)). `main` builds it with `jwt.NewRemoteKeys(c.jwks, nil).Lookup` as the keys, the URL from `JWKS_URL` or `-jwks`, by default the issuer followed by `/oauth2/jwks`: the set is fetched on first use, fetched again when a token names a key id it does not know (at most once a [minute](ds:block?id=remoteminrefresh-c6vw2kzp), so forged key ids cannot make it hammer the login server) and when it is older than [a day](ds:block?id=remotemaxage-t9hr4nxb), each fetch bounded by [10 seconds](ds:block?id=defaultremotetimeout-w3jq8mdf). A key the login server rotates in is picked up at the first token that uses it.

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

Call [`guard.Validate()`](ds:block?id=resourceguard-validate-6kq2wn8v) where the guard is built and stop on its error, as the example does: it reports an empty `Issuer` or `Audience`, neither `Keys` nor `IntrospectURL`, and `Force` without `IntrospectURL`, each wrapping `oauthprovider.ErrBadResourceGuard`. A guard served without `Issuer` or `Audience` does not skip those checks: it answers every request with 500, the handler never runs, and it logs the reason once at ERROR (`Logger`, by default `slog.Default()`), since an empty value would make the verifier skip that check and accept a token for another server.

Every refusal names the metadata document (`ResourceMetadataURL`) and, for a 401, the scopes to ask for (`ChallengeScopes`, by default `Scopes`); `JSONRPC` puts the body in the JSON-RPC error envelope. Behind the guard, `oauthprovider.GuardedTokenFrom(ctx)` hands the handler the subject, the client id, the scopes and every claim. A token for the docs server that also carries `openid` names the login server's userinfo endpoint as a second audience; the guard needs only its own to be there.

### What the MCP server answers

Behind the guard, [`mcpHandler`](ds:block?id=mcphandler-brq7jd86) answers MCP over Streamable HTTP in its smallest form: each POST carries one JSON-RPC message and gets plain JSON back, never a server-sent event stream, and no session id is issued. `initialize` agrees the protocol version the client asks for (the latest it knows for another), a notification such as `notifications/initialized` is 202 with no body, then `ping`, `tools/list` and `tools/call` for two tools that read and change nothing: `whoami` answers, as JSON, who is calling from the verified token (the user id, the client id, the scopes, and the address when the login server puts `email` in the token), and `echo` answers its text. A tool's failure is a result with `isError`, which the model reads; an unknown method is a JSON-RPC error. GET and DELETE are 405, which the protocol allows for a server without a stream or sessions. The guard runs before all of it, `initialize` included: [`TestMCPRemote_MCPNeedsAToken`](ds:block?id=testmcpremote-mcpneedsatoken-n836masq&assert=true) sends each call without a token and gets the challenge, and [`TestMCPRemote_AnswersMCP`](ds:block?id=testmcpremote-answersmcp-c49aw9hz&assert=true) runs the session a client runs. A real MCP server replaces the two tools with its own, and may use an MCP library for the protocol; the guard in front stays the same.

### DPoP and MCP servers that check tokens themselves

`ResourceGuard` checks no DPoP proofs, so it refuses every DPoP-bound token. The provider supports DPoP by default and advertises it in discovery and in its protected-resource documents, and a client that sends a DPoP proof at the token endpoint gets a bound token (`token_type` `DPoP`) that such an MCP server then refuses. When your MCP servers use `ResourceGuard`, turn DPoP off on the login server with [`DisableDPoP()`](ds:block?id=oauthprovider-disabledpop-4nk8vq2x):

- discovery and the protected-resource documents leave out `dpop_signing_alg_values_supported`;
- a DPoP proof at the token endpoint and `dpop_jkt` at authorize are ignored, and a Bearer token is issued, as RFC 9449 says a server without DPoP does (the client reads `token_type`);
- a registration asking for `dpop_bound_access_tokens` is registered without it, from every path, as RFC 7591 lets a server replace a value: the answer shows the client what it got, so it can go on, where a refusal would leave it unable to connect at all;
- a resource cannot be written with `DPoPRequired` ([`ErrDPoPDisabled`](ds:block?id=oauthprovider-errdpopdisabled-6tq3wn8x)), and one stored with it before gets no tokens (`invalid_target`, with a log line), since the provider cannot give it what it requires;
- a code or refresh token already bound to a key is refused (`invalid_grant`) rather than traded for an unbound token, and its family is not revoked; the client authorizes again.

It is off by default, and `auth.New` logs a warning at every start while it is on: without DPoP a stolen token works for whoever holds it until it expires.

`DisableDPoP()` is for the whole provider. When the same login server also has its own clients that use DPoP (a mobile app whose refresh tokens are bound to its key), turn DPoP off only for the MCP servers instead: [`DisableDPoPForResources(ids...)`](ds:block?id=oauthprovider-disabledpopforresources-7mz2kq4w) names them, and [`DisableDPoPWhen(func(ctx, resource) (bool, error))`](ds:block?id=oauthprovider-disabledpopwhen-3hw9tn6c) decides per resource at request time, for MCP servers added to the registry while the app runs (at authorize and the token endpoint the rule runs in the request's transaction, so it reads the app's tables through `auth.Conn(ctx)`; an error fails the request). What happens for one token request:

| The request names | DPoP |
|---|---|
| only resources that are off | off for this request, as under `DisableDPoP()`: a proof and `dpop_jkt` ignored, Bearer issued, the client's `dpop_bound_access_tokens` not honoured, a bound code or refresh token `invalid_grant`, a `DPoPRequired` resource `invalid_target`, `IssueTokens` with a DPoP key `ErrDPoPDisabled` |
| an off resource and one where DPoP is on | on: a proof binds the token, since dropping the binding would strip the protection from the server that checks it; the off server then refuses that token, so a connector asks for its server alone |
| no resource (an opaque token for userinfo or the app's own API) | on; the rule is never asked about an empty resource |

Discovery keeps advertising DPoP (other clients use it); an off resource's own protected-resource document leaves `dpop_signing_alg_values_supported` out. Registrations keep `dpop_bound_access_tokens`, which still holds for the other resources. Writing an off resource with `DPoPRequired` is `ErrDPoPDisabled`. `auth.New` logs a warning at every start while either is set.

[`TestOAuthProvider_DisableDPoP`](ds:block?id=testoauthprovider-disabledpop-8kq3wv5n&assert=true) runs a client that sends a proof and a `dpop_jkt` and gets Bearer tokens a `ResourceGuard` server accepts; [`TestOAuthProvider_DisableDPoPOverBoundState`](ds:block?id=testoauthprovider-disabledpopoverboundstate-3vn7kq2w&assert=true) turns DPoP off over a bound refresh token, a flagged client and a resource that requires DPoP. [`TestOAuthProvider_DisableDPoPForResources`](ds:block?id=testoauthprovider-disabledpopforresources-5rk2mw8t&assert=true) keeps DPoP for the app's own API, for a token with no resource and for a request naming both, while the MCP server's tokens are Bearer, and turns a registry resource off at run time; [`TestOAuthProvider_DisableDPoPForResourcesOverBoundState`](ds:block?id=testoauthprovider-disabledpopforresourcesoverboundstate-9pd4ks2h&assert=true) shows the own API's bound refresh token still refreshing after the switch.

Check: [`TestMCPRemote_WrongIssuerIsRefused`](ds:block?id=testmcpremote-wrongissuerisrefused-f2m75unp&assert=true) signs the same token with the same key under another issuer, [`TestMCPRemote_ExpiredTokenIsRefused`](ds:block?id=testmcpremote-expiredtokenisrefused-5tkpsrqf&assert=true) moves the clock past the resource's lifetime, and [`TestMCPRemote_MissingScopeIs403`](ds:block?id=testmcpremote-missingscopeis403-yhawk8et&assert=true) presents a docs token granted without `mcp:tools`.

## Why the audience check matters

Every MCP server trusts the same key, so the signature alone says only that the login server issued the token, not for which server. Without the audience check, a token Alice's tool got for docs would also open billing; worse, any MCP server that receives tokens (one you run for a partner, one that was compromised, one that logs headers) could replay them at every other server that trusts the key. The audience is what makes a token good at one place only.

So each MCP server checks for its own URL, never a shared audience for all of them, and the login server puts in the audience exactly the resources the client asked for and the access rule allowed. Bob may use both servers, and still the token his tool got for docs is refused by billing with billing's own challenge, so his tool asks for a billing token instead:

<!-- ds:block id=testmcpremote-tokenforoneserverisrefusedatanother-9nrsw29y -->
**TestMCPRemote_TokenForOneServerIsRefusedAtAnother** · [`examples/mcp-remote-server/main_test.go:298-312`](../../examples/mcp-remote-server/main_test.go#L298-L312)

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

### The person's address in the token

An MCP server that decides by address (its own list, or a log line naming who called) reads the person's address from the token it already verifies. [`AccessTokenEmail()`](ds:block?id=oauthprovider-accesstokenemail-2hx7nm4c) puts the verified primary address (`email`, `email_verified: true`; nothing while the address is unverified) into every JWT access token and introspection answer the provider issues, including the tokens of the app's own clients for its own API. To give it to the MCP servers only, use [`AccessTokenEmailForResources(ids...)`](ds:block?id=oauthprovider-accesstokenemailforresources-6tn3vk8q) instead, or [`AccessTokenEmailWhen(func(ctx, resource) (bool, error))`](ds:block?id=oauthprovider-accesstokenemailwhen-2mc8wr5k) for MCP servers the app adds to the registry while it runs (at the token endpoint the rule runs in the request's transaction, so it reads the app's tables through `auth.Conn(ctx)`; an error fails the issuance or introspection). A token carries the address only when it names at least one resource and every one is chosen: a token for a chosen MCP server and another resource carries none, since every resource in its audience reads it, and neither does a token for no resource. Setting `AccessTokenEmail()` beside either fails `auth.New`, since it would narrow nothing. [`TestOAuthProvider_AccessTokenEmailPerResource`](ds:block?id=testoauthprovider-accesstokenemailperresource-8vh3pk2n&assert=true) checks the MCP server's token and introspection, the own API's token, a token for no resource, one for both, an unverified address, a registry resource chosen at run time and a rule that fails.

## Only the scopes each server serves

`ProtectedResource(url, scopes...)` advertises the scopes an MCP server serves in its metadata, but on its own the login server does not hold a token to them: a connector that asks for `billing:read` with `resource` set to the docs server gets a docs token carrying `billing:read`. A registry resource's `AllowedScopes` does narrow, but it narrows every scope, `openid` and `offline_access` included, so a list without `offline_access` means no refresh token; and a request for two servers keeps only what both lists name. [`ResourceScopePolicy(ResourceScopeRules{...})`](ds:block?id=resourcescopepolicy-494udx8x) makes the login server grant a token for MCP servers only the scopes they serve:

- A server serves the scopes of its registry row's `AllowedScopes` or, when the row names none or there is no row, the scopes `ProtectedResource` declared. A server with neither serves any scope, as before.
- Every scope on a token for several servers is served by every one of them that has a list, so one server's scope never rides onto another's token. [`TestOAuthProvider_ResourceScopesMultiResource`](ds:block?id=testoauthprovider-resourcescopesmultiresource-8n2sy4rf&assert=true) asks for docs and billing at once to get a scope only billing serves onto a token whose audience includes docs: refused with the option, granted without it.
- The user scopes (`openid`, `profile`, `email`, `offline_access`) are the login server's own, not a server's API: with `UserScopes` at its default, `UserScopesGranted`, they are granted beside the server's scopes whatever its list says (still only when the provider supports them and the client may ask for them), so a connector keeps its refresh token. `UserScopesListed` treats them like any other scope, as a registry row does without the option.
- A scope the login server would not grant (one it does not support, one the client did not register for, one the servers do not serve, or one in another letter case: scopes are case-sensitive) is refused with `invalid_scope` (`Unserved: ScopeRefuse`, the default, as an unknown scope always was), or left out with the rest granted (`ScopeDrop`; the token response's `scope` names what was granted).
- A token for a server with a list carries at least one scope it serves. When a request leaves none (it named none, only user scopes, or every one was dropped), `Fallback` decides: `ScopeFallbackRefuse` (the default) answers `invalid_scope`; `ScopeFallbackServed` grants every scope the servers serve that the client may ask for. The fallback is what lets a connector that sends no `scope` (an MCP client omits it when neither the server's challenge nor its metadata names one) get a working token.
- The consent page receives the scopes as they will be granted, not as requested, and its answer can only narrow them: a scope outside them is `invalid_scope`, and so is an answer that leaves no scope the server serves ([`TestOAuthProvider_ResourceScopesConsentAnswer`](ds:block?id=testoauthprovider-resourcescopesconsentanswer-g83vbgct&assert=true)).
- The code exchange and every refresh narrow the grant to what the servers serve now and never add a scope: a list widened after the grant gives the grant nothing new, a refresh asking for more is `invalid_scope`, the fallback never applies there, and a refresh left with no served scope is `invalid_scope` without spending the refresh token, so it works again once the list serves the grant ([`TestOAuthProvider_ResourceScopesNeverWiden`](ds:block?id=testoauthprovider-resourcescopesneverwiden-vedk8jwu&assert=true)).

For connectors, `ResourceScopePolicy(ResourceScopeRules{Unserved: ScopeDrop, Fallback: ScopeFallbackServed})` beside the `ProtectedResource` declarations (or the registry rows) is the usual setting. The option is off by default, so an app that does not set it sees the same grants as before ([`TestOAuthProvider_ResourceScopesDefaultUnchanged`](ds:block?id=testoauthprovider-resourcescopesdefaultunchanged-6xu9wq3d&assert=true) pins that). `ScopeDrop` with `ScopeFallbackServed` suits AI tools that ask for whatever they were configured with; `ScopeRefuse` suits clients you write yourself, where a wrong scope is a bug to see. [`TestOAuthProvider_ResourceScopesDropAndFallback`](ds:block?id=testoauthprovider-resourcescopesdropandfallback-6z49s2q6&assert=true) runs both fallbacks and keeps the fallback within the client's registered scope.

## Removing a person

Taking a person off an MCP server's list has two parts: the rule stops their next code, refresh and token check at once, and `RevokeUserForResource` revokes the tokens already issued for that server at every client, with their refresh tokens, leaving their tokens for other servers alone:

<!-- ds:block id=mcpremote-removeaccess-6tm3vx8q -->
**app.removeAccess** · [`examples/mcp-remote-server/main.go:676-681`](../../examples/mcp-remote-server/main.go#L676-L681)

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

### The revoke loop and the stale-token guard

`RevokeUserForResource` needs the operator to name the person and the server. When the lists live in the app's own tables (edited on an admin page, a ban, a whole connector turned off), the app often does not know whom a change affects. [`RevokeRefused`](ds:block?id=plugin-revokerefused-yjtjf6s4) asks the access decision again about every live token and revokes the ones it now refuses:

```go
res, err := op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{Resource: "https://docs.example.com/mcp"})
// res.Checked, res.Revoked, res.ByResource, res.ByClient, res.Grants (who lost what, per person and client)
```

- The decision is the one a refresh of the token would get: `ClientAccess`, then `AccessRule`, asked with `AccessStageTokenCheck`, the token's client, person, resources and scopes, inside the library's transaction (so a rule reads through `auth.Conn(ctx)`, as everywhere). It is asked once per client, person, resources and scopes in one call. A token that acts for no person (`client_credentials`) is never asked about.
- A refused token is revoked as `RevokeUserForResource` revokes it: the access token and its refresh token, so the connector's next refresh is `invalid_grant` and its family is over. Each revoke is a `TokenEventRevoked` (`RevokeReasonAdmin`).
- [`RevokeRefusedRequest`](ds:block?id=revokerefusedrequest-u4nzxb9q) narrows the walk by `Resource`, `ClientID` and `UserID` (all optional). The tokens are read in pages of `BatchSize` ([500](ds:block?id=defaultrevokerefusedbatch-j63zvmb8) by default), each page decided and revoked in a transaction of its own, so a large token table never holds one long transaction. On an error the call stops and the [result](ds:block?id=revokerefusedresult-udzykv39) counts the pages already committed ([`TestOAuthProvider_RevokeRefusedFaults`](ds:block?id=testoauthprovider-revokerefusedfaults-kxpucrr3&assert=true) fails every database call in turn).
- Only a definite refusal revokes: the rule returns `ErrNoAccess`, or an error wrapping it (`ResourceAllowList` and `AllowListAccess` do). A rule whose own lookup fails (a directory or database it asks is down) returns [`ErrUndecided`](ds:block?id=errundecided-oauthprovider-8wn3kq5v), or an error wrapping it: every token check and refresh refuses on it, as on any error, but `RevokeRefused` rolls the page back, revokes nothing in it (a refusal decided earlier in that page included), and returns an error wrapping `ErrUndecided` with the result counting the pages already committed. Any other error a rule returns is read the same way, so a transient failure in a revoke loop never revokes every token it was asked about; a rule used with `RevokeRefused` returns `ErrNoAccess` to refuse. A rule that keeps failing (or keeps answering `ErrUndecided`) for one token stops that page and every later one on every run, so the refusals after it wait until the rule is fixed, while token checks keep refusing that token: the error names the client and the user, so fix the rule or have it return `ErrNoAccess` for that person to let the loop past it. An app whose rule refuses with errors of its own and cannot change them yet sets [`RevokeOnRuleError()`](ds:block?id=oauthprovider-revokeonruleerror-5nw8kq3d): a plain error then revokes again, as before `ErrUndecided` existed, while `ErrUndecided` still revokes nothing ([`TestOAuthProvider_RevokeOnRuleError`](ds:block?id=testoauthprovider-revokeonruleerror-3kw9nq2v&assert=true)); a rule that passes a transient failure on as it came then revokes its batch again, so return `ErrUndecided` for those. [`TestOAuthProvider_RevokeRefusedUndecided`](ds:block?id=testoauthprovider-revokerefusedundecided-7qn2wk4d&assert=true) scripts a refusal followed by an undecided answer, in one page and across two, for `AccessRule` and `ClientAccess`.
- It needs `ClientAccess` or `AccessRule` (`ErrNoAccessDecision` without either) and, with `WithStore`, a store that has the optional [`LiveTokenLister`](ds:block?id=livetokenlister-g9wcmgas) method (`ErrLiveTokensUnsupported` otherwise; the SQL store and `storetest.NewMemoryStore` have it).

Three uses:

1. **A revoke loop.** Run it every minute (`RevokeRefusedRequest{}`, or one per MCP server). A person taken off a server's list, banned, or refused at a client loses their refresh within the minute and their access token at its expiry, without the operator naming them; with a short `AccessTTL` on the resource that is minutes. [`TestOAuthProvider_RevokeRefusedLoop`](ds:block?id=testoauthprovider-revokerefusedloop-x3naja5e&assert=true) takes Alice off docs and Bob off billing: Alice's three docs rows are revoked with one decision, Bob's docs tokens stay, and letting Alice back on docs does not bring her revoked tokens back.
2. **The stale-token guard.** A token the rule refuses is inactive at every check only while the rule refuses its person. A refresh that was decided a moment before the person was removed and stored its row after the revoke ran leaves a live token behind, and when the person is let in again (an allow list entry added back, an unblock, a connector turned on again, an unban), that token comes back to life. Call `RevokeRefused` for the person (`RevokeRefusedRequest{UserID: id}`), while the rule still refuses them, right before the change that lets them in. [`TestOAuthProvider_RevokeRefusedStaleGuard`](ds:block?id=testoauthprovider-revokerefusedstaleguard-pwxx6nqh&assert=true) reproduces the race (the operator removes Alice and runs the loop between an issuance's decision and its row): without the guard the token works again after the re-allow, with it the token and its refresh stay refused.
3. **Rules keyed by client.** An app whose rule is `ClientAccess` (a list per client) calls `RevokeRefusedRequest{ClientID: id}` after changing a client's list: `res.Grants` names each person who still held a grant there, and their tokens are revoked. [`TestOAuthProvider_RevokeRefusedClientAccess`](ds:block?id=testoauthprovider-revokerefusedclientaccess-x2qbpd5m&assert=true) takes Bob off one client and leaves his grant at another alone.

A token issued while a pass runs may be missed by that pass; the next one sees it. Codes and consents are left alone: an unredeemed code is refused at its exchange while the rule refuses its person.

## Consent

Each connector is a new client, so each person approves it once on your consent page. The page gets a signed copy of the authorization request; with `auth.WithSecret` it is also bound to the session that saw it, so a consent URL copied out of one browser cannot be approved in another ([oauthprovider › Step 3](../plugins/oauthprovider.md#step-3--build-the-login-and-consent-pages)). The page may grant fewer scopes than asked, never more, and a denial sends the client `error=access_denied`.

The client's name is one it chose when it registered itself, with no session, so the page should show it as such ("a client that calls itself …") next to the MCP servers and scopes from the query, never as something your app vouches for. A `RegistrationPolicy` can refuse names that imitate your own apps before they are stored ([oauthprovider › Step 14](../plugins/oauthprovider.md#check-what-registers-itself-and-tell-the-server-who-it-is)).

A stored consent is reused for the same client and scopes; `ConsentTTL(d)` makes it expire `d` after the person last approved (default 0: it does not expire), and `prompt=consent` asks again. The person lists and withdraws consents at `/auth/oauthprovider/consents` and `revoke-consent`, which also revokes the tokens issued under them.

To ask every time a connector authorizes, whatever was approved before, set [`ConsentEveryTime()`](ds:block?id=oauthprovider-consenteverytime-8rm3kq6v), or [`ConsentEveryTimeWhen(func(ctx, client, resources) (bool, error))`](ds:block?id=oauthprovider-consenteverytimewhen-4tz9ph2c) to ask every time only for the MCP servers (or the self-registered clients) it names while your own clients keep their remembered consent. It acts as `prompt=consent` on every such request: no ConsentPage or `prompt=none` answers `consent_required`. A `SkipConsent` client is still never asked (the rule is not even called for it): that flag is your decision for one first-party client. Each approval is still recorded, so the person's consent list shows the connector and `revoke-consent` ends its tokens; `ConsentTTL` no longer matters for those requests. A rule that fails fails the authorization rather than skipping the page ([`TestOAuthProvider_ConsentEveryTime`](ds:block?id=testoauthprovider-consenteverytime-6nb2wq8x&assert=true), [`TestOAuthProvider_ConsentEveryTimeWhen`](ds:block?id=testoauthprovider-consenteverytimewhen-2vr7kd4m&assert=true)).

## Registration and client ID metadata documents

Registration with no session is what lets any AI tool connect, and it is also open to anyone. What the provider already holds:

- A registered client is public when it asks for `token_endpoint_auth_method: none`: no secret, and PKCE is required. A confidential one registered dynamically needs PKCE as well unless `RegistrationRequirePKCE(false)`.
- Redirect URIs are matched exactly at authorize, never by prefix. A web client needs https; a `native` one may also use http on `localhost`, `127.0.0.1` or `[::1]` (on an IP literal, any port at authorize, RFC 8252 section 7.3) or a private-use scheme. A desktop MCP client often declares `http://localhost/callback` with no port and then listens on a port the system picks; that matches only with [`LoopbackLocalhostAnyPort()`](ds:block?id=oauthprovider-loopbacklocalhostanyport-6dk2wn9r), which treats the host name `localhost` (spelled so) as the IP literals are: any port, the same path and query, never another host, and the code exchange still names the URI authorize used. It is off by default because RFC 8252 section 8.3 prefers the IP literal (the device resolves `localhost`, and another program may listen on another port); a client registered on `localhost` at a fixed port already relies on that resolution, and PKCE keeps a code caught by another program useless ([`TestOAuthProvider_LoopbackLocalhostAnyPort`](ds:block?id=testoauthprovider-loopbacklocalhostanyport-8wq4nd3k&assert=true)).
- A registration may ask for any scope the provider supports, unless `RegistrationDefaultScopes` (what it gets when it names none) and `RegistrationAllowedScopes` (what it may ask for beyond those) narrow it; it may ask for the default resources plus `RegistrationAllowedResources`.
- `/oauth2/register` takes [5 calls a minute per address](ds:block?id=oauthprovider-defaultratelimits-q7v3mx2k) by default (`RateLimit(oauthprovider.EndpointRegister, n, window)`).
- `RegistrationPolicy(fn)` sees every dynamic registration before the provider's own rules and may refuse it or rewrite its metadata: allow only the redirect hosts of the AI tools you support, force a public client, drop a logo or home page you do not want shown. [`ConnectorRegistrationPolicy`](#a-ready-made-policy-for-connectors) builds one for connectors.

### A ready-made policy for connectors

`oauthprovider.ConnectorRegistrationPolicy(cfg)` builds that policy from a [`ConnectorRegistration`](ds:block?id=connectorregistration-ueutcydt): the AI tools' callbacks, whether connectors on the person's own machine are welcome, the names they may not take and the scopes they may ask for. The example's rules:

<!-- ds:block id=mcpremote-connectorrules-8mx3qv5k -->
**connectorRules** · [`examples/mcp-remote-server/main.go:605-614`](../../examples/mcp-remote-server/main.go#L605-L614)

```go
var connectorRules = oauthprovider.ConnectorRegistration{
	RedirectHosts: []string{toolHost},
	AllowLoopback: true,
	ReservedNames: []string{appName},
	// Look-alike spellings of the reserved name, and names mixing Latin
	// with Cyrillic, Greek or Armenian letters, are refused too.
	FoldConfusables:    true,
	RefuseMixedScripts: true,
	Scopes:             append(slices.Clone(oauthprovider.DefaultScopes), scopeMCPTools),
}
```
<!-- /ds:block hash=913b4a -->

Build it once at start and pass it to `RegistrationPolicy`, as `newProvider` above does. A configuration that allows no redirect at all, or an entry its field does not take (a host with a scheme or a path, an uppercase or trailing-dot host, an http URI on a public host), is [`ErrBadConnectorRegistration`](ds:block?id=errbadconnectorregistration-bttzgvm9) at construction, so a setting typed wrong stops the start instead of opening registration to every callback.

| Field | Default | What it does |
|---|---|---|
| `RedirectURIs` | none | Exact redirect URIs a connector may register (a web tool's one callback) |
| `RedirectHosts` | none | https hosts on which any callback is accepted: `tool.example`, or `tool.example:8443` for another port; the host is compared without case and with its port as written, so `tool.example.evil.test`, `tool.example:443`, `tool.example.`, a user-information prefix and an http downgrade are all refused |
| `AllowLoopback` | off | http callbacks on `127.0.0.1`, `[::1]` and `localhost` at any port (RFC 8252), for desktop tools; such a client is registered as native, which the provider's redirect rules need |
| `NameMaxRunes` | [40](ds:block?id=oauthprovider-defaultconnectornamerunes-4wq8zn2v) | The longest name kept, after cleaning; at most the provider's own 100 |
| `AllowEmptyName` | off | A name empty after cleaning is refused unless this is set |
| `ReservedNames` | none | A name whose letters and digits, lowercased, contain those of a reserved name is refused: "Acme", "ACME connector" and "a.c.m.e" all match `Acme`. A reserved name of fewer than [3](ds:block?id=oauthprovider-mincontainedreserved-5jw2qk7d) letters and digits ("AI") refuses only a name that is exactly it, so "Mail tool" is not refused for containing "ai" |
| `ReservedNamesFunc` | none | `func(ctx) ([]string, error)`, asked at every registration, for names that change while the app runs (your own clients' names, the connectors an admin added, a brand changed in settings); compared exactly as `ReservedNames`. It runs in the registration's transaction, so read through `auth.Conn(ctx)` or the library's Go API with `ctx`; an error refuses the registration as a server error |
| `FoldConfusables` | off | Compares by skeleton: fullwidth and mathematical letters and digits as ASCII, Cyrillic, Greek and Armenian look-alikes as the Latin letters they pass for, Latin letters without diacritics, 1/i/l as one letter and 0/o as one. "Ａｃｍｅ" (fullwidth) and "Асме" (all Cyrillic) match `Acme`, and "W1dgets" matches `Widgets`. Letter pairs that pass for one letter ("rn" for "m") are not folded |
| `RefuseMixedScripts` | off | Refuses a name whose letters mix Latin, Cyrillic, Greek or Armenian ("Аcme" with a Cyrillic А), whatever the reserved names; other scripts, digits and symbols do not count |
| `NameAllowed` | none | Your own check of the cleaned name, run last (a rule the options above do not cover) |
| `KeepDisplayURIs` | off | Keeps `client_uri`, `logo_uri`, `tos_uri` and `policy_uri` |
| `Scopes` | no cap | A registration naming no scope gets these; one naming some keeps those among them; one with none of them is `invalid_scope` |
| `Then` | none | Your own policy, run last on what these rules left |

Every registration it lets through has only allowed callbacks (any URI with a fragment, user information, a backslash, white space, a control or a non-ASCII character is refused with `invalid_redirect_uri`), is a public client (`token_endpoint_auth_method` `none` whatever it asked, so no secret and PKCE required) with the provider's default grants and response type, has its name trimmed, stripped of control, bidirectional, zero-width and private-use characters, its spaces collapsed and capped, and checked against the name rules above, and carries none of `contacts`, `jwks`, `jwks_uri`, the post-logout and back-channel logout URIs, `software_statement`, `dpop_bound_access_tokens` or members the provider does not define. A refused registration stores nothing. [`TestConnectorRegistration_RedirectURIs`](ds:block?id=testconnectorregistration-redirecturis-3kx8wq5n&assert=true), [`TestConnectorRegistration_Names`](ds:block?id=testconnectorregistration-names-8vt4kq2m&assert=true), [`TestConnectorRegistration_ReservedNamesFunc`](ds:block?id=testconnectorregistration-reservednamesfunc-4hq8mv2t&assert=true), [`TestConnectorRegistration_ShortReservedNames`](ds:block?id=testconnectorregistration-shortreservednames-7wn3kx5p&assert=true), [`TestConnectorRegistration_FoldConfusables`](ds:block?id=testconnectorregistration-foldconfusables-2kp7wd9m&assert=true), [`TestConnectorRegistration_RefuseMixedScripts`](ds:block?id=testconnectorregistration-refusemixedscripts-9sx4ph6b&assert=true), [`TestOAuthProvider_ConnectorRegistrationRunTimeNames`](ds:block?id=testoauthprovider-connectorregistrationruntimenames-3fw8kd2q&assert=true), [`TestConnectorRegistration_ForcesAPublicClientAndStripsFields`](ds:block?id=testconnectorregistration-forcespublicclientandstripsfields-2wm9kx4t&assert=true) and [`TestOAuthProvider_ConnectorRegistration`](ds:block?id=testoauthprovider-connectorregistration-5vk2qm8w&assert=true) pin each rule.

A client ID metadata document replaces registration: the `client_id` is the https URL of a document the tool hosts. `ClientIDMetadataDocuments(CIMDProfileMCP())` accepts them and requires `client_name` and `redirect_uris` as the MCP specification does. The login server then fetches URLs a caller chooses, from public addresses only, with no redirects, within [5 seconds](ds:block?id=oauthprovider-defaultcimdfetchtimeout-nbbp2ekj) and [5 KB](ds:block?id=oauthprovider-defaultcimdmaxdocumentbytes-yhuej2dr), and fetches each again after [an hour](ds:block?id=oauthprovider-defaultcimdrevalidate-h3w8kq5n); `CIMDAllow(fn)` admits only the document hosts you trust, before any fetch ([oauthprovider › Step 10](../plugins/oauthprovider.md#step-10--let-clients-describe-themselves-cimd)). [`CIMDAllowOrigins("https://tool.example")`](ds:block?id=cimdalloworigins-kzr7zcr3) is that gate for a list of origins: a `client_id` is admitted only when its scheme is https, it has no user information, and its host, with the port as written, is a listed one; it is checked at every use, a stored document included, so an origin taken off the list stops at once, and it applies on top of `CIMDAllow` ([`TestCIMDAllowOrigins`](ds:block?id=testcimdalloworigins-8qn5wk3z&assert=true)). The connector policy above does not run for documents (they have `CIMDPolicy`): a document may not use a shared secret by the CIMD rules, and what you vouch for is the origin that hosts it.

### Budgets, last use and clean-up of the connectors that register themselves

Every person who adds a connector registers a new client, and many are never used again: a tool that registered and never signed anyone in, a wiped laptop, a removed connector. Four more options, off by default, keep that table bounded on a connector server: `MaxUnusedRegistrationsPerSource(n)` and `MaxUnusedRegistrations(n)` cap the self-registered clients nobody owns that never got a token, per registering address and in all, the oldest making room for a new one; every client records its origin (`registration`, `cimd`, `operator`, …) and its last token, which `ListClients` and `auth oauth-client list --origin registration --never-used` read; and `SweepNeverUsedClients(ttl)` and `SweepIdleClients(ttl)` delete the ones nobody uses from `auth.Sweep`, with `OnClientSwept` for your audit log. Connectors that registered on an older server, before origins were recorded, read `unknown` and are left alone until `AdoptClient` records their origin ([moving clients from an older store](self-registered-clients.md#moving-clients-from-an-older-store)). [Self-registered clients](self-registered-clients.md) is the step-by-step guide, built on [examples/connector-registrations](../../examples/connector-registrations/).

## Every option on the way

The login server (`oauthprovider.New`):

| Option | Default | What it does here |
|---|---|---|
| `MCP()` | off | `AllowUnauthenticatedRegistration()` plus `RefreshReuseInterval(`[30 s](ds:block?id=mcprefreshreuseinterval-qctadmdh)`)`; options after it override either |
| `LoopbackLocalhostAnyPort()` | off: any port on `127.0.0.1` and `[::1]` only | A registered `http://localhost/callback` also matches `http://localhost:<any port>/callback`, for desktop MCP clients that declare no port ([registration](#registration-and-client-id-metadata-documents)) |
| `AllowDynamicRegistration()`, `AllowUnauthenticatedRegistration()` | off | Open `/oauth2/register` to signed-in callers, or to anyone |
| `RegistrationPolicy(fn)`, `ConnectorRegistrationPolicy(cfg)` | none | What a registration may ask for ([a ready-made policy for connectors](#a-ready-made-policy-for-connectors)) |
| `MaxNewRegistrations(n, window)` | 0: no cap | How many self-registered clients may be registered within a window (a daily total), used or not; the window's oldest never-used one makes room ([budgets](#budgets-last-use-and-clean-up-of-the-connectors-that-register-themselves)) |
| `MaxUnusedRegistrationsPerSource(n)`, `MaxUnusedRegistrations(n)` | 0: no budget | How many never-used self-registered clients may wait, per address and in all ([budgets](#budgets-last-use-and-clean-up-of-the-connectors-that-register-themselves)) |
| `SweepNeverUsedClients(ttl)`, `SweepIdleClients(ttl)`, `OnClientSwept(fn)` | off | `auth.Sweep` deletes self-registered clients nobody uses, and tells you each one |
| `RegistrationDefaultResources(urls...)` | none | Links every new client to these resources; without a link, authorize is `invalid_target` |
| `RegistrationAllowedResources(urls...)` | none | Extra resources a registration may ask for in `resources` |
| `EnforcePerClientResources(on)` | true | `false` lets any client ask for any resource |
| `RegistrationPolicy(fn)` | none | Checks and rewrites each dynamic registration |
| `ConnectorRegistrationPolicy(cfg)` | none | Builds that policy for connectors ([above](#a-ready-made-policy-for-connectors)) |
| `RegistrationRequirePKCE(on)` | true | Confidential dynamically registered clients need PKCE; public ones always do |
| `RegistrationDefaultScopes`, `RegistrationAllowedScopes` | none: every scope the provider supports | What a registration gets when it names none, and may ask for beyond that |
| `AccessRule(fn)`, `ResourceAllowList(lookup)` | none | Who may reach which resource, asked at every stage |
| `ResourceScopePolicy(rules)` | off: declared scopes advertised only | A token for MCP servers gets only the scopes they serve; what happens to user scopes, to a scope they do not serve, and to a request left with none ([only the scopes each server serves](#only-the-scopes-each-server-serves)) |
| `ClientAccess(fn)` | none | A rule per client and person, asked before `AccessRule` |
| `NoAccessPage(url)` | none | Where a refused, signed-in person lands; without it the browser gets the error |
| `AccessTokenTTL(d)` | [1 hour](ds:block?id=oauthprovider-defaultaccessttl-h4k9zt3p) | Every access token's lifetime; a resource's `AccessTTL` is used when shorter |
| `RefreshTokenTTL(d)` | [30 days](ds:block?id=oauthprovider-defaultrefreshttl-b8x3nq6v) | The refresh token's lifetime; `MaxAuthAge(d)` caps it by the sign-in's age |
| `RefreshReuseInterval(d)` | [0](ds:block?id=oauthprovider-refreshreuseinterval-y84nezrp), strict rotation; `MCP()` sets 30 s | A just-rotated refresh token works again inside the window |
| `DisableDPoP()` | off: DPoP supported | The provider does not support DPoP, so every token is a Bearer token a `ResourceGuard` server accepts ([DPoP](#dpop-and-mcp-servers-that-check-tokens-themselves)) |
| `DisableDPoPForResources(ids...)`, `DisableDPoPWhen(rule)` | none: DPoP on for every resource | DPoP off only for token requests whose resources are all named, so the app's own clients keep it ([DPoP](#dpop-and-mcp-servers-that-check-tokens-themselves)) |
| `ConsentTTL(d)` | [0](ds:block?id=oauthprovider-consentttl-2dhamaaw), never expires | A stored consent expires `d` after the last approval |
| `AccessTokenEmail()` | off | Puts the person's verified primary address in every access token, for an MCP server that decides by address |
| `AccessTokenEmailForResources(ids...)`, `AccessTokenEmailWhen(rule)` | none | The address only in tokens whose resources are all chosen, so the app's own clients' tokens stay as they were ([the person's address](#the-persons-address-in-the-token)) |
| `ConsentEveryTime()`, `ConsentEveryTimeWhen(rule)` | off: a stored consent is reused | Ask at every authorization (all clients, or those the rule names) except `SkipConsent` clients; approvals are still recorded ([consent](#consent)) |
| `AccessTokenEmail()` | off | Puts the person's verified primary address in the access token, for an MCP server that decides by address |
| `AccessTokenClaims(fn)` | none | Adds your own claims to JWT access tokens |
| `ClientIDMetadataDocuments(...)` with `CIMDProfileMCP()`, `CIMDAllow(fn)`, `CIMDAllowOrigins(origins...)`, `CIMDRevalidate(d)` | off | Client ID metadata documents |
| `RateLimit(endpoint, n, window)` | [per endpoint and address](ds:block?id=oauthprovider-defaultratelimits-q7v3mx2k) | Per-address limits, register and token included |
| `CacheResources(ttl)` | off | Keeps resource policies in memory instead of reading them at every issuance |

A resource in the registry (`CreateResource`, `SeedResources`, `PatchResource`): `AccessTTL` and `RefreshTTL` (nil: the provider's), `AllowedScopes` (nil: any; a list keeps only those scopes in the token, so leave `openid` and `offline_access` in it when the tool needs an ID token or a refresh token, unless `ResourceScopePolicy` grants user scopes beside the list), `CustomClaims`, `DPoPRequired` (refused under `DisableDPoP` and for a resource DPoP is off for; see [DPoP](#dpop-and-mcp-servers-that-check-tokens-themselves)), `Disabled` (no new tokens; issued ones keep working until they expire).

The MCP server ([`ResourceGuard`](ds:block?id=resourceguard-up4s3xy5)):

| Field | Default | What it does |
|---|---|---|
| `Issuer`, `Audience` | required: without either every request is 500 and the reason is logged once; `Validate` reports it at start | The login server, and this MCP server's URL |
| `Keys` | none: JWTs are not verified offline | Resolves key ids, usually `jwt.NewRemoteKeys(<issuer>/oauth2/jwks, nil).Lookup` |
| `Scopes`, `ScopeSatisfied` | none; exact match | The scopes every call needs, and a matcher for hierarchies or wildcards |
| `ResourceMetadataURL`, `JSONRPC`, `ChallengeScopes` | none; off; `Scopes` | What a refusal names and how its body looks |
| `IntrospectURL`, `ClientID`, `ClientSecret` | none: opaque tokens refused | Introspection, for opaque tokens or every token with `Force` |
| `Force` | off | Introspects JWTs too, so revocation and the access rule count at once |
| `AllowMissingAudience` | off | Accepts an introspected token that names no audience |
| `HTTPClient` | 5-second timeout, no redirects | Makes the introspection request |
| `Leeway`, `Now` | [30 seconds](ds:block?id=defaultleeway-sq3t3z4e), `time.Now` | Clock skew on `exp` and `nbf`, and the clock |
| `Logger` | `slog.Default()` | Hears once why a guard without `Issuer` or `Audience` refuses every request |

## What can go wrong

- **Every call is 500 and the log says `ResourceGuard refuses every request`.** The guard's `Issuer` or `Audience` is empty. Set both; `guard.Validate()` at start catches it before the server serves.
- **Every call is 401 `invalid_token` with a fresh token.** The audience does not match: the URL the client sent as `resource`, the resource's identifier at the login server and the guard's `Audience` must be the same string (`http` and `https`, a port, a trailing slash all count). Or the clocks are further apart than the leeway, or `Issuer` has a trailing slash the tokens do not.
- **The token is opaque (`uboa_…`) and the MCP server refuses it.** The client sent no `resource`, so the token was issued for no resource and has no audience. MCP clients send it; a hand-written client must, at authorize and at the token endpoint.
- **Authorize answers `invalid_target`.** The client is not linked to the resource (`RegistrationDefaultResources` or `RegistrationAllowedResources` does not name it), the resource is not in the registry, or it is disabled.
- **The tool used DPoP and the MCP server refuses its token.** The login server advertises DPoP (`dpop_signing_alg_values_supported`), and a client that sends a DPoP proof at the token endpoint gets a DPoP-bound token (`token_type` `DPoP`). `ResourceGuard` checks no proofs, so it refuses every bound token. Set `DisableDPoP()` on the login server, or `DisableDPoPForResources` for the MCP servers only when its own clients use DPoP ([DPoP](#dpop-and-mcp-servers-that-check-tokens-themselves)), and do not set `DPoPRequired` on a resource whose MCP server uses `ResourceGuard`.
- **No refresh token.** The client did not ask for `offline_access`, or the resource's `AllowedScopes` left it out (under `ResourceScopePolicy` only with `UserScopesListed`).
- **Authorize answers `invalid_scope` for a scope the provider supports.** Under `ResourceScopePolicy` with `ScopeRefuse`, the MCP server does not serve it, or the request named no scope it serves; `ScopeDrop` and `ScopeFallbackServed` grant what it does serve instead.
- **A removed person still reaches the MCP server.** Expected, until their access token expires; see [removing a person](#removing-a-person) for the three choices.
- **The login server serves an MCP server's metadata from its own host.** That resource was declared with `ProtectedResource`; for an MCP server on another host, register it in the registry and let the MCP server serve its own document.
- **A new signing key and the MCP server refuses tokens for a minute.** The key set is fetched again at most once a minute; publish a new key before signing with it.
- **A desktop connector is refused with `invalid_redirect_uri`.** It registered a loopback callback without `application_type: native`, and the provider takes loopback http from native clients only. `ConnectorRegistration.AllowLoopback` registers such a client as native.
- **Registration is flooded.** Each anonymous registration is a row; the default limit of five a minute per address holds a single source, a `RegistrationPolicy` can refuse what you do not expect, and the registration budgets bound how many never-used clients may wait across hours and instances ([Self-registered clients](self-registered-clients.md)).
- **A desktop MCP client gets "invalid redirect" although its callback is registered.** It declared `http://localhost/callback` (no port) and came back on `http://localhost:<port>/callback`. Only `127.0.0.1` and `[::1]` match on any port by default; set `LoopbackLocalhostAnyPort()` on the login server ([registration](#registration-and-client-id-metadata-documents)).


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

## Run an MCP server behind another login server

The example's MCP server is not tied to its login server. [`loadConfig`](ds:block?id=loadconfig-9zjzm27j) reads where everything is from the environment, and an MCP server's flags win over it:

| Variable | Flag | What it is | Default |
|---|---|---|---|
| `ISSUER` | `-issuer` | The login server's issuer, exactly as its tokens name it | `http://localhost:$PORT` |
| `DOCS_URL`, `BILLING_URL` | `-url` | The MCP server's public URL: the `resource` a client asks a token for, the audience the guard checks, and the path the server serves; its metadata is served at the well-known prefix before that path | `http://localhost:$DOCS_PORT/mcp`, `http://localhost:$BILLING_PORT/mcp` |
| `LISTEN` | `-listen` | Where the program listens | `localhost:$PORT`, `$DOCS_PORT` or `$BILLING_PORT` |
| `JWKS_URL` | `-jwks` | Where the login server publishes its keys | `$ISSUER/oauth2/jwks` |
| `SCOPES` | `-scopes` | The scopes every call needs, space-separated | `mcp:tools` |

A URL that is not absolute http or https, one with a query, fragment or user, an MCP URL without a path, and an empty scope list stop the program at start; with no scope the server would accept any token issued for it. [`TestMCPRemote_ConfigFromTheEnvironment`](ds:block?id=testmcpremote-configfromtheenvironment-ym34bb4p&assert=true) checks the defaults, the environment, the flags and each refusal.

To protect a tool server with another app's login server:

```sh
go run ./mcp-remote-server docs -issuer https://login.example.com -url https://docs.example.com/mcp -listen 127.0.0.1:8082
```

1. Put it behind your https proxy at `docs.example.com`. It serves `/mcp` and `/.well-known/oauth-protected-resource/mcp`, and its 401 challenge names `https://docs.example.com/.well-known/oauth-protected-resource/mcp`, which names `https://login.example.com`.
2. On the login server, make `https://docs.example.com/mcp` a resource a connector may ask for (with `oauthprovider`: a registry resource linked to new clients, as in [Step 1](#step-1--configure-the-login-server)), grant `mcp:tools` for it, issue Bearer tokens for it (the guard checks no DPoP proofs), and let the AI tool register itself with its callback host (`MCP()` and the [connector policy](#a-ready-made-policy-for-connectors), or [client ID metadata documents](#registration-and-client-id-metadata-documents)).
3. In the AI tool, add a custom connector with the URL `https://docs.example.com/mcp` (in Claude: Settings, Connectors, Add custom connector). The tool reads the metadata, registers itself, sends you to sign in and approve, and lists `whoami` and `echo`; `whoami` shows the user id and client id the login server issued the token to.

Any authorization server works that issues JWT access tokens with the `at+jwt` type (RFC 9068), puts the MCP server's URL in their audience from the `resource` parameter (RFC 8707), and publishes its signing keys as a JWK set. [`TestMCPRemote_ServesBehindAnotherIssuer`](ds:block?id=testmcpremote-servesbehindanotherissuer-3qqfekb2&assert=true) configures an MCP server this way, with a path of its own, and checks its metadata, its challenge, a token from that issuer, and the refusal of one from the example's own login server or for another URL.

## Next

- [oauthprovider](../plugins/oauthprovider.md): every endpoint, option and error of the provider.
- [examples/mcp-access-rules](../../examples/mcp-access-rules): the lists in a table, an operator's `allow` and `deny`, and refusals in the audit log.
- [Self-registered clients](self-registered-clients.md): the registration policy, budgets, last use and the sweep, step by step.
- [Other services](other-services.md): services that verify your users' own session tokens, not OAuth access tokens.
