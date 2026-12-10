# github.com/ubgo/auth/plugin/oauthprovider

Makes the app an OAuth 2.1 authorization server and OpenID Connect provider. Other applications send their users here to sign in, and they get back an authorization code, then access and refresh tokens and an ID token. It is opt-in, and it is its own module.

## Install

```sh
go get github.com/ubgo/auth/plugin/oauthprovider
```

It depends on the core module and sqlb only. ID tokens are signed by the core module's `plugin/jwt`, whose keys are published at `<issuer>/oauth2/jwks`.

## Wire it

```go
jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer("https://auth.example.com"))
op := oauthprovider.New(jw,
	oauthprovider.Issuer("https://auth.example.com"),
	oauthprovider.LoginPage("/login"),
	oauthprovider.ConsentPage("/consent"),
)
a, err := auth.New(auth.WithDB(db, sqlb.PostgresDialect{}), auth.WithBaseURL("https://auth.example.com"),
	auth.WithPlugins(email.New(email.Login(), email.Recover(), email.WithMailer(m)), password.New(), jw, op))

mux.Handle("/auth/", authhttp.Handler(a, authhttp.Prefix("/auth"))) // consent, client registry, consents
mux.Handle("/.well-known/", op.Handler())                           // discovery
mux.Handle("/oauth2/", op.Handler())                                // authorize, token, userinfo, ...
```

List `jw` before `op`. The jwt plugin's `Issuer` must be the provider's `Issuer`; `auth.New` signs a probe token and refuses a mismatch (`ErrIssuerMatch`).

`New` takes a `Signer`: `Sign(ctx, jwt.SignRequest) (jwt.TokenResult, error)` and `PublicKeys() jwt.JWKS`. `*jwt.Plugin` satisfies it and is the default; a KMS, an HSM or a key service the app already runs can stand in. A signer that is a plugin is required by name (`Requires`) and must be listed before the provider; one that is not a plugin needs no registration, so the jwt plugin's token route is not mounted. The issuer probe runs for every signer. A custom signer keeps the jwt plugin's contract: `iss` is the issuer, the claims are `sub`, `aud`, `iat`, `exp` plus the request's, `typ` is the request's `Type` (`JWT` when empty), the header's `kid` names a key `PublicKeys` lists, and the first listed key's `alg` is the ID tokens' (it decides the `at_hash` hash). Register clients from Go with `op.CreateClient`, or let users register their own (see below).

## Endpoints

`Handler` serves the protocol endpoints at their paths under the issuer, in the wire format the RFCs fix. Each one is a self-served operation (`auth.OpInfo.SelfServed`), so it runs the full pipeline, with rate limits, hooks and tracing. No other transport mounts it.

| Path | Method | What |
|---|---|---|
| `/.well-known/openid-configuration` | GET | OpenID Connect Discovery; 404 when `openid` is not a supported scope |
| `/.well-known/oauth-authorization-server` | GET | RFC 8414 metadata |
| `/oauth2/authorize` | GET, POST | Authorization endpoint: `response_type=code` only, PKCE S256 |
| `/oauth2/token` | POST (form) | `authorization_code`, `refresh_token`, `client_credentials` |
| `/oauth2/userinfo` | GET, POST | OIDC UserInfo; token in `Authorization: Bearer` or the form, never both |
| `/oauth2/introspect` | POST (form) | RFC 7662; a confidential client sees its own tokens, a client made with `IntrospectAny` sees every client's |
| `/oauth2/revoke` | POST (form) | RFC 7009; a refresh token revokes its whole family |
| `/oauth2/end-session` | GET, POST | OpenID Connect RP-initiated logout: a valid `id_token_hint` for the browser's user ends the session at once; otherwise a browser gets a confirmation page (a signed state cookie, 5 minutes) and anything else `invalid_request`. The client needs `EnableEndSession`, which needs `auth.WithSecret` (`ErrNoSecret` from `auth.New` for a trusted client, from `CreateClient` and `UpdateClient` otherwise; without a secret discovery does not advertise the endpoint). A `post_logout_redirect_uri` is followed only when registered exactly; otherwise the success page says it was not registered |
| `/oauth2/end-session/confirm` | POST (form) | The confirmation page's form (`action=confirm`); the signed state is the only context it accepts, and it ends only the session the state was made for |
| `/oauth2/register` | POST (JSON) | RFC 7591 dynamic registration, closed unless `AllowDynamicRegistration`. Only `redirect_uris` is required; the answer always carries `client_name`, `grant_types`, `response_types`, `token_endpoint_auth_method` and `scope` as registered (the input is `ClientMetadata`, the answer's `Client` embeds `RegisteredMetadata`, the same fields with those always present) |
| `/oauth2/jwks` | GET | The jwt plugin's public keys |

These operations are served by every transport under `/oauthprovider`:

| Route | Requires | What |
|---|---|---|
| `POST /oauthprovider/consent` | signed in | The consent page's answer: `{oauth_query, accept, scope}` returns `{redirect_to}` |
| `GET /oauthprovider/public-client?client_id=` | signed in | What a consent page shows: name, URIs, contacts |
| `POST /oauthprovider/create-client` | fresh sign-in | A client the user owns; its secret is shown once. This and the five rows below are closed (404 `oauthprovider.owner_clients_off`) unless `OwnerClients()` or `ClientPrivileges(fn)` is given |
| `GET /oauthprovider/clients`, `GET /oauthprovider/client?client_id=` | signed in | The user's clients; another user's client is `client_not_found` |
| `POST /oauthprovider/update-client` | fresh sign-in | Replace metadata; the authentication method cannot change |
| `POST /oauthprovider/rotate-secret` | fresh sign-in | New secret; the old one stops at once (the operator's rotation of any client is `RotateClientSecret`, from Go) |
| `POST /oauthprovider/delete-client` | signed in | Deletes the client with its codes, tokens and consents |
| `GET /oauthprovider/get-consent?id=`, `POST /oauthprovider/update-consent` | signed in | One consent; replace its scopes (only scopes the client may request) |
| `GET /oauthprovider/consents`, `POST /oauthprovider/revoke-consent` | signed in | The user's consents; withdrawing one revokes that client's tokens for the user |

Go callers use `Authorize`, `Consent`, `Token`, `UserInfo`, `Introspect`, `Revoke`, `Register`, `CreateOwnedClient`, `Clients`, `OwnedClient`, `UpdateOwnedClient`, `RotateSecret`, `DeleteOwnedClient`, `PublicClientInfo`, `Consents`, `ConsentByID`, `UpdateConsent`, `RevokeConsent` and `EndSession`. Trusted code also has `CreateClient(ClientSpec)` and `UpdateClient`, which can set `SkipConsent`, `OptionalPKCE`, `IntrospectAny`, `EnableEndSession` and `OwnerID`, plus `SetClientDisabled`, `DeleteClient`, `Client`, `VerifyAccessToken` and `Metadata`.

## The browser flow

1. A signed-out browser at `/oauth2/authorize` goes to `LoginPage`, with the authorize parameters appended. After sign-in, the page sends it to `op.ResumeURL(query)`.
2. A signed-in user who has not consented to this client and these scopes goes to `ConsentPage`, also with the parameters. The page shows `PublicClientInfo` and posts `{oauth_query: <its query string>, accept: true|false}` to the consent operation. The query is validated again in full, so nothing the page sends is trusted. Without a `ConsentPage` the answer is `consent_required`. A client made with `SkipConsent` never asks.
3. The browser then goes to the client's redirect URI with `code`, `state` and `iss` (RFC 9207), or with `error` and `state`.

`prompt=none` never shows a page: it answers `login_required` or `consent_required`. `prompt=login` and `prompt=select_account` send even a signed-in user to the login page. The prompt is dropped from those parameters, so the page cannot loop. `prompt=consent` forces the consent page. `max_age` sends a user whose session is older to the login page, and `login_hint` is passed to it. `prompt=create` goes to `SignupPage`. A fetch caller (`Sec-Fetch-Mode: cors` or `Accept: application/json`) gets redirects as `{"redirect": true, "url": ...}`. `request` and `request_uri` are refused (`request_not_supported`, `request_uri_not_supported`). ID tokens carry `at_hash`: SHA-512 for EdDSA keys, SHA-256 otherwise.

## Security rules

Each rule has a test in `integration/r33_test.go` that was broken once to prove it fails:

- A redirect URI matches a registered one as an exact string. An unknown client or unregistered URI is answered to the user, never redirected (`invalid_redirect_target`), so the endpoint is not an open redirector. Registration takes only https, loopback http and reverse-domain private-use schemes, with no fragment and no credentials.
- PKCE with S256 is mandatory for public clients and the default for confidential ones; `plain` is refused. A code issued without a challenge refuses a verifier.
- A code is single use, expires after 10 minutes, and is bound to its client, its redirect URI and its verifier. Reusing it revokes every token issued from it. A failed exchange spends it too: after a wrong verifier, redirect URI or client, or a client that fails to authenticate, the right request gets `invalid_grant`.
- A refresh token rotates on every use. Presenting a spent one revokes its whole family. So does a refused refresh for another client, with an expired token, for a user that is gone, with a DPoP proof of another key, or from a client that fails to authenticate. A refused scope or resource, or a DPoP proof to redo, leaves the token.
- A client secret is compared in constant time against its SHA-256, and a client must authenticate with its registered method. `client_credentials` is refused to public clients and never grants `openid`, `profile`, `email` or `offline_access`.
- Client secrets, codes, and access and refresh tokens are stored only as SHA-256 hashes. Their prefixes (`ubos_`, `uboc_`, `uboa_`, `ubor_`) let secret scanners recognize a leak.
- The token, revocation, introspection and userinfo endpoints ignore the browser's cookie, so they are open to CORS without carrying a session.

## Options

Every option with its default and what 0 means, where 0 is refused, and what is fixed and why, side by side with the OIDC clients': [Limits and options](../../docs/reference/options.md).

| Option | Default | What |
|---|---|---|
| `Issuer(url)` | required | The `iss` and the base of every URL; https, or http on loopback |
| `LoginPage(url)` | required | Same-site path or a URL on a trusted origin |
| `ConsentPage(url)` | none | Without it, clients that need consent get `consent_required` |
| `BasePath(path)` | [`/oauth2`](ds:block?id=oauthprovider-defaultbasepath-p2v6mz9c) | Where the protocol endpoints live under the issuer |
| `Scopes(...)` | [`openid profile email offline_access`](ds:block?id=oauthprovider-defaultscopes-k3n8vq2m) | Supported scopes; without `openid` it is a plain OAuth 2.1 server |
| `GrantTypes(...)` | [all three](ds:block?id=oauthprovider-defaultgranttypes-w7p2xk4n) | `refresh_token` needs `authorization_code` |
| `CodeTTL`, `AccessTokenTTL`, `RefreshTokenTTL`, `IDTokenTTL` | [10m](ds:block?id=oauthprovider-defaultcodettl-r5m2qw8x), [1h](ds:block?id=oauthprovider-defaultaccessttl-h4k9zt3p), [30d](ds:block?id=oauthprovider-defaultrefreshttl-b8x3nq6v), 10h | Lifetimes |
| `M2MAccessTokenTTL(d)` | the access TTL | Lifetime of `client_credentials` access tokens |
| `ScopeExpirations(map)` | none | Shorter access-token lifetimes per scope; a token gets the earliest |
| `CacheResources(ttl)`, `CacheResourcesIn(kv, ttl)` | off | Keeps resource policies for `ttl` ([1m](ds:block?id=oauthprovider-resourcecache-ttl-5vq8mz2k) for 0, at most 15m), in this process or in any `auth.SecondaryStorage`; see Resources below |
| `SignupPage(url)` | none | Where `prompt=create` goes; the login page without it |
| `ClientAccess(fn)` | everyone | Who may use each client; see [Per-client access](#per-client-access) |
| `AccessRule(fn)` | off | Who may get a token for which resources, scopes and client, asked with the whole request; see [Access per person and resource](#access-per-person-and-resource) |
| `NoAccessPage(url)` | none | Where a user `ClientAccess` refuses is sent, with the signed query; without it the refusal is a 403 (`oauthprovider.no_access`) |
| `ValidateRedirectURI(fn)` | exact match | Replaces the redirect decision (gets the URI, the registered ones and the exact-match result); relaxes RFC 9700, so accept only hosts you control |
| `LoopbackLocalhostAnyPort()` | off | A registered `http://localhost/…` redirect URI also matches on any port at authorize, as `127.0.0.1` and `[::1]` do (RFC 8252 section 7.3); same path and query, `localhost` spelled exactly so, never another host. Off because RFC 8252 section 8.3 prefers the IP literal; PKCE keeps a code caught by another local program useless |
| `AccessTokenClaims(fn)` | none | Extra claims in JWT access tokens; provider claims cannot be replaced |
| `AccessTokenEmail()` | off | The user's primary address as `email` with `email_verified: true` in JWT access tokens and introspection, only while that address is verified; for a resource server that decides by address |
| `AccessTokenEmailForResources(ids...)`, `AccessTokenEmailWhen(rule)` | none | The same, only in tokens whose resources (at least one) are all chosen; at the token endpoint the rule runs in the request's transaction (read through `auth.Conn(ctx)`) and its error fails the issuance; refused beside `AccessTokenEmail()` |
| `RegistrationPolicy(fn)` | none | Runs on each dynamic registration that was let in (`c.User` nil when anonymous), before the provider's own registration rules: refuse with an `*auth.Error` or rewrite the `*ClientMetadata`; the result is still checked, cannot carry a `client_credentials` ceiling, and the hook does not run for `CreateClient` or CIMD clients |
| `RegistrationPolicy(policy)` with `ConnectorRegistrationPolicy(ConnectorRegistration{…})` | none | A ready-made policy for MCP connectors: callbacks only on `RedirectHosts`, exact `RedirectURIs` or (with `AllowLoopback`) loopback; a public client with PKCE; the name cleaned, capped at `DefaultConnectorNameRunes` (40) and checked against `ReservedNames`, `ReservedNamesFunc` (read at every registration), `NameAllowed`, and with `FoldConfusables` by skeleton (fullwidth, Cyrillic/Greek/Armenian look-alikes, diacritics, 1/i/l, 0/o) and `RefuseMixedScripts` (Latin mixed with Cyrillic, Greek or Armenian refused); a reserved name under 3 letters and digits refuses only an exact match; display URLs (unless `KeepDisplayURIs`), contacts, keys, logout URIs, `software_statement`, `dpop_bound_access_tokens` and unknown members dropped; `Scopes` caps the scopes; `Then` runs last. A configuration allowing no callback is `ErrBadConnectorRegistration` |
| `AdvertisedScopes(...)`, `AdvertisedClaims(...)` | every scope, the built-in claims | What discovery lists |
| `GenerateClientID(fn)`, `GenerateClientSecret(fn)` | random | At least 22 characters; a client id may never be an https URL |
| `PairwiseSecret(s)` | none | Pairwise subjects for clients registered with `subject_type: pairwise` (at least 32 characters) |
| `Claims(fn)` | none | Extra ID token and userinfo claims; it cannot override `iss`, `sub`, `aud`, `exp`, `iat`, `nonce`, `auth_time` or `azp` |
| `AllowDynamicRegistration()` | off | RFC 7591 registration for signed-in users |
| `AllowUnauthenticatedRegistration()` | off | Registration with no session, as MCP clients expect; such a client has no owner |
| `RefreshReuseInterval(d)` | 0 | A just-rotated refresh token works again within `d` (a new pair each time, or the first answer with `RefreshReplay`); after `d`, reuse revokes the family. With 0 the second of two concurrent refreshes signs the user out, so a relying party on several instances, serverless workers or several browser tabs needs a few seconds here |
| `MaxAuthAge(d)` | 0 (no cap) | The hard stop behind the sliding refresh token: no refresh token outlives the user's sign-in (`auth_time`) by more than `d`; a refresh at or after it is `invalid_grant` and revokes the family. A daily user still signs in again at least every `d` |
| `AssertionMaxLifetime(d)` | 5m | The longest a `private_key_jwt` assertion may live |
| `ConsentTTL(d)` | 0 (never) | A stored consent is asked again `d` after the user last approved it; an approval after expiry replaces the old grant. Tokens already issued stay |
| `ConsentEveryTime()`, `ConsentEveryTimeWhen(rule)` | off | Ask at every authorization whatever is stored, as `prompt=consent` would (every client, or those `rule(ctx, client, resources)` names; its error fails the authorization). `SkipConsent` clients are never asked. Approvals are still recorded, so the consent list and `revoke-consent` keep working |
| `EndSessionConfirmTTL(d)` | [5m](ds:block?id=oauthprovider-defaultendsessionconfirmttl-337cbwz6) | How long the logout confirmation page stays valid; at least a second |
| `EndSessionHintGrace(d)` | 0 (off) | An `id_token_hint` at end-session is accepted up to `d` past its `exp` (signature, issuer and audience still checked) |
| `ValidatePostLogoutRedirectURI(fn)` | exact match | Replaces the post-logout redirect decision, like `ValidateRedirectURI`; an accepted URI must still be absolute with no fragment |
| `BackchannelLogoutTokenTTL(d)` | [2m](ds:block?id=oauthprovider-defaultbackchannellogouttokenttl-wyrq8uee) | Logout token lifetime; at least a second |
| `BackchannelTimeout(d)` | [5s](ds:block?id=oauthprovider-defaultbackchanneltimeout-na9cwfke) | Bound on one logout delivery, custom HTTP client included; 0 sets none of the plugin's own (the core still ends background work after `auth.DeliveryTimeout`) |
| `BackchannelDelivery(fn)` | one POST, no retry | Takes over each signed logout token (queue, retry, outbox); `PostBackchannelLogout` is the default, callable from `fn` |
| `BackchannelHTTPClient(c)` | public addresses only, no proxy from the environment, no redirects | Delivers logout tokens through your own client (tests, an egress proxy); it then owns the address check |
| `AllowPrivateBackchannel()` | off: delivery and registration refuse loopback, private and http addresses | Back-channel logout may reach the provider's own network, and registration accepts http on loopback; for local development and clients on that network. Off by default since v0.1.17, because whoever registers a client chooses the address every sign-out POSTs to (blind SSRF) |
| `ClockSkew(d)` | [30s](ds:block?id=oauthprovider-defaultclockskew-hujzr276) | Clock difference allowed on a `private_key_jwt` assertion's and an end-session hint's `exp`/`nbf`; 0 allows none |
| `DPoPClockSkew(d)` | [5s](ds:block?id=oauthprovider-defaultdpopclockskew-rattkq5w) | How far ahead a DPoP proof's `iat` may be; 0 allows none |
| `ScopeClaims(map)` | OpenID Connect Core 5.4 | Which scope releases which built-in claim (`name`, `given_name`, `family_name`, `picture`, `email`, `email_verified`) |
| `RenderPage(fn)` | minimal English HTML | Renders the error, logout confirmation and logged-out pages (`PageData`) |
| `MaxRequestBytes(n)` | [64 KiB](ds:block?id=oauthprovider-defaultmaxrequestbytes-zew63u39) | Largest protocol request body (form, registration); must be positive |
| `OnTokenEvent(fn)` | none | Observes every issuance and revocation (`TokenEvent`, with `RevokeReason`); never carries a token, cannot refuse |
| `ClientJWKSCacheTTL(d)` | [5m](ds:block?id=oauthprovider-defaultclientjwkscachettl-pygnhbvn) | How long a client's `jwks_uri` key set is used before it is fetched again |
| `ClientJWKSFetchLimits(timeout, n)` | [5s](ds:block?id=oauthprovider-defaultclientjwksfetchtimeout-qrmbwraj), [64 KiB](ds:block?id=oauthprovider-defaultclientjwksmaxbytes-d2q4yrh4) | The default `jwks_uri` fetcher's timeout and size cap; both positive |
| `CIMDFetchLimits(timeout, n)` (a `CIMDOption`) | [5s](ds:block?id=oauthprovider-defaultcimdfetchtimeout-nbbp2ekj), [5 KB](ds:block?id=oauthprovider-defaultcimdmaxdocumentbytes-yhuej2dr) | The default metadata-document fetcher's timeout, and the document size cap for every fetcher; both positive |
| `AllowSignerRoutes()` | off: `auth.New` answers `ErrSignerServesTokens` when the jwt plugin passed to `New` serves its token routes | Lets that jwt plugin keep `POST /jwt/token` and its template route, so any signed-in user mints a JWT under the ID-token key. Build the signer with `jwt.SignOnly()` instead |
| `OwnerClients()`, `ClientPrivileges(fn)` | closed: the six owner routes answer 404 `oauthprovider.owner_clients_off` | Opens `create-client`, `clients`, `client`, `update-client`, `rotate-secret` and `delete-client` to signed-in users for the clients they own, as before v0.1.17; `ClientPrivileges` decides each action. See [Managing clients](#managing-clients) |
| `RateLimit(endpoint, n, window)`, `NoDefaultRateLimits()` | [per endpoint](ds:block?id=oauthprovider-defaultratelimits-q7v3mx2k) | Per-IP limits per endpoint; `n` 0 removes one. The token endpoint's 300 a minute fits an app server that refreshes many users from one address; raise it to about one request per active user per refresh interval ([guide](../../docs/plugins/oauthprovider.md#rate-limits-and-a-server-that-refreshes-for-many-users)) |
| `ClientAuthFailureLimit(n, window)` | [20 a minute](ds:block?id=oauthprovider-defaultclientauthfailures-r6m2kx9p) per address | Failed client authentications per address (IPv6 per `auth.WithIPv6Prefix` block, a /64 by default) before every client authentication from it (token, introspect, revoke) is refused for the window, the right secret included; must be positive |
| `ClientLastUsedWriteInterval(d)` | [5m](ds:block?id=oauthprovider-defaultclientlastusedwriteinterval-4mv9kq2t) | How often a client's last use is written; 0 writes on every issuance |
| `SweepNeverUsedClients(ttl)`, `SweepIdleClients(ttl)`, `OnClientSwept(fn)` | off | The clean-up of self-registered clients nobody uses ([Managing clients](#managing-clients)) |
| `MaxNewRegistrations(n, window)` | off | How many self-registered clients nobody owns may be registered within a window (a daily total), used or not, counted in the database; at the cap the window's oldest never-used one is evicted ([Managing clients](#managing-clients)) |
| `MaxUnusedRegistrations(n)`, `MaxUnusedRegistrationsPerSource(n)` | off | How many self-registered clients may wait for their first token, in all and per address, counted in the database; at a budget the oldest never-used one is evicted, the address's own first ([Managing clients](#managing-clients)) |
| `ClientIDMetadataDocuments(...)` | off | CIMD: https client ids are fetched metadata documents |
| `ProtectedResource(url, scopes...)` | none | A resource server (an MCP server) whose RFC 9728 metadata `Handler` serves at `/.well-known/oauth-protected-resource{path}` |
| `MCP()` | off | `AllowUnauthenticatedRegistration` and a 30-second `RefreshReuseInterval` (`MCPRefreshReuseInterval`); later options override either |
| `RegistrationDefaultScopes(...)`, `RegistrationAllowedScopes(...)` | every scope | A registration naming no scope gets the defaults; one naming a scope outside defaults and allowed is `invalid_scope` |
| `ResourceScopePolicy(rules)` | off: declared scopes advertised only, a row's list narrows every scope | A token for resources gets only the scopes they serve; `UserScopes`, `Unserved`, `Fallback` as in [the resource registry](#the-resource-registry); an unknown value is `ErrBadResourceScopes` at `auth.New` |
| `RegistrationSecretExpiresAt(t)` | never | A fixed end for dynamically registered secrets; with `RegistrationSecretExpiration` the earlier wins. An instant not after now on the app's clock (`auth.WithClock`) fails `auth.New` with `ErrBadTTL` |
| `ClientJWKSFetch(fn)` | public addresses only | Replaces the `jwks_uri` fetcher (tests, an egress proxy) |
| `DPoPSigningAlgorithms(...)` | `EdDSA ES256 ES512 PS256 RS256` | The DPoP proof algorithms accepted and advertised |
| `DisableDPoP()` | off: DPoP supported | The provider does not support DPoP: nothing advertised, a proof or `dpop_jkt` ignored and Bearer issued, `dpop_bound_access_tokens` registered as false; see [DPoP](#dpop) |
| `DisableDPoPForResources(ids...)`, `DisableDPoPWhen(rule)` | none: DPoP on for every resource | DPoP off only for token requests whose resources are all named; the app's own clients keep it; see [DPoP](#dpop) |
| `HashStoredSecrets(fn)` | SHA-256 | The stored form of client secrets, codes, access and refresh tokens (`SecretKind` says which): deterministic, 32 bytes, refused at `auth.New` otherwise |
| [`WithStore(s)`](ds:block?id=oauthprovider-withstore-3nd8kv5q) | the tables below, on `auth.WithDB` | Where clients, codes, tokens and consents live. A store keeps the atomic steps its contract names (single-use codes, rotation, family revoke counted once); `storetest.Run` checks every one, races included, and `storetest.NewMemoryStore` is the reference for tests. See [a custom store](../../docs/plugins/oauthprovider.md#a-custom-store) |
| `GenerateAccessToken(fn)`, `GenerateRefreshToken(fn)` | 256 random bits | The random part of opaque access and refresh tokens; at least 22 characters |
| `UserInfoInsufficientScope()` | off | Userinfo for a token without `openid` answers RFC 6750's 403 `insufficient_scope` instead of 400 `invalid_scope` |
| `SelectAccountFallsBackToLogin()` | off | `prompt=select_account` with no `SelectAccount` page goes to the login page instead of answering `unsupported_prompt_select_account` |
| `RevokeAccessTokenOnly()` | off, warns at start | Revoking an access token leaves its refresh token working. Risk: a leaked grant survives revoking its access token |
| `RefuseJWTRevocation()` | off, warns at start | A live JWT access token's revocation answers `unsupported_token_type`. Risk: the token stays usable everywhere until it expires |
| `EncryptClientSecrets(enc)` | off, warns at start | Encrypted client secrets: a recoverable copy beside the hash, read with `RevealClientSecret`. Risk: the key plus the database yields every secret |
| `RefreshReplay(enc)` | off, warns at start | Replays the first response to a refresh token reused inside `RefreshReuseInterval` (required). Risk: issued tokens are stored recoverable for the window |

## Per-client access

`ClientAccess(fn)` decides which signed-in users may use which client: an identity provider for a company's internal apps lets everyone in the company into one app and only a few people into another. `fn` gets the client as `Client` returns it (with its `ReferenceID`, owner and redirect addresses, so a list can be keyed on the tenant the client belongs to) and an `AccessUser` (the stored user and their verified email addresses; an unverified address is never there) and refuses with any error: return `ErrNoAccess` (or wrap it) for a refusal and `ErrUndecided` (or wrap it) when its own lookup failed, which every check also refuses but `RevokeRefused` never revokes on. It is asked at authorize, on continue and consent, when a code is issued, and at every token grant for a user (the code exchange, a refresh, an extension grant), so withdrawing access stops the next refresh, not only the next sign-in. A refused user gets no code and no token: authorize, continue and consent send the browser to `NoAccessPage` (or answer `ErrNoAccess`, 403), `prompt=none` answers `access_denied` at the client, and the token endpoint answers `invalid_grant`.

`AllowList{Domains, Emails}` is a plain list for one client: any verified address at exactly one of `Domains` (not a subdomain) or one of `Emails`, both without regard to case. `AllowListAccess(lookup)` turns a lookup of each client's list into a `ClientAccessFunc`; a client the lookup does not know lets nobody in. The lookup runs on every decision, so a list the app reloads applies at once. The values are plain Go, loaded from whatever the app keeps its configuration in:

```go
oauthprovider.ClientAccess(oauthprovider.AllowListAccess(func(_ context.Context, c oauthprovider.Client) (oauthprovider.AllowList, bool) {
	l, ok := lists.Load()[c.Name]
	return l, ok
}))
```

An app that signs users in only through `plugin/oauth` still registers `plugin/email`, with `email.NoMail()` (no mailer, no mail routes), or no address is stored and the lists see none. [examples/sso-server](../../examples/sso-server) wires the whole setup, and the [SSO login server guide](../../docs/integrations/sso-server.md) builds it step by step.

## Access per person and resource

`ClientAccess` sees the client and the person only. That cannot express "Alice may use the docs MCP server, only Bob may use billing" when the clients register themselves (dynamic client registration, as MCP clients do): each person's client is new, so a rule keyed by client either refuses everyone or lets every self-registered client in for everyone, and `RegistrationAllowedResources` limits which resources a client may ask for, not which person may reach them.

`AccessRule(fn)` is the rule that sees the whole request. `fn` gets an `AccessRequest`: the `Client` (as `Client` returns it), the `User` (an `AccessUser`, verified addresses only), the `Resources` the token is for (RFC 8707, resolved from the registry, so a rule reads a resource's own fields, its `Metadata` among them, without a second lookup), the `Scopes` as they will be granted, and the `Stage` where it is asked (`AccessStages`: authorize, continue, consent, code issue, code exchange, refresh, extension grant, `IssueTokens`, and the token check). It refuses with any error. It is off by default, so nothing changes for an app that does not set it.

- It is asked at every place `ClientAccess` is, with the resources that request resolves to: at the code exchange and a refresh, the ones the request narrowed to. A person removed from a resource gets no next refresh. It is never asked for `client_credentials`, which acts for nobody.
- With `ClientAccess` also set, both must allow; `ClientAccess` is asked first.
- Any error refuses. Return `ErrNoAccess` (or wrap it) for a refusal and `ErrUndecided` (or wrap it) when the rule's own lookup failed: both refuse at every check, but only `ErrNoAccess` lets `RevokeRefused` revoke.
- A request for several resources that the rule allows for some and not all is refused whole, never narrowed in silence.
- A request that names no resource gets no default: `Resources` is empty, the access token is opaque with no audience, and every `RequireToken` route that names its `Resource` refuses it.
- A refusal answers like `ClientAccess`'s: the `NoAccessPage` or `ErrNoAccess` (403) at authorize, continue and consent (`access_denied` for `prompt=none`), `invalid_grant` at the token endpoint. Never `invalid_target`, which would tell a person which resources exist.
- Tokens already issued: introspection, `VerifyAccessToken` (and so `RequireToken` and userinfo) ask the rule again (`AccessStageTokenCheck`), so a person removed from a resource is cut off at once at every check the provider makes, opaque or JWT. Each such check reads the person and their verified addresses, one more database read per checked token while the rule is set. A JWT access token a resource server in another process verifies by signature alone lives until it expires; keep `AccessTokenTTL` short there, or introspect. `RevokeUserForResource` revokes the rows too.
- The audit plugin records the refusal with the client, the resources and the person (`clientId`, `resources`, and `subjectId` at the token endpoint, where nobody is signed in).

`ResourceAllowList(lookup)` is the simple case, the sibling of `AllowListAccess` keyed by resource: every resource of the request must have a list (`AllowList{Domains, Emails}`, verified addresses) with one of the person's addresses on it; a resource the lookup does not know lets nobody in. A request for no resource is left to the audience check above. The acme setup, one login server for two MCP servers whose clients register themselves:

```go
lists := map[string]oauthprovider.AllowList{
	"https://docs.acme.example/mcp":    {Emails: []string{"alice@example.com", "bob@example.com"}},
	"https://billing.acme.example/mcp": {Emails: []string{"bob@example.com"}},
}
op := oauthprovider.New(jw,
	oauthprovider.ProtectedResource("https://docs.acme.example/mcp", "mcp:tools"),
	oauthprovider.ProtectedResource("https://billing.acme.example/mcp", "mcp:tools"),
	oauthprovider.MCP(),
	oauthprovider.RegistrationDefaultResources("https://docs.acme.example/mcp", "https://billing.acme.example/mcp"),
	oauthprovider.AccessRule(oauthprovider.ResourceAllowList(func(_ context.Context, r oauthprovider.Resource) (oauthprovider.AllowList, bool) {
		l, ok := lists[r.Identifier]
		return l, ok
	})),
)
```

Alice gets a token for docs and is refused for billing; Bob gets both, one token or two. `integration/accessrule_test.go` runs exactly this (`TestOAuthProvider_AccessRuleAcme`) and pins every stage.

The gates are decided on every route too: `PostLoginGate.ShouldRedirect` and the `SignupRedirect` decision are asked again on continue and consent, so a `Continue` that claims a gate was passed is not believed while its decision still sends the user to the page. A decision answers false once its page has done its work (an organization chosen, the sign-up steps complete).

## Managing clients

`CreateClient`, `Client`, `UpdateClient` (the whole client), `PatchClient`, `RotateClientSecret` and `DeleteClient` manage any client from Go; `AllClients` lists every stored client, whoever owns it, for an admin command or page. `PatchClient(ctx, id, ClientPatch{...})` changes only the non-nil fields (a pointer to an empty list clears one) and checks the result exactly as `UpdateClient` does; the authentication method never changes. `ClientPatch.BackchannelLogoutURI` sets or (with `""`) removes the back-channel logout URL alone. `ClientPatch.ApplicationType` switches a client between `ApplicationTypeWeb` and `ApplicationTypeNative`, and the redirect URIs it ends up with are checked against the new type, so a web client gains an `http://localhost` redirect URI by becoming native in the same patch. `RotateClientSecret(ctx, id)` gives any stored confidential client a new secret, returned once, with no session and no registration access token: the old secret stops at once (no grace period), tokens already issued keep working and refresh with the new secret, a refresh sent with the old secret revokes that refresh token's family, and the secret's expiry is kept; a client with no secret (public, `private_key_jwt`, an extension method) is `ErrInvalidClientMetadata` and a trusted one `ErrForbidden`. The app records it in its own audit trail. The owner operations (`CreateOwnedClient`, `Clients`, `OwnedClient`, `UpdateOwnedClient`, `RotateSecret`, `DeleteOwnedClient`) are the same for a signed-in user's own clients, and are closed by default: each answers `ErrOwnerClientsOff` (404, `oauthprovider.owner_clients_off`) over every transport and from Go until the app passes `OwnerClients()`, which opens them to every signed-in user for their own clients, or `ClientPrivileges(fn)`, which opens them with `fn` deciding each action. A client a person makes can carry any name and link, and an app that lists or names its clients would show it as its own.

With [authcli](../../authcli) wired, the plugin adds `auth oauth-client` to the app's command line (it implements `authcli.CommandProvider`), with no code:

```sh
myapp auth oauth-client create --name wiki --redirect-uri https://wiki.example.com/callback --skip-consent --secret-file wiki.secret
myapp auth oauth-client list
myapp auth oauth-client list --origin registration --never-used --json
myapp auth oauth-client sweep --dry-run
myapp auth oauth-client show wiki --json
myapp auth oauth-client update wiki --post-logout-uri https://wiki.example.com/signed-out --disabled=false
myapp auth oauth-client update wiki --redirect-uri https://wiki.example.com/callback --redirect-uri http://localhost:8082/callback --application-type native
myapp auth oauth-client rotate-secret wiki --secret-file wiki.secret
myapp auth oauth-client delete wiki --dry-run
myapp auth oauth-client revoke-user wiki sam@partner.io
```

A client is named by its id or its name; `create` refuses a name another client has, and a name two clients share (made from Go) is `ErrAmbiguousClient`. The secret is printed once, or with `--secret-file` written to a new file with mode 0600 and never printed; `rotate-secret` does the same with the new secret. `update` changes only the flags given; a list flag given as `""` clears the list. `create` and `update` take `--application-type web|native`.

Every client records its origin (`Client.Origin`: `operator`, `registration`, `cimd`, `discovered`, or `unknown` for a row from before the column) and its last use (`Client.LastUsedAt`, written at most once per `ClientLastUsedWriteInterval` when a token is issued); both stay out of every client's and owner's JSON. `ListClients(ctx, ClientQuery{Origins, NeverUsed, Page, Limit})` lists stored clients by origin with paging, for the operator (`auth oauth-client list --origin registration --never-used`). `SweepNeverUsedClients(ttl)` and `SweepIdleClients(ttl)` (off by default) delete self-registered clients nobody owns that got no token in `ttl`, or whose last token is older than `ttl`, unless a token or code of theirs is still live; the idle rule is held back while no self-registered client was used within `ttl`. `Sweep`, `SweepClients(ctx, ClientSweepOptions{DryRun})` and `auth oauth-client sweep [--dry-run]` run them through one code path and `DeleteClient`, and `OnClientSwept(fn)` hears each deletion. Operator clients and `unknown` rows are never deleted. `AdoptClient(ctx, clientID, ClientAdoption{Origin, LastUsedAt})` records the origin of an `unknown` client (one stored before origins were recorded, say after moving an older provider's database) and the last token time known from elsewhere, so the AI tools that registered themselves there join the sweep and the budgets: the origin is written only over `unknown` (another one is `ErrClientOriginSet`), the last use only forward and never past now. Guide: [Know where each client came from](../../docs/plugins/oauthprovider.md#know-where-each-client-came-from-and-clear-out-the-ones-nobody-uses).

`MaxUnusedRegistrations(n)` and `MaxUnusedRegistrationsPerSource(n)` (off by default) budget the self-registered clients nobody owns that never got a token, counted in the database under a lock row (`auth_oauth_locks`) every instance takes, so they hold across instances. At a budget an anonymous registration evicts the oldest such client that is not in the middle of a sign-in, the registering address's own first, through `DeleteClient` (`OnClientSwept` hears it as `evicted`), and is `ErrRegistrationLimit` (`temporarily_unavailable`, 429) when none can go. The address (IPv6 by the `auth.WithIPv6Prefix` block, a /64 by default) is stored only as an HMAC tag keyed from `auth.WithSecret` and never returned. `MaxNewRegistrations(n, window)` (off by default) is a total of new ones: the self-registered clients nobody owns registered within the last window, used or not, under the same lock; at the cap the window's oldest never-used client makes room, and the registration is `ErrRegistrationLimit` when every one of the window is used or in use. All three need the SQL store. Guide: [Budget the clients that wait for their first sign-in](../../docs/plugins/oauthprovider.md#budget-the-clients-that-wait-for-their-first-sign-in).

`RevokeUserForClient(ctx, RevokeUserRequest{ClientID, UserID})` (the CLI's `revoke-user`, which also takes a verified email address for the user) ends everything one user holds at one client, in one transaction: every access and refresh token (introspection answers inactive and a refresh is `invalid_grant`, inside `RefreshReuseInterval` too), every unredeemed code, and the consent; after the commit the client is sent a back-channel logout per session when it registered one. It returns what it ended (`RevokeUserResult`); a second run returns all zero. It does not stop the user from authorizing again, so change the `ClientAccess` rule first, then revoke. A JWT access token a resource server checks by signature alone stays valid there until it expires. `integration/revokeuser_test.go` pins each of these.

`RevokeUserForResource(ctx, RevokeResourceRequest{UserID, Resource})` is the same for one person and one resource, at every client: with self-registered clients the operator knows the person and the API, not the client. It revokes every token row of the person issued for the resource (the access token and its refresh token; a token issued for several resources is revoked whole) and returns how many; a second run returns 0. Codes and consents stay: the next exchange asks `AccessRule` again. Change the rule first, then revoke. It is Go only, with no CLI command yet.

`RevokeRefused(ctx, RevokeRefusedRequest{Resource, ClientID, UserID, BatchSize})` is the re-check for when the operator does not know whom a change affects: it asks `ClientAccess` and `AccessRule` again (`AccessStageTokenCheck`, once per client, person, resources and scopes) about every live token the request selects (every field optional; a client's own token is never asked about) and revokes the refused ones as `RevokeUserForResource` does. It reads in pages of `BatchSize` (`DefaultRevokeRefusedBatch`, 500), each decided and revoked in its own transaction, and returns `RevokeRefusedResult` (checked, revoked, per resource, per client, and the person and client of each revoked grant); on an error it stops and counts the pages already committed. Only a definite refusal revokes: a rule returning `ErrNoAccess` (or an error wrapping it). `ErrUndecided` (a rule that could not decide) or any other error rolls the page back, revokes nothing in it and stops with an error wrapping `ErrUndecided`, so a transient lookup failure never revokes a page of tokens. `RevokeOnRuleError()` makes a plain error a refusal again (as before), for a rule that refuses with errors of its own; `ErrUndecided` still revokes nothing. Run it every minute as a revoke loop, and for one person (`UserID`) right before any change that lets them back in, so a token a racing refresh issued while they were refused does not come back to life. It needs `ClientAccess` or `AccessRule` (`ErrNoAccessDecision`) and, with `WithStore`, a store with the optional `LiveTokenLister` method (`ErrLiveTokensUnsupported`). Go only.

`RevokeUserFamily(ctx, RevokeFamilyRequest{UserID, Family})` ends one of those sign-ins only: the tokens of one family (the code's tokens and every rotation of its refresh token), with one back-channel logout for its session. A family that is not the user's is `ErrTokenFamilyNotFound`, so a page listing the signed-in user's own sessions can pass their id and never reach another user's. `integration/revokefamily_test.go` pins it.

## Resource servers and MCP

`RequireToken(RequireOptions{Resource, Scopes, JSONRPC, ChallengeScopes})` guards a resource server's routes. It verifies the bearer access token and every required scope, and puts the token in the context (`TokenFrom`). A missing or bad token gets 401, and a missing scope gets 403 `insufficient_scope` naming the missing scopes. Each refusal carries the `WWW-Authenticate: Bearer` challenge with `resource_metadata`, which is how an MCP client finds the authorization server. `JSONRPC` answers in the JSON-RPC 2.0 error envelope (`code -32000`, `id null`). `ChallengeScopes` names other scopes in a 401 challenge than the ones checked. An MCP setup is `ProtectedResource` plus `MCP()` plus `RequireToken` on the MCP endpoint. Which person may reach which MCP server, when every client registers itself, is `AccessRule` with `ResourceAllowList`; see [Access per person and resource](#access-per-person-and-resource).

## Resource indicators and JWT access tokens

A client asks for a token for one API by sending `resource` (RFC 8707), at authorize or in a `client_credentials` request. The resource must be declared with `ProtectedResource`, or the answer is `invalid_target`. Its scopes must be user scopes or the resource's own, or the answer is `invalid_scope`. The access token for a resource is a JWT signed with the jwt plugin's key: `sub` (the user, or the client for `client_credentials`), `aud` (the resource), `client_id`, `scope`, `iat`, `exp`, `jti` and `token_id`. A service in another process verifies it offline with `jwt.Verifier{Keys: jwt.KeysFromJWKS(...), Issuer: issuer, Audience: resource, Types: []string{oauthprovider.AccessTokenType}}` against `/oauth2/jwks`. It is stored hashed like an opaque token, so revocation and introspection (which answers `aud`) still apply in-process, and `RequireToken` with `Resource` accepts only tokens for that resource. A refresh keeps the resource; a different one at the exchange or refresh is `invalid_target`. Without `resource` the access token stays opaque. The header `typ` is `at+jwt` (RFC 9068), so it is never taken for an ID token (`JWT`). ID tokens carry `sid`, the session they were issued in, which RP-initiated logout matches against the browser's session.

## Client authentication with private_key_jwt

A client registered with `AuthMethod: AuthMethodPrivateKeyJWT` and an inline `JWKS` or a `JWKSURI` (one or the other; public Ed25519, RSA of at least 2048 bits, or P-256, P-384 or P-521 keys with a `kid`; a private or symmetric member is refused) has no secret. It authenticates at the token, introspection and revocation endpoints with `client_assertion` and `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` (RFC 7523). The assertion is signed by one of its keys, has `iss` and `sub` equal to the client_id, an `aud` of the endpoint URL or the issuer, an `exp` at most `AssertionMaxLifetime` ahead, and a `jti` that works once: spent ids are kept in `auth_oauth_assertions` until they expire. A secret together with an assertion is `invalid_request`. When the form has no `client_id`, the assertion's `sub` names the client, and the signature decides. Every `jwt.AlgValues` algorithm is accepted (listed as `token_endpoint_auth_signing_alg_values_supported`); a key with no `alg` verifies under the header's algorithm within its family (any RSA algorithm for an RSA key, the curve's for an EC key), and the header needs no `typ`.

A `jwks_uri` must be https on an origin the app trusts (the client_id's own origin for a CIMD client), with no credentials or fragment. The set is fetched on first use by a fetcher that reaches public addresses only, follows no redirect, times out after 5 seconds and reads at most 64 KiB of an exactly-200 JSON or `application/jwk-set+json` answer. It is cached 5 minutes (500 sets at most), served stale up to 10 minutes while the host fails, and fetched again when an assertion fails to verify, at most every 30 seconds. `ConsumeClientAssertion(ctx, clientID, assertion, audience)` runs the same check, jti spent, for an endpoint of the app's own.

## Client ID metadata documents (CIMD)

With `ClientIDMetadataDocuments()`, a `client_id` that is an https URL names a JSON document the client publishes. The first authorize or token request fetches it and stores it as a client row. It is fetched again once older than `CIMDRevalidate` (1 hour), and a failed refetch refuses the request. The default fetcher only reaches public addresses (RFC 6890 ranges refused), dials the address it checked, follows no redirect, times out after 5 seconds, and reads at most 5 KB of an exactly-200 `application/json` or `application/*+json` answer. At most 16 fetches run at once.

A document is refused (`invalid_client`, or the authorize error page) when:

- its `client_id` differs from the URL;
- it sets a member only the server decides, such as `client_secret`, `skip_consent` or `require_pkce`, in snake or camel case (`skipConsent`);
- it uses a shared-secret method (only `none` or `private_key_jwt` is allowed);
- a URL of an origin-bound field is on another origin: `client_uri` and the post-logout URIs by default (`DefaultCIMDOriginBoundFields`), `CIMDOriginBoundFields(...)` to choose (loopback and private-use schemes allowed in the redirect fields), and the `jwks_uri` always;
- none of its grants is one the provider serves (unknown ones are dropped; one is enough). Without `redirect_uris` it keeps only grants that need none, such as `client_credentials`.

`IsCIMDClientID`, `ValidCIMDClientID` and `ValidateCIMDDocument` expose the same checks to Go.

The client_id URL needs an https host and a path that is not `/`, with no dot segments, fragment or credentials. `CIMDAllow` gates URLs before any fetch, `CIMDAllowOrigins("https://tool.example")` admits only documents on those origins (checked at every use, a stored document included; on top of `CIMDAllow`; no origin fails `auth.New`), `CIMDProfileMCP` requires `client_name` and `redirect_uris`, and `CIMDFetch` replaces the fetcher (tests, an egress proxy). Registered clients have generated ids, so a document can never take one over. Discovery advertises `client_id_metadata_document_supported`.

A fetched document stays fresh for its HTTP lifetime, capped by `CIMDRevalidate`. These rules apply:

- `s-maxage` takes precedence over `max-age`, which takes precedence over `Expires`, less `Age`;
- `no-store`, `private`, `no-cache` and `Vary: *` give a lifetime of zero, and so does a repeated or invalid directive.

A stale document is revalidated with `If-None-Match` and `If-Modified-Since`. A `304` keeps it, but only when validators were stored. Concurrent requests for one URL share one fetch. The governor (`CIMDPolicy`) caps fetches: 16 in flight, 4 per origin, 120 a minute and 30 per origin a minute, with retries of a failed URL paced to one a second. Fresh hits and joined fetches spend nothing, and a fetch over budget is refused (`429 temporarily_unavailable`), never queued. `CIMDOnClientCreated` and `CIMDOnClientRefreshed` are best-effort hooks, and `CIMDTransport` replaces the fetcher with one that sees the conditional headers.

## The resource registry

Resources are rows of their own: `CreateResource`, `Resource`, `Resources`, `UpdateResource` and `DeleteResource` from Go, with `LinkClient` and `UnlinkClient` for the client links (a second link answers `alreadyLinked`). A resource sets `AllowedScopes`, which narrows a token's scopes by intersection (`invalid_scope` when none are left), shorter `AccessTTL` and `RefreshTTL`, `CustomClaims` for its JWT access tokens and introspection (protected claims ignored), `DPoPRequired`, `Disabled` and `Metadata`. A resource declared with `ProtectedResource` and no row has the provider's defaults (its declared scopes are advertised, not enforced); a row overrides it. `ResourceScopePolicy(ResourceScopeRules{...})` (off by default) grants a token for resources only the scopes they serve, the row's list or else the declared one, each scope served by every requested resource with a list; it grants the user scopes beside them (`UserScopesGranted`, the default) or only when listed (`UserScopesListed`), refuses (`ScopeRefuse`, the default) or drops (`ScopeDrop`) a scope it would not grant, and when none they serve is left refuses (`ScopeFallbackRefuse`) or grants what they serve within the client's registration (`ScopeFallbackServed`). The consent page gets the scopes as granted, and the code exchange and refresh only narrow. A value that is not a named constant fails `auth.New` with `ErrBadResourceScopes`. Several resources in one request (the parameter repeated over HTTP, space-separated in Go) combine their policies: the shortest lifetimes, DPoP when any requires it, every custom claim, and one signing algorithm and key at most (conflicting pins are `invalid_request`); the JWT's `aud` names each, introspection answers `aud` as an array, a token or refresh request may narrow to some of them, and `AccessToken.HasResource` answers for one. `Resource.SigningKeyID` pins the signing key by key id (`jwt.AlgorithmKeys` may hold several keys of one algorithm), checked by a probe signature at write; `PolicyVersion` counts writes. A consent records its resources, so a new resource asks again. `LinkClientWithMetadata` and `ClientResourceLinks` read and write a link's metadata; a link to a resource with neither a row nor a declaration in this process (another process declared it) is listed with an empty `Resource`, and `ClientLinked(ctx, clientID, identifier)` answers for one identifier in every case. `PatchResource(ctx, id, ResourcePatch{...})` changes only the fields it names, and `SeedResources(ctx, mode, seeds...)` writes configured resources after migrations: `SeedInsertOnly` (the default) leaves existing rows, `SeedMerge` sets the named fields, `SeedOverwrite` replaces the policy.

`CacheResources(ttl)` is opt-in: the resource policies an issuance, a refresh and an introspection read are kept in this process for `ttl`, and `CacheResourcesIn(kv, ttl)` keeps them in any `auth.SecondaryStorage` instead (contrib/redis's `NewStorage`, or the store already given to `auth.WithSecondaryStorage`; only `Get`, `Set` and `Delete` are used, entries carry their own expiry judged by the core's clock, and a failing store is logged and the database read instead), so every instance shares one cache (0 is `DefaultResourceCacheTTL`, one minute; above `MaxResourceCacheTTL`, 15 minutes, or negative is `ErrBadResourceCacheTTL` at `auth.New`). `CreateResource`, `UpdateResource`, `PatchResource`, `SeedResources` and `DeleteResource` drop the entry once they have written, so this instance's writes are seen at once, and with a shared store every instance's; with the in-process cache, a change on another instance, or by SQL, is seen when the entry expires. `Resource` and `Resources` always read the database, and an identifier with no row is remembered only when it is a `ProtectedResource` declared in code, so requests for random identifiers cannot grow the cache.

Every issuance resolves the resource again:

- an unknown or disabled resource is `invalid_target`;
- a client not linked to the resource is `invalid_target` (`EnforcePerClientResources(false)` turns this off);
- a token whose resource was deleted becomes inactive, while a disabled resource's issued tokens keep working until they expire.

A token for a resource carries the userinfo URL as a second audience when `openid` is granted. A client linked to a token's resource may introspect it. `RegistrationDefaultResources` are linked to every new client, `RegistrationAllowedResources` are the extra ones a registration's `resources` member may name, and `IdentifierValidator` replaces the RFC 8707 identifier check.

## Client policy

These rules hold for every client:

- `client_credentials` needs a server-owned ceiling (`ClientSpec.ClientCredentialsScopes`): without one the grant is `unauthorized_client`, a scope outside it or a user scope is `invalid_scope`, and an omitted scope takes the whole ceiling.
- `application_type` is `web` (the default: https on non-loopback hosts) or `native` (https on non-loopback hosts, http only on exactly `localhost`, `127.0.0.1` or `[::1]`, or a reverse-domain private-use scheme). A CIMD document without one is held to the native rules.
- `ClientSpec.SecretExpiresAt` ends a secret, and an expired one authenticates nothing. `RegistrationSecretExpiration` gives dynamically registered confidential clients one, and `RegistrationRequirePKCE(false)` lets them omit PKCE.
- `ReferenceID` and `Metadata` are stored as given.
- An owner may set the `client_credentials` ceiling through the operations (`client_credentials_scopes` at creation, `ClientCredentialsScopes` in an update) only when `ClientPrivileges` exists and grants `ActionConfigureCCScopes`; an anonymous registration and a metadata document may never set it.

## Resource servers in other processes

`ResourceGuard{Issuer, Audience, Keys, IntrospectURL, ClientID, ClientSecret, AllowMissingAudience, Scopes, ChallengeScopes, ScopeSatisfied, ResourceMetadataURL, JSONRPC}.Middleware` protects a resource server that runs apart from the provider. `Issuer` and `Audience` are required: a guard missing either refuses every request (500, the reason logged once through `Logger`), rather than accept tokens for another resource; `Validate()` reports that, no `Keys` and no `IntrospectURL`, and `Force` without `IntrospectURL` (each wrapping `ErrBadResourceGuard`), so call it where the guard is built to fail at start. It verifies `at+jwt` access tokens offline with the provider's keys (`jwt.NewRemoteKeys(...).Lookup`), and opaque ones by introspection: the introspected audience must name this resource, and one that names none is refused unless `AllowMissingAudience` is set. It then checks scopes and answers the same challenges as `RequireToken`; the verified token is in `GuardedTokenFrom(ctx)`. DPoP-bound tokens are refused there, because the guard checks no proofs. `RequireOptions.ScopeSatisfied` replaces the exact scope match, `WriteInsufficientScope` answers a 403 from inside a handler, and `ProtectedResourceMetadata` builds an RFC 9728 document for a resource served elsewhere.

## Signed query, pre-login, and registration options

With `auth.WithSecret`, the parameters the provider hands a login or consent page are signed: `exp` (the code lifetime), `ba_iat`, the sorted `ba_param` names, and `sig`, an HMAC over the canonical query. The consent page's query also carries `ba_cs`, an HMAC of the session it was shown to, and the consent operation verifies the `oauth_query` it receives (`invalid_signature` for a changed, unsigned or expired one, or one shown to another session), and `VerifyOAuthQuery` does the same from Go. `AllowPublicClientPrelogin` serves `POST /oauthprovider/public-client-prelogin` (`PublicClientPrelogin`), which shows a client's public fields to a page holding a valid signed query for that client, before sign-in; it and `PostLogin` need `auth.WithSecret`, and `auth.New` refuses them without one (`ErrNoSecret`).

`TokenResponseFields(fn)` adds members to the token response (never replacing a standard one), before any token is stored. `ValidateInitialAccessToken(fn)` accepts an RFC 7591 initial access token as `Authorization: Bearer` on `/oauth2/register`: a valid one admits the registration even when open registration is off and sets the client's `ReferenceID`, and a presented token is refused (`invalid_token`) when no validator is configured. `software_id`, `software_version` and `software_statement` are stored as given. A resource's `SigningAlgorithm` pins its JWT access tokens to one of the jwt plugin's algorithms. `ClientReference(fn)` makes clients belong to a reference (an organization) instead of the user, and `ClientPrivileges(fn)` gates each owner action (`create`, `read`, `update`, `delete`, `list`, `rotate`; `forbidden` when refused).

## Pairwise subjects

With `PairwiseSecret`, a client registered with `subject_type: "pairwise"` sees each user as `base64(HMAC-SHA256(secret, "<host of its first redirect URI>.<user id>"))`, so two clients cannot join their users by `sub`. It applies in ID tokens, userinfo, introspection and JWT access tokens. Such a client's redirect URIs must all be on one host (the sector), and without the secret the registration is refused. Discovery then lists `subject_types_supported: ["public", "pairwise"]`.

## The claims parameter

An authorize request with `openid` may send the OpenID Connect `claims` parameter (Core section 5.5). It must be a JSON object whose `userinfo` and `id_token` members map claim names to `null` or a request object; anything else is `invalid_request`, as is the parameter without `openid`. An essential `acr` that does not allow `"0"` (the only level this provider asserts) is `access_denied`. The `userinfo` names the provider supports are recorded on the consent, so a request for a name not yet consented asks again. Userinfo then releases those claims even without their scope. The standard claims are `name`, `picture`, `given_name` and `family_name` (split from the display name), `email` and `email_verified`. Discovery lists `claims_parameter_supported` and `acr_values_supported: ["0"]`.

## Pushed authorization requests

With `RequestURIResolver(fn)`, an authorize request with `request_uri` takes every parameter from what `fn` returns, except `client_id`, which comes from the URL (RFC 9126 section 4); a nil answer is `invalid_request_uri`. Without a resolver `request_uri` is `request_uri_not_supported`, and `request` together with `request_uri` is `invalid_request`. The pushed-request endpoint itself is the app's to serve.

## Back-channel logout

A client registered with `backchannel_logout_uri` (https, on a host that is not `localhost` nor a literal non-public address) is told when a session it holds tokens for ends: sign-out, a revoked session, a password reset or a ban. After the commit, the provider POSTs `logout_token`, a `logout+jwt` signed with the ID-token key, carrying `iss`, `aud`, `sub` (pairwise when the client is), `sid`, `iat`, `exp` ([two minutes](ds:block?id=oauthprovider-defaultbackchannellogouttokenttl-wyrq8uee), `BackchannelLogoutTokenTTL`), `jti` and the back-channel event, and never a `nonce`. Each client gets one attempt with a [5-second](ds:block?id=oauthprovider-defaultbackchanneltimeout-na9cwfke) timeout (`BackchannelTimeout`) and no redirects, as OpenID Connect Back-Channel Logout 1.0 section 2.5 asks; [`BackchannelDelivery`](ds:block?id=oauthprovider-backchanneldelivery-cxz4bac5) hands each signed token to the app instead, to queue or retry it. The session's access tokens stop at once; its refresh tokens stop too unless `offline_access` was granted (section 2.7). The default client connects only to public addresses (`auth.DialPublicOnly` after DNS), uses no proxy from the environment and follows no redirect, so a client's `backchannel_logout_uri` cannot make the provider POST into its own network; `AllowPrivateBackchannel()` lifts that for local development (and accepts http on loopback at registration). `BackchannelHTTPClient` replaces the HTTP client and with it the address guard. Discovery lists `backchannel_logout_supported` and `backchannel_logout_session_supported`.

## DPoP

A client registered with `dpop_bound_access_tokens: true`, an authorize request with `dpop_jkt`, or a bound refresh token makes the token endpoint require a `DPoP` proof (RFC 9449). Any token request may send one. The proof must:

- be a `dpop+jwt`, signed with one of `DPoPSigningAlgorithms` (default EdDSA, ES256, ES512, PS256, RS256), by the public JWK in its header (a private or symmetric member is refused; a key with no `alg` is read for the header's algorithm within its family);
- name `htm` and `htu` (origin and path) of the request;
- have an `iat` at most 5 seconds ahead and `DPoPProofMaxAge` (300 seconds) old;
- carry a `jti` used once for that key and request.

A bound token answers `token_type: "DPoP"`, carries `cnf.jkt` (in the JWT access token and in introspection), and is accepted at userinfo and `RequireToken` only with `Authorization: DPoP <token>` and a fresh proof of the same key whose `ath` is the token's hash. The DPoP scheme with an unbound token is `invalid_token`. Failures are `invalid_dpop_proof` with a `WWW-Authenticate: DPoP` challenge. `VerifyPresentedToken` applies the same rules from Go.

`DisableDPoP()` turns DPoP off, for a provider whose resource servers cannot check proofs (`ResourceGuard` refuses every DPoP-bound token, so a client that sent a proof would get a token its MCP server refuses). Discovery and the protected-resource documents leave out `dpop_signing_alg_values_supported`; a proof at the token endpoint and `dpop_jkt` at authorize are ignored and a Bearer token issued (RFC 9449: a server without DPoP ignores the header; the client reads `token_type`); a registration with `dpop_bound_access_tokens: true` is registered without it on every path, as RFC 7591 allows, and a client stored with it gets Bearer tokens. A code or refresh token bound before the switch is refused (`invalid_grant`, the family is not revoked) instead of losing its binding; a resource stored with `DPoPRequired` gets no tokens (`invalid_target`, logged). From Go, `DPoPSigningAlgorithms` at `auth.New`, a resource written with `DPoPRequired` and `IssueTokens` with a DPoP key are `ErrDPoPDisabled`. `auth.New` logs a warning at every start while it is on.

`DisableDPoPForResources(ids...)` and `DisableDPoPWhen(func(ctx, resource) (bool, error))` turn DPoP off only for the resource servers that cannot check proofs, so an app that also serves its own DPoP clients keeps their bindings. A token request whose resources are all off is treated as above; one that also names a resource where DPoP is on, or names no resource, keeps DPoP (a proof binds the token). Discovery still advertises DPoP; an off resource's metadata leaves it out. Registrations keep `dpop_bound_access_tokens`. Writing an off resource with `DPoPRequired` is `ErrDPoPDisabled`. At authorize and the token endpoint the rule runs in the request's transaction (read through `auth.Conn(ctx)`); its error fails the request.

## Extension grants

`WithGrant(ExtensionGrant{Type, Handle, ErrorNamespace})` serves an extra `grant_type`, an absolute URI, at the token endpoint. The device authorization grant module uses it. The provider authenticates the client and checks that it registered the grant type before calling `Handle`. `Handle` returns a `GrantDecision` (user, scopes, resource, auth time), and the provider checks the scopes and issues tokens through the same path as every other grant. Errors whose code starts with `ErrorNamespace.` keep the rest as their wire code (`authorization_pending`). Extension grants are listed in `grant_types_supported`; `DeviceAuthorizationEndpoint(url)` adds `device_authorization_endpoint`. `AuthenticateClient` and `CheckScopes` are exported for a module that serves an endpoint of its own, with `IssueTokens(ctx, IssueRequest{GrantType, ClientID, UserID, Scopes, Resource, Confirmation, ...})` (a raw minting primitive: the caller has decided the grant), `HashToken(token, kind)` and `ConsumeClientAssertion`.

## Revocation, userinfo and error names

Where a laxer answer is offered, it is an opt-in that warns at every start. By default revoking an access token ends its refresh token too, and a JWT access token is revoked like an opaque one; `RevokeAccessTokenOnly` and `RefuseJWTRevocation` give the laxer answers. Userinfo without `openid` is 400 `invalid_scope`, and a token whose session has ended is 401 `invalid_token` there. The wire codes are `invalid_redirect` (an unregistered redirect URI), `invalid_user` (a grant whose user was deleted), `unsupported_prompt_select_account`, `not_found` (a missing client or consent), `unsupported_token_type`. `invalid_software_statement`, `unapproved_software_statement` and `invalid_request_object` are never answered: software statements are stored as given and request objects are `request_not_supported`.

## Authorization requests

An unknown `client_id` is `invalid_client` and a disabled client `client_disabled`; neither is sent to the redirect URI, and a browser (an `Accept: text/html` navigation) gets an HTML error page with `no-store`, a CSP and `nosniff` (errors.Is also sees `ErrBadRedirectTarget`). A refresh token needs PKCE: `offline_access` without a challenge is `invalid_request` unless a confidential client sends `openid` and a `nonce`. `display` and `ui_locales` are passed to the login, consent and other pages. An `id_token_hint` must be an ID token this provider signed for the client (expired is fine, `invalid_request` otherwise); when it names another user than the signed-in one, the browser goes to the login page, or `prompt=none` answers `login_required`. Logout errors are the same HTML page for a browser. The consent operation's `claims` (a claims-request object) grants fewer of the requested userinfo claims. Userinfo without any credential answers 401 with a bare `WWW-Authenticate: Bearer`. Introspection reports an access token inactive once its session has ended, by sign-out or by expiry; a refresh token outlives its session.

## Tables

[`auth_oauth_clients`](ds:block?id=oauthprovider-tableclient-n4x8kq2v), [`auth_oauth_codes`](ds:block?id=oauthprovider-tablecode-t6m3wp9z), [`auth_oauth_tokens`](ds:block?id=oauthprovider-tabletoken-c2h7vb5r), [`auth_oauth_consents`](ds:block?id=oauthprovider-tableconsent-y9q4kd3s) and [`auth_oauth_assertions`](ds:block?id=oauthprovider-tableassertion-v5k2np8w), with no foreign keys; migration `0013` adds the client's `jwks_uri`, generation 2 the client's `origin` (default `unknown`) and `last_used_at`, and generation 3 its `registration_source` and the `auth_oauth_locks` table with its registration row. `DeleteUser` removes a user's rows, and `Sweep` deletes expired codes and fully expired tokens. With `WithStore` the first four stay empty and the store holds their records; the tables are still created.

## Not yet

These are not built yet:

- request objects (`request`, refused) and a pushed-request endpoint (the resolver is the app's)
- DPoP nonces
- extension client-authentication strategies
- the device grant via the provider, which plugin/deviceauth wires through `WithGrant`
- the Agent Auth protocol, which is [plugin/agentauth](../agentauth/README.md)
