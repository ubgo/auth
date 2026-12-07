# MCP servers in their own processes

A login server and two MCP servers, docs and billing, each started as a program of its own, the way they are deployed. The login server is the app with `oauthprovider`: users, clients that register themselves, consent, tokens. Each MCP server has no database and no provider: it knows the login server's address and its own URL, serves its own protected-resource metadata (RFC 9728), and guards its endpoint with `oauthprovider.ResourceGuard` over the keys `jwt.NewRemoteKeys` fetches from the login server. A token is accepted only when the login server signed it, for this server's URL, unexpired, with the `mcp:tools` scope; a token for docs is refused by billing even for Bob, who may use both.

The guide is [Protect MCP servers with oauthprovider](../../docs/integrations/mcp-servers.md): the flow, the four parties, why the audience check matters, removing a person, consent, registration and every option. The lists of who may reach which server live in memory here (Alice docs; Bob docs and billing); [mcp-access-rules](../mcp-access-rules) keeps them in a table of the app's own.

## Run it

```sh
cd examples
export AUTH_SECRET=$(openssl rand -base64 32)
export JWT_SIGNING_KEY=$(openssl rand 32 | basenc --base64url | tr -d =)
go run ./mcp-remote-server           # the login server on 8081 ($PORT)
go run ./mcp-remote-server docs      # second terminal: the docs MCP server on 8082 ($DOCS_PORT)
go run ./mcp-remote-server billing   # third terminal: the billing MCP server on 8083 ($BILLING_PORT)
```

The login server creates `mcp-remote-server.db` (SQLite) and registers both MCP servers as resources with a five-minute token lifetime. Mail is printed to the log instead of sent. Run the tests with `go test ./mcp-remote-server`.

## Walkthrough

The transcript below is from a real run (on other ports, written here as the defaults).

An MCP client calls the docs server with no token. The challenge names the server's own metadata document, which names the login server:

```sh
curl -si -X POST localhost:8082/mcp
curl -s localhost:8082/.well-known/oauth-protected-resource/mcp
curl -s localhost:8081/.well-known/oauth-authorization-server | jq -c '{issuer, authorization_endpoint, token_endpoint, registration_endpoint, code_challenge_methods_supported}'
```

```text
HTTP/1.1 401 Unauthorized
Content-Type: application/json
Www-Authenticate: Bearer scope="mcp:tools", resource_metadata="http://localhost:8082/.well-known/oauth-protected-resource/mcp"

{"jsonrpc":"2.0","error":{"code":-32000,"message":"Authentication required."},"id":null}
{"resource":"http://localhost:8082/mcp","authorization_servers":["http://localhost:8081"],"bearer_methods_supported":["header"],"scopes_supported":["mcp:tools"]}
{"issuer":"http://localhost:8081","authorization_endpoint":"http://localhost:8081/oauth2/authorize","token_endpoint":"http://localhost:8081/oauth2/token","registration_endpoint":"http://localhost:8081/oauth2/register","code_challenge_methods_supported":["S256"]}
```

The client registers itself, with no session, as a public client:

```sh
curl -s -X POST localhost:8081/oauth2/register -H 'Content-Type: application/json' -d '{"client_name":"Bob'"'"'s connector","redirect_uris":["http://127.0.0.1:33418/callback"],"token_endpoint_auth_method":"none","application_type":"native","scope":"openid offline_access mcp:tools"}' | jq -c '{client_id, client_name, token_endpoint_auth_method, public, require_pkce}'
```

```json
{"client_id":"oac_5ipcnppv7dm2yjbi5kwab2v2","client_name":"Bob's connector","token_endpoint_auth_method":"none","public":true,"require_pkce":true}
```

Bob signs up and verifies his address from the mailed link (the login server's log prints it); a list matches verified addresses only. The client sends his browser to authorize with PKCE and the docs server as `resource`; signed in, he lands on the consent page, and his yes gives the client a code:

```sh
CLIENT=oac_5ipcnppv7dm2yjbi5kwab2v2
curl -s -c bob.txt -X POST localhost:8081/auth/password/sign-up -H 'Origin: http://localhost:8081' -d '{"identifier":"bob@example.com","password":"correct horse battery staple","name":"Bob"}' > /dev/null
curl -s -b bob.txt -X POST localhost:8081/auth/email/verify -H 'Origin: http://localhost:8081' -d '{"token":"<the token from the mailed link>"}'
VERIFIER=$(openssl rand -hex 32)
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | basenc --base64url | tr -d =)
LOCATION=$(curl -s -b bob.txt -o /dev/null -w '%{redirect_url}' -G localhost:8081/oauth2/authorize \
  --data-urlencode response_type=code --data-urlencode client_id=$CLIENT --data-urlencode redirect_uri=http://127.0.0.1:33418/callback \
  --data-urlencode 'scope=openid offline_access mcp:tools' --data-urlencode state=st \
  --data-urlencode code_challenge=$CHALLENGE --data-urlencode code_challenge_method=S256 --data-urlencode resource=http://localhost:8082/mcp)
curl -s -b bob.txt -X POST localhost:8081/auth/oauthprovider/consent -H 'Origin: http://localhost:8081' -H 'Content-Type: application/json' -d "{\"oauth_query\":\"${LOCATION#*\?}\",\"accept\":true}"
```

```json
{"email":"bob@example.com"}
{"redirect_to":"http://127.0.0.1:33418/callback?code=uboc_3YaymBWsqKPLL9C7xKn1diOodzOj0HWIucN9ui8x0c0&iss=http%3A%2F%2Flocalhost%3A8081&state=st"}
```

The code becomes a token for docs. It lives five minutes, the resource's lifetime, and its audience is the docs server (and the login server's userinfo, since it carries `openid`):

```sh
curl -s -X POST localhost:8081/oauth2/token -d grant_type=authorization_code -d code=uboc_3YaymBWsqKPLL9C7xKn1diOodzOj0HWIucN9ui8x0c0 \
  -d redirect_uri=http://127.0.0.1:33418/callback -d code_verifier=$VERIFIER -d client_id=$CLIENT -d resource=http://localhost:8082/mcp
# keep access_token as $TOKEN; its payload:
echo "$TOKEN" | cut -d. -f2 | basenc --base64url -d 2>/dev/null | jq -c '{iss, aud, scope, client_id}'
```

```text
{"token_type":"Bearer","expires_in":300,"scope":"openid offline_access mcp:tools",…}
{"iss":"http://localhost:8081","aud":["http://localhost:8082/mcp","http://localhost:8081/oauth2/userinfo"],"scope":"openid offline_access mcp:tools","client_id":"oac_5ipcnppv7dm2yjbi5kwab2v2"}
```

The docs server accepts it from the keys alone. The billing server refuses it, although Bob may use billing too: the token's audience is docs.

```sh
curl -s -X POST localhost:8082/mcp -H "Authorization: Bearer $TOKEN"
curl -si -X POST localhost:8083/mcp -H "Authorization: Bearer $TOKEN"
```

```text
{"server":"Docs","sub":"usr_r5sk66cpky4ecrlcdemjgykg","client_id":"oac_5ipcnppv7dm2yjbi5kwab2v2"}
HTTP/1.1 401 Unauthorized
Content-Type: application/json
Www-Authenticate: Bearer error="invalid_token", scope="mcp:tools", resource_metadata="http://localhost:8083/.well-known/oauth-protected-resource/mcp"

{"jsonrpc":"2.0","error":{"code":-32000,"message":"The access token is invalid, expired or revoked."},"id":null}
```

## How it works

- `mcpServer` is the whole MCP server side: `oauthprovider.ProtectedResourceMetadata` builds its RFC 9728 document, served at `/.well-known/oauth-protected-resource/mcp` on its own host, and `oauthprovider.ResourceGuard{Issuer, Audience, Keys, Scopes, ResourceMetadataURL, JSONRPC}` guards `/mcp`; `guard.Validate()` runs first, so a server built without its `Issuer` or `Audience` fails at start instead of answering 500 to every call. `main` passes `jwt.NewRemoteKeys(<login>/oauth2/jwks, nil).Lookup` as the keys: fetched on first use and again for a key id it does not know, at most once a minute.
- The login server does not declare the MCP servers with `ProtectedResource`, which would also serve their metadata from its own host. `migrate` registers them as resources (`SeedResources` with `SeedMerge`), each with an `AccessTTL` of five minutes instead of the provider's hour.
- `MCP()` opens registration with no session, and `RegistrationPolicy(ConnectorRegistrationPolicy(connectorRules))` narrows it to what a connector needs: callbacks on the web tool's host (`tool.example`) or on the person's machine, a public client with PKCE, no name containing the app's own (`Acme`), only the scopes the MCP servers serve, and none of the display URLs, contacts, keys or unknown members a registration may carry. `RegistrationDefaultResources` links every new client to both servers; `AccessRule(ResourceAllowList(a.allowList))` decides per person and server.
- `removeAccess` takes a person off one server: the rule refuses their next code, refresh and token check at once, and `RevokeUserForResource` revokes the stored tokens for that server. The MCP server asks the login server nothing, so an access token it already holds works until it expires, five minutes at most.
- The consent page shows the client's name as one the client chose itself.

## What the tests prove

| Test | What it checks |
|---|---|
| `TestMCPRemote_NoTokenNamesTheMetadata` | A call with no token is 401 with a challenge naming the server's own metadata, in the JSON-RPC envelope; the document names the login server and the scope |
| `TestMCPRemote_ConnectorEndToEnd` | Metadata, discovery, registration with no session, the code flow with PKCE and the resource, consent, a five-minute Bearer token, and a call the docs server serves for Alice's client |
| `TestMCPRemote_TokenForOneServerIsRefusedAtAnother` | Bob's docs token is refused by billing with 401 `invalid_token` and billing's challenge, although Bob may use billing; his billing token works there |
| `TestMCPRemote_WrongIssuerIsRefused` | A token signed with the same key, for docs, with the scope, from another issuer, is 401; the same from this issuer passes |
| `TestMCPRemote_ExpiredTokenIsRefused` | A docs token past its lifetime and the leeway is 401 |
| `TestMCPRemote_MissingScopeIs403` | A docs token without `mcp:tools` is 403 `insufficient_scope` naming the scope |
| `TestMCPRemote_ConnectorRules` | A callback on a look-alike host, another host or http, and a name containing the app's, are refused; a connector asking for a secret becomes a public client with PKCE and no logo |
| `TestMCPRemote_RemovedPersonLastsAtMostTheTokenLifetime` | Bob taken off docs: his refresh is refused at once, his billing token keeps working, and his docs token works until it expires and not after |
