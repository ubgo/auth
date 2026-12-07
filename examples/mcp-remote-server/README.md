# MCP servers in their own processes

A login server and two MCP servers, docs and billing, each started as a program of its own, the way they are deployed. The login server is the app with `oauthprovider`: users, clients that register themselves, consent, tokens. Each MCP server has no database and no provider: it knows the login server's address and its own URL, serves its own protected-resource metadata (RFC 9728), and guards its endpoint with `oauthprovider.ResourceGuard` over the keys `jwt.NewRemoteKeys` fetches from the login server. A token is accepted only when the login server signed it, for this server's URL, unexpired, with the `mcp:tools` scope; a token for docs is refused by billing even for Bob, who may use both. Behind the guard each MCP server answers the MCP protocol (Streamable HTTP, JSON answers) with two harmless tools, `whoami` and `echo`, so an AI tool can add it as a connector and call it. An MCP server also runs on its own behind any other login server that issues JWT access tokens for it ([below](#behind-public-names-or-another-login-server)).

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

### Behind public names, or another login server

Every address defaults to this machine. Environment variables move them, and an MCP server also takes flags, which win over the environment ([`loadConfig`](ds:block?id=loadconfig-9zjzm27j)):

| Variable | Flag (MCP server) | What it is | Default |
|---|---|---|---|
| `ISSUER` | `-issuer` | The login server's public URL: the issuer every token names and every MCP server checks | `http://localhost:$PORT` |
| `LISTEN` | `-listen` | Where the program that runs listens | `localhost:$PORT`, `localhost:$DOCS_PORT` or `localhost:$BILLING_PORT` |
| `DOCS_URL`, `BILLING_URL` | `-url` | An MCP server's public URL: the `resource` a client asks a token for, the audience the server checks, and the path it serves | `http://localhost:$DOCS_PORT/mcp`, `http://localhost:$BILLING_PORT/mcp` |
| `JWKS_URL` | `-jwks` | Where an MCP server fetches the login server's public keys | `$ISSUER/oauth2/jwks` |
| `SCOPES` | `-scopes` | The scopes, space-separated, an MCP server requires on every call | `mcp:tools` |

A URL that is not absolute http or https, an MCP URL without a path and an empty scope list stop the program at start: with no scope the server would take any token issued for it. The login server reads the environment only, and needs `DOCS_URL` and `BILLING_URL` too when the MCP servers have public names, since it registers them as resources.

An MCP server needs no login server of this example. Behind any login server that issues JWT access tokens (`typ` `at+jwt`, RFC 9068) with its URL as the audience (the `resource` parameter, RFC 8707) and publishes its keys, for example another app with `oauthprovider` that has the MCP server in its resource registry:

```sh
go run ./mcp-remote-server docs -issuer https://login.example.com -url https://docs.example.com/mcp -listen 127.0.0.1:8082
```

```text
Docs MCP server https://docs.example.com/mcp on 127.0.0.1:8082; issuer https://login.example.com, keys from https://login.example.com/oauth2/jwks
```

Put it behind your https proxy at `docs.example.com`; it serves `/mcp` and `/.well-known/oauth-protected-resource/mcp`. To add it in an AI tool, add a custom connector with the URL `https://docs.example.com/mcp` (in Claude: Settings, Connectors, Add custom connector). The tool reads the metadata, finds the login server, registers itself, sends you to sign in and approve, and then lists `whoami` and `echo`. The login server must let the tool register (dynamic registration, or client ID metadata documents) with its callback host, and grant `mcp:tools` for this resource; ResourceGuard checks no DPoP proofs, so it must issue Bearer tokens for it ([the guide](../../docs/integrations/mcp-servers.md#run-an-mcp-server-behind-another-login-server)).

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

The docs server accepts it from the keys alone and speaks MCP: the client initializes, says it is initialized (202, no body), lists the tools and calls `whoami`, which answers from the verified token. The billing server refuses the same call, although Bob may use billing too: the token's audience is docs.

```sh
MCP=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')
curl -s -X POST localhost:8082/mcp "${MCP[@]}" -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
curl -s -o /dev/null -w '%{http_code}\n' -X POST localhost:8082/mcp "${MCP[@]}" -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'
curl -s -X POST localhost:8082/mcp "${MCP[@]}" -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | jq -c '.result.tools[] | {name, inputSchema}'
curl -s -X POST localhost:8082/mcp "${MCP[@]}" -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"whoami","arguments":{}}}'
curl -si -X POST localhost:8083/mcp "${MCP[@]}" -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"whoami","arguments":{}}}'
```

```text
{"id":1,"jsonrpc":"2.0","result":{"capabilities":{"tools":{"listChanged":false}},"protocolVersion":"2025-06-18","serverInfo":{"name":"acme-docs","version":"0.1.0"}}}
202
{"name":"whoami","inputSchema":{"properties":{},"type":"object"}}
{"name":"echo","inputSchema":{"properties":{"text":{"description":"The text to send back","type":"string"}},"required":["text"],"type":"object"}}
{"id":3,"jsonrpc":"2.0","result":{"content":[{"text":"{\"server\":\"Docs\",\"sub\":\"usr_r5sk66cpky4ecrlcdemjgykg\",\"client_id\":\"oac_5ipcnppv7dm2yjbi5kwab2v2\",\"scopes\":[\"openid\",\"offline_access\",\"mcp:tools\"]}","type":"text"}]}}
HTTP/1.1 401 Unauthorized
Content-Type: application/json
Www-Authenticate: Bearer error="invalid_token", scope="mcp:tools", resource_metadata="http://localhost:8083/.well-known/oauth-protected-resource/mcp"

{"jsonrpc":"2.0","error":{"code":-32000,"message":"The access token is invalid, expired or revoked."},"id":null}
```

## How it works

- `loadConfig` reads the issuer, the listen address, each MCP server's public URL, the keys' URL and the scopes from the environment and, for an MCP server, its flags, and refuses a bad one at start.
- `mcpServer` is the whole MCP server side: `oauthprovider.ProtectedResourceMetadata` builds its RFC 9728 document, served at `/.well-known/oauth-protected-resource/mcp` on its own host, and `oauthprovider.ResourceGuard{Issuer, Audience, Keys, Scopes, ResourceMetadataURL, JSONRPC}` guards `/mcp`; `guard.Validate()` runs first, so a server built without its `Issuer` or `Audience` fails at start instead of answering 500 to every call. The path it serves is its URL's. `main` passes `jwt.NewRemoteKeys(<JWKS_URL>, nil).Lookup` as the keys: fetched on first use and again for a key id it does not know, at most once a minute.
- `mcpHandler`, behind the guard, answers MCP over Streamable HTTP: each POST is one JSON-RPC message, answered with plain JSON (no event stream, no session id); `initialize` agrees a protocol version, a notification is 202 with no body, `ping`, `tools/list`, and `tools/call` for `whoami` (who is calling, from the verified token: the user id, the client id, the scopes, and the address when the login server puts `email` in the token) and `echo`. A tool's failure is a result with `isError`; GET and DELETE are 405.
- The login server does not declare the MCP servers with `ProtectedResource`, which would also serve their metadata from its own host. `migrate` registers them as resources (`SeedResources` with `SeedMerge`), each with an `AccessTTL` of five minutes instead of the provider's hour.
- `MCP()` opens registration with no session, and `RegistrationPolicy(ConnectorRegistrationPolicy(connectorRules))` narrows it to what a connector needs: callbacks on the web tool's host (`tool.example`) or on the person's machine, a public client with PKCE, no name containing the app's own (`Acme`), only the scopes the MCP servers serve, and none of the display URLs, contacts, keys or unknown members a registration may carry. `RegistrationDefaultResources` links every new client to both servers; `AccessRule(ResourceAllowList(a.allowList))` decides per person and server.
- `removeAccess` takes a person off one server: the rule refuses their next code, refresh and token check at once, and `RevokeUserForResource` revokes the stored tokens for that server. The MCP server asks the login server nothing, so an access token it already holds works until it expires, five minutes at most.
- The consent page shows the client's name as one the client chose itself.

## What the tests prove

| Test | What it checks |
|---|---|
| `TestMCPRemote_NoTokenNamesTheMetadata` | A call with no token is 401 with a challenge naming the server's own metadata, in the JSON-RPC envelope; the document names the login server and the scope |
| `TestMCPRemote_ConnectorEndToEnd` | Metadata, discovery, registration with no session, the code flow with PKCE and the resource, consent, a five-minute Bearer token, and a `whoami` call the docs server answers for Alice's client |
| `TestMCPRemote_AnswersMCP` | With a valid token: `initialize` agrees the asked version (the latest for an unknown one), the initialized notification is 202 with no body, `ping`, `tools/list` names both tools, `whoami` answers from the token, `echo` its text, a tool's failure is `isError`, an unknown method and a body that is not JSON-RPC are JSON-RPC errors, GET is 405 |
| `TestMCPRemote_MCPNeedsAToken` | `initialize`, `tools/list`, `tools/call` and a notification without a token are 401 with the challenge naming the metadata and a JSON-RPC error; none is answered |
| `TestMCPRemote_ServesBehindAnotherIssuer` | An MCP server set to another issuer and a public URL with its own path serves its metadata there naming that issuer, names its public metadata URL in the challenge and answers that issuer's token; a token from the example's own issuer or for the default docs URL is 401 |
| `TestMCPRemote_ConfigFromTheEnvironment` | The defaults, the environment, flags over the environment, and a start refused for a URL that is not absolute, an MCP URL without a path or with a query, a keys URL with a user, no scope, an unknown server, a flag on the login server or an extra argument |
| `TestMCPRemote_TokenForOneServerIsRefusedAtAnother` | Bob's docs token is refused by billing with 401 `invalid_token` and billing's challenge, although Bob may use billing; his billing token works there |
| `TestMCPRemote_WrongIssuerIsRefused` | A token signed with the same key, for docs, with the scope, from another issuer, is 401; the same from this issuer passes |
| `TestMCPRemote_ExpiredTokenIsRefused` | A docs token past its lifetime and the leeway is 401 |
| `TestMCPRemote_MissingScopeIs403` | A docs token without `mcp:tools` is 403 `insufficient_scope` naming the scope |
| `TestMCPRemote_ConnectorRules` | A callback on a look-alike host, another host or http, and a name containing the app's, are refused; a connector asking for a secret becomes a public client with PKCE and no logo |
| `TestMCPRemote_RemovedPersonLastsAtMostTheTokenLifetime` | Bob taken off docs: his refresh is refused at once, his billing token keeps working, and his docs token works until it expires and not after |
