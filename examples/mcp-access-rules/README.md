# MCP access rules: who may reach which MCP server

One login server for two MCP servers, docs and billing. MCP clients register themselves, so each person who adds a connector gets a new client nobody knew before, and a rule per client (`ClientAccess`) cannot say who may reach which server: it either refuses everyone or lets every self-registered client in for everyone. `oauthprovider.AccessRule` gets the whole request, the resources the token is for among it, and `ResourceAllowList` turns a list per resource into the rule. Here Alice may use docs, Bob docs and billing. The lists are a table of the app's own, read on every request, so the operator's `allow` and `deny` count at the next code, token and token check with no restart; `deny` also revokes the tokens already issued for that server (`RevokeUserForResource`), and each refusal lands in the audit log with the client, the resource and the person.

The guide is [docs/plugins/oauthprovider.md](../../docs/plugins/oauthprovider.md), "Who may reach which resource, when clients register themselves"; the audit fields are in [docs/plugins/audit.md](../../docs/plugins/audit.md), Step 2. The provider itself (registration, consent, PKCE, introspection) is walked through in [oauth-provider](../oauth-provider).

## Run it

```sh
cd examples
export AUTH_SECRET=$(openssl rand -base64 32)
export JWT_SIGNING_KEY=$(openssl rand 32 | basenc --base64url | tr -d =)
go run ./mcp-access-rules
```

```text
2026/12/02 07:49:30 login server on http://localhost:8081; MCP servers at http://localhost:8081/mcp/docs and http://localhost:8081/mcp/billing
```

It creates `mcp-access-rules.db` (SQLite) with the first lists: alice@example.com on docs, bob@example.com on docs and billing. The two MCP servers are routes of the same program, each a resource of its own. Keep both variables for the operator's commands in another terminal. Mail is printed to the log instead of sent. Run the tests with `go test ./mcp-access-rules`.

## Walkthrough

Alice signs up and verifies her address from the mailed link (the log prints it); a list matches verified addresses only. Her MCP client registers itself, with no session:

```sh
curl -s -c alice.txt -X POST localhost:8081/auth/password/sign-up -H 'Origin: http://localhost:8081' -d '{"identifier":"alice@example.com","password":"correct horse battery staple","name":"Alice"}' > /dev/null
curl -s -b alice.txt -X POST localhost:8081/auth/email/verify -H 'Origin: http://localhost:8081' -d '{"token":"ZXVWe0hgFnZ1n5QIpwAKivQdmj37m71c2XMZrw9ZvjY"}'
curl -s -X POST localhost:8081/oauth2/register -H 'Content-Type: application/json' -d '{"client_name":"Alice'"'"'s MCP client","redirect_uris":["http://127.0.0.1:33418/callback"],"token_endpoint_auth_method":"none","application_type":"native","scope":"openid offline_access mcp:tools"}'
```

```json
{"email":"alice@example.com"}
{"client_name":"Alice's MCP client","redirect_uris":["http://127.0.0.1:33418/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","scope":"openid offline_access mcp:tools","application_type":"native","client_id":"oac_6mnkya52p2mdzuqwm73k3axo","public":true,"skip_consent":false,"require_pkce":true,"introspect_any":false,"enable_end_session":false,"disabled":false,"created_at":"2026-12-02T07:49:31.993087467Z","updated_at":"2026-12-02T07:49:31.993087467Z","client_id_issued_at":1796197771,"client_secret_expires_at":0}
```

The client asks for the docs server. Signed in, Alice lands on the consent page; her yes gives the client a code:

```sh
CLIENT=oac_6mnkya52p2mdzuqwm73k3axo
VERIFIER=$(openssl rand -hex 32)
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | basenc --base64url | tr -d =)
authorize() {
  curl -s -b alice.txt -o /dev/null -w '%{redirect_url}\n' -G localhost:8081/oauth2/authorize \
    --data-urlencode response_type=code --data-urlencode client_id=$CLIENT --data-urlencode redirect_uri=http://127.0.0.1:33418/callback \
    --data-urlencode 'scope=openid offline_access mcp:tools' --data-urlencode state=st \
    --data-urlencode code_challenge=$CHALLENGE --data-urlencode code_challenge_method=S256 --data-urlencode resource=$1
}
LOCATION=$(authorize http://localhost:8081/mcp/docs)
curl -s -b alice.txt -X POST localhost:8081/auth/oauthprovider/consent -H 'Origin: http://localhost:8081' -H 'Content-Type: application/json' -d "{\"oauth_query\":\"${LOCATION#*\?}\",\"accept\":true}"
```

```json
{"redirect_to":"http://127.0.0.1:33418/callback?code=uboc_vdT18MF3b46mSnZrwW7Fvya-QtdGzOFn61xMda6t0IA&iss=http%3A%2F%2Flocalhost%3A8081&state=st"}
```

The code becomes a token for docs. The docs server answers it; billing does not accept it:

```sh
exchange() {
  curl -s -X POST localhost:8081/oauth2/token -d grant_type=authorization_code -d code=$1 -d redirect_uri=http://127.0.0.1:33418/callback -d code_verifier=$VERIFIER -d client_id=$CLIENT
}
exchange uboc_vdT18MF3b46mSnZrwW7Fvya-QtdGzOFn61xMda6t0IA   # {"access_token":"…","token_type":"Bearer",…}; keep access_token as $TOKEN
curl -s -X POST localhost:8081/mcp/docs -H "Authorization: Bearer $TOKEN"
curl -s -o /dev/null -w '%{http_code}\n' -X POST localhost:8081/mcp/billing -H "Authorization: Bearer $TOKEN"
```

```text
{"server":"http://localhost:8081/mcp/docs","user_id":"usr_2d6fyteleo4wsnmuqlwld3ig","client_id":"oac_6mnkya52p2mdzuqwm73k3axo"}
401
```

Asking for billing, she is sent to the no-access page: no code, no token:

```sh
authorize http://localhost:8081/mcp/billing | cut -d'?' -f1
```

```text
http://localhost:8081/no-access
```

Her client gets a second code for docs (consent is remembered, so the redirect goes straight to the client). Before it is redeemed, the operator takes her off docs:

```sh
authorize http://localhost:8081/mcp/docs   # http://127.0.0.1:33418/callback?code=uboc_x-MKFFzPGo_jIdD5q2Bv7kD86Mtl-SPJg6K6_wmRTK4&…
go run ./mcp-access-rules deny alice@example.com docs
```

```text
alice@example.com may no longer use http://localhost:8081/mcp/docs; tokens revoked: 1
```

The token she held stops working, and the waiting code is refused at the token endpoint:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST localhost:8081/mcp/docs -H "Authorization: Bearer $TOKEN"
exchange uboc_x-MKFFzPGo_jIdD5q2Bv7kD86Mtl-SPJg6K6_wmRTK4
```

```text
401
{"error":"invalid_grant","error_description":"The grant is invalid, expired, revoked, or was issued to another client."}
```

Nobody is signed in at the token endpoint, yet the audit row of that refusal names the person, her client and the server:

```sh
go run ./mcp-access-rules refusals
go run ./mcp-access-rules allow alice@example.com docs
```

```text
2026-12-02T07:49:32Z  alice@example.com  client=oac_6mnkya52p2mdzuqwm73k3axo  resources=http://localhost:8081/mcp/docs  oauthprovider.invalid_grant
alice@example.com may use http://localhost:8081/mcp/docs
```

## How it works

- `resourceRule` is `oauthprovider.AccessRule(oauthprovider.ResourceAllowList(a.allowList))`. `allowList` reads one server's addresses from the app's `mcp_access` table on the connection `a.Conn(ctx)` returns; a server with no row, and a read that fails, let nobody in. Every resource of a request must allow the person, so asking for docs and billing together is refused whole for Alice.
- The provider asks the rule at authorize, continue, consent, the code's issue, the code exchange, a refresh and every token check (`RequireToken`, introspection). A browser step sends a refused person to `NoAccessPage`; the token endpoint answers `invalid_grant`, never a hint of which resources exist.
- Each MCP server is `op.RequireToken(oauthprovider.RequireOptions{Resource: …})`: it accepts only a token issued for itself.
- `deny` deletes the list row and calls `RevokeUserForResource` in one `a.Tx`. The rule alone already stops the next code, refresh and token check; revoking the stored tokens also ends a JWT access token at a resource server that checks signatures by itself. A token issued for both servers is revoked whole.
- `refusals` reads the audit log. The provider annotates a refusal with the client, the resources and the person (`auth.AnnotationClient`, `AnnotationResources`, `AnnotationSubject`), and the audit plugin stores them as `ClientID`, `Resources` and, where nobody is signed in, `SubjectID`. A refusal at authorize is a redirect to the no-access page: a read that succeeded, which the audit log does not record by default. The provider writes it to the app's log instead (`oauthprovider: access rule refused`, with the client, the person, the stage and the resources).
- The jwt plugin is wired with `jwt.SignOnly()`: it signs the provider's tokens and serves no route of its own, since the provider publishes the keys at `/oauth2/jwks`.

## What the tests prove

| Test | What it checks |
|---|---|
| `TestAccessRule_EachPersonReachesOnlyTheirServers` | Alice's docs token works at docs and is refused at billing; her request for billing, and for both, ends on the no-access page; Bob's one token reaches both servers |
| `TestAccessRule_RefusalsNameTheClientTheResourceAndThePerson` | A code held when access is withdrawn is refused, and the audit row names Alice, her self-registered client and the docs server; after `allow` she gets a token again |
| `TestAccessRule_DenyOneServerLeavesTheOther` | `deny` for billing revokes Bob's billing token and leaves his docs token working; an address nobody has is taken off the list with nothing to revoke |
