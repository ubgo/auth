# Self-registered clients: policy, budgets, last use and clean-up

A login server that AI tools register themselves with, the way MCP connectors do: `POST /oauth2/register` with no session. Open registration is held to four rules: a registration policy decides what may register, budgets bound how many never-used clients may wait, every client records its origin and its last use, and the scheduled sweep deletes the self-registered clients nobody uses.

The guide is [Self-registered clients](../../docs/integrations/self-registered-clients.md); [mcp-remote-server](../mcp-remote-server) is the whole connector flow with MCP servers in their own processes.

## Run it

```sh
cd examples
go run ./connector-registrations
```

It creates `connector-registrations.db` (SQLite) in the current directory and listens on `http://localhost:8081`. Set `AUTH_SECRET` (32 bytes or more) to keep the per-address registration tags across restarts. The sweep runs every hour and logs each client it deletes. Run the tests with `go test ./connector-registrations`.

## Walkthrough

An AI tool registers itself. It asked for a client secret; the policy makes it a public client with PKCE:

```sh
curl -s -X POST localhost:8081/oauth2/register -H 'Content-Type: application/json' \
  -d '{"client_name":"Tool","redirect_uris":["https://tool.example/callback"],"token_endpoint_auth_method":"client_secret_basic"}'
```

```json
{"client_name":"Tool","redirect_uris":["https://tool.example/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","scope":"","client_id":"oac_mg4z3g3hzklagf2egh554xqt","public":true,"skip_consent":false,"require_pkce":true,"introspect_any":false,"enable_end_session":false,"disabled":false,"created_at":"2026-12-07T09:15:57.425860688Z","updated_at":"2026-12-07T09:15:57.425860688Z","client_id_issued_at":1796634957,"client_secret_expires_at":0}
```

A callback on another host, and a name passing for the app's own, are refused:

```sh
curl -s -X POST localhost:8081/oauth2/register -H 'Content-Type: application/json' -d '{"client_name":"Tool","redirect_uris":["https://evil.example/callback"]}'
curl -s -X POST localhost:8081/oauth2/register -H 'Content-Type: application/json' -d '{"client_name":"ACME","redirect_uris":["https://tool.example/callback"]}'
```

```json
{"error":"invalid_redirect_uri","error_description":"A redirect URI is not an absolute https URL, a loopback http URL or a private-use scheme, or carries a fragment."}
{"error":"invalid_client_metadata","error_description":"The client metadata is not valid."}
```

Registration is also rate limited per address (five a minute by default), before any budget is reached:

```text
INFO auth: rate rule exceeded op=oauthprovider.register key=ip limit=5 window=1m0s action=block outcome=blocked
```

## What the tests check

- `TestConnectors_ThePolicyDecidesWhatRegisters`: another host, the reserved name and a look-alike with a Cyrillic letter are refused; what registers is public with PKCE.
- `TestConnectors_TheBudgetEvictsTheOldestWaiting`: one address registers one connector more than its budget of three; the oldest that never got a token is evicted (`OnClientSwept` hears the rule `evicted`), `ListClients` shows the three still waiting, and a client that got a token is never counted or evicted.
- `TestConnectors_TheSweepClearsWhatNobodyUses`: a day later a dry run reports the never-used client and deletes nothing; `auth.Sweep` deletes it (`never_used`); 90 days after its last token the idle client goes too (`idle`), while a client still in use keeps the dormancy guard open.

## What this used

- [`plugin/oauthprovider`](https://pkg.go.dev/github.com/ubgo/auth/plugin/oauthprovider): `MCP`, `RegistrationPolicy`, `ConnectorRegistrationPolicy`, `MaxUnusedRegistrationsPerSource`, `MaxUnusedRegistrations`, `SweepNeverUsedClients`, `SweepIdleClients`, `OnClientSwept`, `ListClients`, `SweepClients`, `IssueTokens`
- [`auth`](https://pkg.go.dev/github.com/ubgo/auth): `WithSecret`, `Sweep`
