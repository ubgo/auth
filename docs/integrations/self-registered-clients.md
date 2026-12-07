# Self-registered clients

You will open client registration to callers with no account, the way AI tools add MCP servers as connectors (`POST /oauth2/register`, RFC 7591), and keep it from being abused or from filling your database: a registration policy decides what may register, budgets bound how many never-used clients may wait, every client records where it came from and when it last got a token, and the scheduled sweep deletes the self-registered clients nobody uses.

Use it on a login server with [`plugin/oauthprovider`](../plugins/oauthprovider.md) whose clients register themselves: `oauthprovider.MCP()`, `AllowUnauthenticatedRegistration()`, or client ID metadata documents. Every rule here is off by default; a server where only you create clients (`CreateClient`, `auth oauth-client create`) needs none of it.

## Before you start

- [oauthprovider › Step 2](../plugins/oauthprovider.md#step-2--register-clients): the ways a client comes to exist.
- [Protect MCP servers](mcp-servers.md): the whole connector flow, with MCP servers in their own processes. This guide is the registration side of it.
- The example is [`examples/connector-registrations`](../../examples/connector-registrations/): a login server with every rule below. `go run ./connector-registrations` in `examples/` serves it on `localhost:8081`; `go test ./connector-registrations` runs the checks below.
- `auth.WithSecret` set: the per-address budget keys its tags with it.

## Step 1 — Open registration and hold it to a policy

`oauthprovider.MCP()` opens registration to callers with no session. On its own, any caller could register any https callback, a confidential client with a secret, a name that passes for one of your apps, a logo and home page your consent page would show, and URLs the provider would fetch. [`RegistrationPolicy(fn)`](ds:block?id=oauthprovider-registrationpolicy-6vk3qw9n) sees every registration that was let in, before the provider's own checks, and may refuse it or rewrite the metadata; [`ConnectorRegistrationPolicy(cfg)`](ds:block?id=connectorregistrationpolicy-kp9m6rmn) builds one for connectors from a [`ConnectorRegistration`](ds:block?id=connectorregistration-ueutcydt):

<!-- ds:block id=connectorreg-rules-3vk8wq2n -->
**connectorRules** · [`examples/connector-registrations/main.go:160-166`](../../examples/connector-registrations/main.go#L160-L166)

```go
var connectorRules = oauthprovider.ConnectorRegistration{
	RedirectHosts:      []string{toolHost},
	AllowLoopback:      true,
	ReservedNames:      []string{appName},
	FoldConfusables:    true,
	RefuseMixedScripts: true,
}
```
<!-- /ds:block hash=501b23 -->

Callbacks only on the AI tool's host, or on the person's own machine with `AllowLoopback`; always a public client with PKCE; a name cleaned of control, bidirectional and zero-width characters and capped in length, kept clear of `ReservedNames` (and of look-alike spellings with `FoldConfusables`, and of mixed Latin, Cyrillic, Greek or Armenian with `RefuseMixedScripts`); no logo, home page, contacts, keys, logout URI or software statement. A configuration that allows no callback fails at start with [`ErrBadConnectorRegistration`](ds:block?id=errbadconnectorregistration-bttzgvm9). [Protect MCP servers › A ready-made policy for connectors](mcp-servers.md#a-ready-made-policy-for-connectors) lists every field and default; client ID metadata documents have their own [`CIMDAllowOrigins`](ds:block?id=cimdalloworigins-kzr7zcr3).

[`TestConnectors_ThePolicyDecidesWhatRegisters`](ds:block?id=testconnectorreg-policy-4wn8kq3d&assert=true):

<!-- ds:block id=testconnectorreg-policy-4wn8kq3d -->
**TestConnectors_ThePolicyDecidesWhatRegisters** · [`examples/connector-registrations/main_test.go:87-97`](../../examples/connector-registrations/main_test.go#L87-L97)

```go
func TestConnectors_ThePolicyDecidesWhatRegisters(t *testing.T) {
	x := newTestApp(t)
	b := x.env.Browser(x.h)
	b.Post("/oauth2/register", oauthprovider.ClientMetadata{Name: "Tool", RedirectURIs: []string{"https://evil.example/callback"}}).Expect(http.StatusBadRequest)
	b.Post("/oauth2/register", oauthprovider.ClientMetadata{Name: "Acme", RedirectURIs: []string{"https://" + toolHost + "/callback"}}).Expect(http.StatusBadRequest)
	b.Post("/oauth2/register", oauthprovider.ClientMetadata{Name: "Аcme", RedirectURIs: []string{"https://" + toolHost + "/callback"}}).Expect(http.StatusBadRequest) // a Cyrillic А
	reg := x.register(t, "Tool")
	if !reg.Public || reg.Secret != "" || !reg.RequirePKCE {
		t.Fatalf("connector = %+v, want a public client with PKCE", reg)
	}
}
```
<!-- /ds:block hash=e02c2d -->

## Step 2 — Budget the clients that wait for their first sign-in

Registration is rate limited per address ([five a minute](ds:block?id=oauthprovider-defaultratelimits-q7v3mx2k) by default; `RateLimit(EndpointRegister, n, window)` sets another), which slows one caller but lets the table grow across hours and instances. Two budgets count, in the database, the self-registered clients nobody owns that never got a token:

<!-- ds:block id=connectorreg-limits-6wq3kn8d -->
**perSource** · [`examples/connector-registrations/main.go:72-82`](../../examples/connector-registrations/main.go#L72-L82)

```go
const (
	// perSource is how many never-used clients one registering address (an
	// IPv6 address by its /64) may have waiting for their first sign-in.
	perSource = 3
	// total is how many may wait in all, from every address.
	total = 500
	// neverUsedTTL is how long a client may wait for its first token.
	neverUsedTTL = 24 * time.Hour
	// idleTTL is how long after its last token a client is kept.
	idleTTL = 90 * 24 * time.Hour
)
```
<!-- /ds:block hash=1975fd -->

- [`MaxUnusedRegistrationsPerSource(n)`](ds:block?id=oauthprovider-maxunusedregistrationspersource-7kd2wm5q): at most `n` from one registering address, an IPv6 address counted by the block `auth.WithIPv6Prefix` sets, a /64 by default. The address is kept only as a keyed tag (HMAC-SHA256 under a key derived from `auth.WithSecret`), never returned by any answer. Behind a proxy, set `authhttp.TrustedProxies` so the address is the caller's.
- [`MaxUnusedRegistrations(n)`](ds:block?id=oauthprovider-maxunusedregistrations-3nv8kq2w): at most `n` in all.
- [`MaxNewRegistrations(n, window)`](ds:block?id=oauthprovider-maxnewregistrations-8rk3vq5m): at most `n` new self-registered clients within the last `window` (a daily total with `24*time.Hour`), used or not; at the cap the window's oldest never-used client makes room, and a registration is refused only when every client of the window is used or in use. A client registered before the window counts for nothing and is never evicted by it. [`TestRegistrationWindow_EvictsTheWindowsOldestUnused`](ds:block?id=testregistrationwindow-evicts-2pw7kq4n&assert=true), [`TestRegistrationWindow_UsedClientsCountAndRefuse`](ds:block?id=testregistrationwindow-refuses-6nv3wk8q&assert=true), [`TestRegistrationWindow_OlderClientsNeitherCountNorGo`](ds:block?id=testregistrationwindow-older-9kw2mv5r&assert=true) and [`TestRegistrationWindow_ParallelRegistrationsNeverExceedIt`](ds:block?id=testregistrationwindow-parallel-4qm8vk2w&assert=true) pin it on every engine.

At a budget the registration is not refused: the oldest never-used client makes room, the address's own first, so a caller that floods evicts mostly its own clients. A client someone owns, one that got a token, or one in the middle of a sign-in (an unspent code) is never counted or evicted. When nothing can go, the answer is [`ErrRegistrationLimit`](ds:block?id=oauthprovider-errregistrationlimit-6qw2nk8v) (`temporarily_unavailable`, 429). The count, the eviction and the insert are one transaction under a lock row every instance takes, so the budgets hold with any number of instances. Registrations by a signed-in person or with an initial access token make owned clients and are not counted.

[`TestConnectors_TheBudgetEvictsTheOldestWaiting`](ds:block?id=testconnectorreg-budget-7kq2wn5v&assert=true) registers one connector more than the per-address budget:

<!-- ds:block id=testconnectorreg-budget-7kq2wn5v -->
**TestConnectors_TheBudgetEvictsTheOldestWaiting** · [`examples/connector-registrations/main_test.go:105-132`](../../examples/connector-registrations/main_test.go#L105-L132)

```go
func TestConnectors_TheBudgetEvictsTheOldestWaiting(t *testing.T) {
	x := newTestApp(t)
	used := x.register(t, "Used tool")
	x.use(t, used.ClientID)
	var waiting []string
	for i := range perSource + 1 {
		x.env.Clock.Advance(time.Minute)
		waiting = append(waiting, x.register(t, fmt.Sprintf("Tool %d", i)).ClientID)
	}

	got, err := x.waitingClients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ids(got), waiting[1:]) {
		t.Fatalf("waiting clients = %v, want %v", ids(got), waiting[1:])
	}
	if len(x.swept) != 1 || x.swept[0].ClientID != waiting[0] || x.swept[0].Rule != oauthprovider.ClientSweepEvicted {
		t.Fatalf("swept = %+v, want the oldest waiting client evicted", x.swept)
	}
	all, err := x.provider.ListClients(context.Background(), oauthprovider.ClientQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(ids(all.Clients), used.ClientID) {
		t.Fatal("a client that got a token is never evicted")
	}
}
```
<!-- /ds:block hash=4d8e28 -->

## Step 3 — Know where each client came from and when it was last used

Every client carries a `ClientOrigin`, written once when it is stored (and, for a client stored before origins were recorded, once by [`AdoptClient`](ds:block?id=oauthprovider-adoptclient-4nq7kw2v)): [`operator`](ds:block?id=oauthprovider-clientoriginoperator-5qw8nv2k) for the ones you made, [`registration`](ds:block?id=oauthprovider-clientoriginregistration-8kd3mw7x) for dynamic registration, [`cimd`](ds:block?id=oauthprovider-clientorigindocument-2vn6qk9d) for a client ID metadata document, `discovered` for an extension's discoverer, and [`unknown`](ds:block?id=oauthprovider-clientoriginunknown-7hx4pd3w) for a row stored before the column existed, which is never cleaned up. `Client.LastUsedAt` is when a token was last issued to it, written at most once per [`ClientLastUsedWriteInterval`](ds:block?id=oauthprovider-clientlastusedwriteinterval-6tq3vn8w) ([five minutes](ds:block?id=oauthprovider-defaultclientlastusedwriteinterval-4mv9kq2t) by default). Neither appears in any answer a client or an owner reads.

[`ListClients`](ds:block?id=oauthprovider-listclients-7vk2nq4w) lists stored clients by origin, with a never-used filter and pages, for your own tooling (a plain Go method, never a route):

<!-- ds:block id=connectorreg-waitingclients-2kq7wn4v -->
**app.waitingClients** · [`examples/connector-registrations/main.go:230-236`](../../examples/connector-registrations/main.go#L230-L236)

```go
func (a *app) waitingClients(ctx context.Context) ([]oauthprovider.Client, error) {
	page, err := a.provider.ListClients(ctx, oauthprovider.ClientQuery{
		Origins:   []oauthprovider.ClientOrigin{oauthprovider.ClientOriginRegistration, oauthprovider.ClientOriginDocument},
		NeverUsed: true,
	})
	return slices.Clip(page.Clients), err
}
```
<!-- /ds:block hash=0cd5c5 -->

From the shell: `myapp auth oauth-client list --origin registration --never-used`; `list` alone shows every client's origin and last use.

### Moving clients from an older store

An app that takes over the database of an older login service, or upgrades one that ran dynamic registration before origins were recorded, finds its AI tools' clients reading `unknown`: the sweep, the budgets and the self-registered filters never touch them, so they look like your own apps. The move usually knows better (the old service's own tables say which clients registered themselves, and its tokens say when each last got one). Record it once per client with [`AdoptClient(ctx, clientID, ClientAdoption{Origin, LastUsedAt})`](ds:block?id=oauthprovider-adoptclient-4nq7kw2v), a Go method for your migration, never a route: `Origin` is `ClientOriginRegistration` (or `ClientOriginDocument`) for a client that registered itself, `LastUsedAt` the last token time the old service knows, or nil. It returns whether anything was written.

- A client of `unknown` origin gets the origin and the last use; from then on it is swept, counted and listed like any client that registered itself.
- A client that already has that origin keeps it and only a later last use is written, so running the move twice changes nothing (`changed` is false).
- A client with another origin is [`ErrClientOriginSet`](ds:block?id=oauthprovider-errclientoriginset-7wn3kq8d) and nothing is written: a recorded origin never changes.
- The last use only moves forward (an older time never hides a token issued since), at the database's precision (microseconds); a time after now is written as now, since the old service's clock may run ahead. `nil` leaves it as stored, and a never-used adopted client meets `SweepNeverUsedClients` counted from the day it was created.
- `ErrBadClientOrigin` for `unknown`, `""` or a value outside `ClientOriginValues`; `ErrClientNotFound` for an unknown client; `ErrForbidden` for a trusted client. A store of your own must be a `ClientUseStore` whose `UpdateClient` writes `ClientFieldOrigin` (`ClientUpdate.Apply` does); one that does not know the field fails the call with `ErrBadClientField` and writes nothing.

Adopt before the first sweep runs with the rules on, or with a dry run first (`auth oauth-client sweep --dry-run`): a never-used client registered long ago is deleted at the next sweep once it is adopted. [`TestClientAdopt_AnOldClientJoinsTheSweep`](ds:block?id=testclientadopt-sweep-6kw3nq8v&assert=true), [`TestClientAdopt_ARecordedOriginNeverChanges`](ds:block?id=testclientadopt-origin-3vq8kw5n&assert=true), [`TestClientAdopt_LastUseNeverMovesBack`](ds:block?id=testclientadopt-lastuse-8nm2wq4k&assert=true) and [`TestClientAdopt_Refusals`](ds:block?id=testclientadopt-refusals-5wk9mv2q&assert=true) pin each rule on every engine.

The old service may also have left client links: one that declared its MCP servers in code (`ProtectedResource`) and linked each client it made to them (`RegistrationDefaultResources` links every client it creates, apps included). Before your app has a row for those servers, `ClientResourceLinks` lists such a link with an empty `Resource`; [`ClientLinked(ctx, clientID, identifier)`](ds:block?id=oauthprovider-clientlinked-5tq8wn2v) answers for one server's identifier in every case, so the move can say which links it keeps and remove the ones your app would not grant (`UnlinkClient`). [`TestClientLinked_SeesLinksToResourcesWithoutARow`](ds:block?id=testclientlinked-norow-3kv9wq7m&assert=true) pins it on every engine.

## Step 4 — Clear out the clients nobody uses

Two rules delete self-registered clients (`registration` or `cimd`) that nobody owns:

- [`SweepNeverUsedClients(ttl)`](ds:block?id=oauthprovider-sweepneverusedclients-3kx7wq5m): no token in `ttl` since it registered.
- [`SweepIdleClients(ttl)`](ds:block?id=oauthprovider-sweepidleclients-8nv4kd2q): its last token is older than `ttl`. A dormancy guard holds this rule back when no self-registered client got a token within `ttl`, so a service that was off for a month comes back without deleting every connector.

Both keep a client with a live token or an unspent code, refuse a TTL under [`MinClientSweepTTL`](ds:block?id=oauthprovider-minclientsweepttl-9wd2kv6n), and delete each client with its codes, tokens, consents and resource links in a transaction of its own. They run from `auth.Sweep` (your scheduled job or `auth sweep`), from [`SweepClients(ctx, ClientSweepOptions{DryRun})`](ds:block?id=oauthprovider-sweepclients-2qm8wk5v) and from `auth oauth-client sweep [--dry-run]`: one code path. [`OnClientSwept(fn)`](ds:block?id=oauthprovider-onclientswept-5pw2mx8k) hears each deletion once it commits, by a rule or by a budget's eviction, which is where your audit log goes. The example's provider options, with the policy, the budgets and the rules:

<!-- ds:block id=connectorreg-provideroptions-8nm4wk5q -->
**app.providerOptions** · [`examples/connector-registrations/main.go:186-205`](../../examples/connector-registrations/main.go#L186-L205)

```go
func (a *app) providerOptions(policy oauthprovider.RegistrationPolicyFunc) []oauthprovider.Option {
	return []oauthprovider.Option{
		oauthprovider.Issuer(baseURL),
		oauthprovider.LoginPage("/login"),
		oauthprovider.ConsentPage("/consent"),
		oauthprovider.MCP(),
		oauthprovider.RegistrationPolicy(policy),
		oauthprovider.MaxUnusedRegistrationsPerSource(perSource),
		oauthprovider.MaxUnusedRegistrations(total),
		oauthprovider.SweepNeverUsedClients(neverUsedTTL),
		oauthprovider.SweepIdleClients(idleTTL),
		oauthprovider.OnClientSwept(func(_ context.Context, c oauthprovider.SweptClient) {
			if a.swept != nil {
				a.swept(c)
				return
			}
			log.Printf("client %s (%q, %s) deleted: %s", c.ClientID, c.Name, c.Origin, c.Rule)
		}),
	}
}
```
<!-- /ds:block hash=9651d2 -->

[`TestConnectors_TheSweepClearsWhatNobodyUses`](ds:block?id=testconnectorreg-sweep-9vm3kw2q&assert=true) moves the clock: a dry run reports the never-used client and deletes nothing, the sweep deletes it a day later, and 90 days after its last token the idle client goes too.

## Try it

```sh
cd examples
go run ./connector-registrations
```

```sh
curl -s -X POST localhost:8081/oauth2/register -H 'Content-Type: application/json' \
  -d '{"client_name":"Tool","redirect_uris":["https://tool.example/callback"],"token_endpoint_auth_method":"client_secret_basic"}'
curl -s -X POST localhost:8081/oauth2/register -H 'Content-Type: application/json' -d '{"client_name":"Tool","redirect_uris":["https://evil.example/callback"]}'
curl -s -X POST localhost:8081/oauth2/register -H 'Content-Type: application/json' -d '{"client_name":"ACME","redirect_uris":["https://tool.example/callback"]}'
```

The tool asked for a secret and was registered as a public client with PKCE; another host and a name passing for the app's own were refused:

```text
{"client_name":"Tool","redirect_uris":["https://tool.example/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","scope":"","client_id":"oac_mg4z3g3hzklagf2egh554xqt","public":true,"skip_consent":false,"require_pkce":true,"introspect_any":false,"enable_end_session":false,"disabled":false,"created_at":"2026-12-07T09:15:57.425860688Z","updated_at":"2026-12-07T09:15:57.425860688Z","client_id_issued_at":1796634957,"client_secret_expires_at":0}
{"error":"invalid_redirect_uri","error_description":"A redirect URI is not an absolute https URL, a loopback http URL or a private-use scheme, or carries a fragment."}
{"error":"invalid_client_metadata","error_description":"The client metadata is not valid."}
```

```sh
go test -v ./connector-registrations
```

```text
--- PASS: TestConnectors_ThePolicyDecidesWhatRegisters (0.14s)
--- PASS: TestConnectors_TheBudgetEvictsTheOldestWaiting (0.13s)
--- PASS: TestConnectors_TheSweepClearsWhatNobodyUses (0.15s)
PASS
ok  	github.com/ubgo/auth/examples/connector-registrations	0.444s
```

## What can go wrong

| Symptom | Cause | Fix |
|---|---|---|
| `auth.New` refuses `MaxUnusedRegistrationsPerSource` | No `auth.WithSecret` | Set the app's secret |
| `auth.New` refuses a budget or a sweep rule | A store of your own (`WithStore`): budgets need the plugin's tables, the sweep a `ClientUseStore` | Use the plugin's tables, or implement `ClientUseStore` for the sweep |
| Every registration from one office counts against one budget | They share one address (or one IPv6 /64, or the block `auth.WithIPv6Prefix` sets), or the proxy's address is seen | `authhttp.TrustedProxies` behind a proxy; raise the per-address budget for a known network |
| Registrations answer `temporarily_unavailable` (429) | The budget is full of clients in the middle of a sign-in, or owned ones | Raise the budget; run the sweep |
| A connector people use was deleted | Its last token is older than the idle TTL | Lengthen `SweepIdleClients`; tokens refreshed by the tool keep it in use |
| Old clients from before the upgrade are never swept | Their origin is `unknown` | Record the origin of the ones that registered themselves with `AdoptClient` ([Moving clients from an older store](#moving-clients-from-an-older-store)), or delete them yourself after checking `ListClients` |
| `AdoptClient` answers `ErrClientOriginSet` | The client's origin was recorded already, as another one | Nothing to do for that client: a recorded origin never changes |

## Next

- [Protect MCP servers](mcp-servers.md): access rules per person and server, token audiences, removing a person.
- [oauthprovider › Step 14](../plugins/oauthprovider.md#step-14--decide-who-may-use-each-client): who may use each client.
- [CLI](cli.md): `auth oauth-client list`, `sweep` and the other operator commands.
