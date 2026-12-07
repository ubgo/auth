# Transactions

Your app often needs to write its own rows in the same transaction as a sign-up: a workspace, a profile, a subscription. This page explains `a.Tx` from the app's side, what the library does inside a transaction, and when effects and messages leave.

## Before you start

- [Plugins and the pipeline](plugins-and-pipeline.md), steps 6 to 8: a mutation runs in one transaction, and its effects and messages wait for the commit.
- The example is [`examples/saas-workspace`](../../examples/saas-workspace): every new user gets a workspace, or neither exists.

## Step 1 — Why the library owns begin and commit

A verify mail must go out only after the data it refers to is committed, and an operation's cookie must reach the client only if its session exists. If the app began and committed its own `*sql.Tx` and handed it to the library, the library could not know when to send, and an app that forgot one extra call would silently never send a verify link. So the library opens the transaction, and the careless path is the correct one: every library call made with the `ctx` the callback receives joins it, the app writes its own rows with the `tx` it receives, and messages go out after the commit.

<!-- ds:block id=core-tx-7y49gnwg -->
**Auth.Tx** · [`tx.go:41-72`](../../tx.go#L41-L72)

```go
func (a *Auth) Tx(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if st := txFrom(ctx); st != nil {
		return fn(ctx, st.tx)
	}
	if a.db == nil {
		return ErrNoDatabase
	}
	// The transaction begins with the context that will carry it, so a
	// PoolGuard wrapping the pool learns which connection holds it.
	st := &txState{}
	txCtx := context.WithValue(ctx, txKey{}, st)
	tx, err := a.db.BeginTx(txCtx, nil)
	if err != nil {
		return fmt.Errorf("auth: begin transaction: %w", err)
	}
	st.tx = tx
	defer st.runAfterEnd(ctx)
	if err := fn(txCtx, tx); err != nil {
		_ = tx.Rollback() // the fn error is the one worth reporting
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("auth: commit: %w", err)
	}
	st.mu.Lock()
	work := st.afterCommit
	st.mu.Unlock()
	for _, w := range work {
		w(ctx)
	}
	return nil
}
```
<!-- /ds:block hash=5e2d1e -->

Check: the function signature is `func(ctx context.Context, tx *sql.Tx) error`; `tx` is a plain `database/sql` transaction on the same connection, for your own statements.

## Step 2 — Write your rows next to the library's

Call a plugin's Go API inside the callback with the callback's `ctx`, then write your row with `tx`. An error from the callback rolls everything back: the user, the identity, the pending verify mail, your row.

<!-- ds:block id=saas-signup-nw9pz4mq -->
**signup** · [`examples/saas-workspace/main.go:189-214`](../../examples/saas-workspace/main.go#L189-L214)

```go
func signup(ctx context.Context, a *auth.Auth, pw *password.Plugin, in signupRequest) (signupResponse, error) {
	name := strings.TrimSpace(in.Workspace)
	if name == "" {
		return signupResponse{}, errWorkspaceName
	}
	var out signupResponse
	err := a.Tx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		res, err := pw.SignUp(ctx, password.SignUpRequest{Identifier: in.Email, Password: in.Password, Name: in.Name})
		if err != nil {
			return err
		}
		id, err := a.NewID(workspaceIDPrefix)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, insertWorkspace, id, name, res.User.ID); err != nil {
			if auth.IsUniqueViolation(err) {
				return errWorkspaceTaken
			}
			return err
		}
		out = signupResponse{User: res.User, Workspace: Workspace{ID: id, Name: name}}
		return nil
	})
	return out, err
}
```
<!-- /ds:block hash=ee37ed -->

A `Tx` inside a `Tx` joins the outer one; only the outermost commits. A library operation called from your callback (`pw.SignUp`) is itself a mutation that would open a transaction, so it joins yours instead.

Check: in the example, a second sign-up with a workspace name that already exists hits the app's unique index; afterwards `select count(*) from auth_user` is still 1 and the log holds no mail for the second user.

```text
users|1
identities|alice@example.com
ws_caqrskty6q4wjjioioogfzjp|Acme|usr_ke4yfxv4xvpuqzzjdy5zcfmo
```

## Step 3 — Effects and messages wait for the outermost commit

An operation records effects (issue a session, clear it, redirect) rather than writing headers. The transport applies them after the call, but only once the data they describe is committed: a call inside your `a.Tx` hands its effects to the request when your transaction commits, and never when it rolls back. Without this, a rolled-back sign-up would still set a cookie naming a session that does not exist, replacing the browser's valid one. Messages behave the same way through `a.AfterCommit`.

<!-- ds:block id=core-aftercommit-s8ap3vuj -->
**Auth.AfterCommit** · [`tx.go:118-127`](../../tx.go#L118-L127)

```go
func (a *Auth) AfterCommit(ctx context.Context, fn func(context.Context)) {
	st := txFrom(ctx)
	if st == nil {
		fn(ctx)
		return
	}
	st.mu.Lock()
	st.afterCommit = append(st.afterCommit, fn)
	st.mu.Unlock()
}
```
<!-- /ds:block hash=56fb72 -->

<!-- ds:block id=core-effect-t9y8u9f5 -->
**Effect** · [`effects.go:87-115`](../../effects.go#L87-L115)

```go
type Effect struct {
	Kind      EffectKind
	Token     Token
	ExpiresAt time.Time
	URL       string
	Transient bool
	Value     string
	// UserID and SessionID name the session an EffectIssueSession is for,
	// set by IssueSessionOf; IssueSession leaves them empty. Transports do
	// not need them; an audit hook reading RequestEffects does, since a
	// public sign-in's Call has no User.
	UserID    string
	SessionID string
	// Name is the response header an EffectHeader sets, or the plugin
	// cookie an EffectCookie sets.
	Name string
	// CrossSite asks the transport to send an EffectCookie with a
	// cross-site request too (authhttp: SameSite=None, still Secure and
	// HttpOnly): Effects.SetCrossSiteCookie.
	CrossSite bool
	// Replaces is set on an EffectIssueSession whose token takes the place
	// of the one the request presented, for the same sign-in: a refresh
	// that changed the token (WithTokenRotation, a resealed stateless
	// token), a second-factor promotion, a completed session task. A
	// multi-session transport then drops the old token instead of keeping
	// it as another account on the device, where it would come back as a
	// replaced token and, under WithTokenRotation, revoke the session.
	Replaces bool
}
```
<!-- /ds:block hash=37b8cf -->

Your own after-commit work goes through the same hook: register a function with `a.AfterCommit(ctx, fn)` inside the callback and it runs after the commit, at once when `ctx` has no transaction, and never after a rollback.

Check: the 409 for the duplicate workspace carries no `Set-Cookie`, and the sign-up's verify mail appears in the log only for the user that exists.

## Step 4 — Work that must survive a failure

Some writes must land even when the call fails: counting a wrong guess, where the failure is the thing to count. `a.AfterTx` runs a function when the transaction ends either way, with a context that has no transaction, so the function writes on the database handle. The core's one-time codes count attempts this way (and keep a concurrent guess at the same code from being compared until the count has landed), and `examples/plugin-hooks` counts sign-in attempts with it.

<!-- ds:block id=core-aftertx-4qx8tmhm -->
**Auth.AfterTx** · [`tx.go:136-145`](../../tx.go#L136-L145)

```go
func (a *Auth) AfterTx(ctx context.Context, fn func(context.Context)) {
	st := txFrom(ctx)
	if st == nil {
		fn(ctx)
		return
	}
	st.mu.Lock()
	st.afterEnd = append(st.afterEnd, fn)
	st.mu.Unlock()
}
```
<!-- /ds:block hash=49c042 -->

Check: a wrong password still increments the attempt counter although the sign-in's transaction rolled back.

## Step 5 — Reads and writes outside a transaction

Outside `a.Tx`, every library call runs on the database handle in its own statement, and a mutation called through the pipeline opens its own transaction. Plugins' writes always go through the connection for `ctx` (`a.Exec`, `a.One`, `a.Each`), so they join whatever transaction is open; a plugin that wrote through `a.DB()` directly would escape the rollback, and the library's own tests keep its plugins from doing that.

Non-SQL session stores (memory, Redis) join no transaction: a sign-up that rolls back after creating its session leaves that session in the store with a token nobody holds, until it expires. The default SQL store has no such gap.

Check: with the default store, `select count(*) from auth_session` after the failed sign-up above is 0.

## Step 6 — Hooks run inside the transaction

A transaction holds one connection from the pool for as long as it is open. Every function of yours that the library calls while it is open gets a `ctx` that carries it, and must use that connection: read and write through [`a.Conn(ctx)`](ds:block?id=core-conn-5kq2wn8x), which returns the open transaction (a `sqlb.DBTX`: `QueryContext` and `ExecContext`, which `*sql.DB` and `*sql.Tx` both have) or the pool when there is none; or build the statement with sqlb and run it with [`a.One`](ds:block?id=core-one-gc295a2p), [`a.Each`](ds:block?id=core-each-h7cmxjbg) or [`a.Exec`](ds:block?id=core-exec-yaek8r9j), which pick the same connection; or call the library's Go API with that `ctx`. A store of the app's that serves both hooks and other code takes the `*auth.Auth` and calls `Conn(ctx)` per query rather than holding an `*sql.DB`. Never reach for an `*sql.DB` of your own there, not even for a read.

Why: such a read asks the pool for a second connection while the first is held. With a pool of N connections, N requests that arrive together each hold one and wait for another, none is ever returned, and every request hangs until its context ends (never, behind a server with no write timeout). A token endpoint called by many apps at once, or a sign-in page after a deploy, is exactly that load. On SQLite the second connection also waits on the writer's lock. And the read sees only committed data, not the rows the same call has just written.

A check that calls another service (a captcha provider, a fraud score) is an `OperationHook.Precheck`, never a `Before`: `Precheck` runs after the rate limits, the origin check, the session requirement and the decoding of the input, and before the transaction opens, so the round trip holds no connection; the captcha plugin is one. Inside the transaction each such call would hold a connection for the whole round trip, and a flood of the very requests the check exists to shed would exhaust the pool.

Which functions this covers. A `Mutation` (every `POST`) runs whole inside one transaction, so does everything it calls once the input is decoded: `OperationHook.Before` and `After`, data hooks (which also receive the handle), and every hook a plugin calls on its way. Some flows open their own transaction even when they are served as `GET`. The ones an app most often fills in:

| Hook | Runs inside the transaction |
| --- | --- |
| [`auth.OperationHook`](ds:block?id=core-operationhook-e9d2av55) `Before`, `After` | for a `Mutation`; `Precheck` runs before it opens and `Finally` after it ended |
| `oauth.ValidateProfile`, `oauth.OnResolved` | on every OAuth flow, the `GET` callback included (the plugin opens one) |
| `oauthprovider.ClientAccess`, `oauthprovider.AccessRule` | at the token endpoint (every grant, refresh included), continue, consent and introspection |
| `oauthprovider.ClientPrivileges` | for create, update, rotate and delete |
| `sso.WithProvisionUser`, `sso.WithResolveUser` | on every SSO sign-in (the plugin opens one) |

The rule is the same for any other function of yours a plugin calls: if it can run during a `Mutation` or inside a flow the plugin wraps in `a.Tx`, it gets the transaction in `ctx`. A function that has no `ctx` from the library (a background job, your own handler outside an operation) uses the pool as usual.

Two more points for code inside a hook:

- A cache that stores what a hook read must not store a read made on an open transaction as if it were committed: the transaction may still roll back. Read through `a.Conn(ctx)`, and cache only reads made with no transaction open.
- A write that must stay even when the call fails (an audit row for a refusal) goes in `a.AfterTx` (Step 4) or an `OperationHook.Finally`, which run after the transaction ended.
- The library's own database rate store (`auth.WithDBRateStore`) keeps the rule: a guard that reads or counts inside an operation (the provider's failed client authentications, the password plugin's credential-stuffing guard, an app's `a.Tx` around a counted call) reads through the transaction and writes its count once the transaction ends ([Rate limits](rate-limits.md)).

### Catch it in your tests: auth.PoolGuard

A pool with connections to spare hides the fault: each hook takes its second connection and answers, and the deadlock shows only under load. [`auth.PoolGuard`](ds:block?id=core-poolguard-7mw4kc2r) finds it at the first such statement instead. It wraps the connector your pool is opened with; `a.Tx` begins every transaction with the context that will carry it, so the guard knows which connection holds which request's transaction, and a statement whose context carries a transaction that another connection of the pool holds fails with [`auth.ErrSecondPoolConn`](ds:block?id=core-errsecondpoolconn-8vk2qm4t), wrapped in a [`PoolViolation`](ds:block?id=core-poolviolation-3qx9nd6w) that names the call (`query`, `exec`, `prepare`, `begin`) and carries the stack of the goroutine that made it, which names the hook. Reads through `a.Conn(ctx)`, `a.One`, `a.Each`, `a.Exec` and the library's Go API pass, and so do concurrent requests that each hold their own transaction, calls with no transaction in their context, and a context whose transaction already ended (an `AfterTx` function).

It is meant for tests and staging, since it adds a map lookup under a lock to every statement. The test harness turns it on for you; anywhere else it is off unless you wrap your pool:

- With the test harness, `authtest.New` opens its SQLite through a guard by default and fails the test, when it ends, for every violation; [`authtest.WithoutPoolGuard()`](ds:block?id=authtest-withoutpoolguard-9zm79ah4) turns it off for a test that takes a second connection on purpose, and a pool your test opens itself (an app built by its own constructor, or a `WithDB` pool) comes from [`authtest.OpenGuardedDB(t, driverName, dsn)`](ds:block?id=authtest-openguardeddb-dk96v4nj) in place of `sql.Open`, or [`authtest.GuardDB(t, connector)`](ds:block?id=authtest-guarddb-mhavmbr2) for a connector you built, with the same failure at the end ([Test your app](../start/testing.md#step-1--build-the-app-on-the-harness)).
- With a driver registered by name, `db, guard, err := auth.OpenGuardedDB("pgx", dsn)` replaces `sql.Open`; with a driver that has a connector of its own, `sql.OpenDB(auth.NewPoolGuard(connector))`. A test then fails when `guard.Violations()` is not empty.
- On a staging server, `auth.PoolGuardReportOnly()` lets the statement run and `auth.PoolGuardOnViolation(fn)` hands each violation to your log; the guard keeps at most [`auth.MaxPoolViolations`](ds:block?id=core-maxpoolviolations-5ht7wx3n) of them.

What it cannot see: a statement that waits for a connection when the pool has none free never reaches the driver (that is the deadlock itself, which the load test below catches), a `*sql.Stmt` prepared earlier and run on a connection where it is already prepared, and a pool it does not wrap. Use one guard per pool. The library's own integration suite runs every test on a guarded pool.

The load test is still worth having for your real hooks: give the app a pool of N connections (`db.SetMaxOpenConns(N)`), send N concurrent requests that run them (token refreshes on a cold cache, say), and fail when they do not all finish within a timeout.

Check: `TestHookConn_PoolOfNDoesNotDeadlock` (integration, every engine) runs three concurrent mutations on a pool of three connections, each reading in its body once all three hold their transaction: through `a.Conn(ctx)` all three answer; through the app's own `*sql.DB` all three hang until their deadline. `TestPoolGuard_CatchesTheAppsOwnPoolInsideATransaction` (every engine) proves the guard fails such a read, write and `BeginTx` at once on a pool with connections to spare, and `TestPoolGuard_PassesTheTransactionsOwnConnection`, `TestPoolGuard_ConcurrentRequestsAreNotOneRequest` and `TestPoolGuard_ForgetsATransactionThatEnded` that it stays quiet for everything else.

## What can go wrong

- `auth: no database configured; pass auth.WithDB` — `a.Tx` without `WithDB`.
- `auth: begin transaction: …` or `auth: commit: …` — the database failed; the callback's own error, when there is one, is returned instead of the rollback's.
- `database is locked` on SQLite — two writers at once without `_pragma=busy_timeout`; see [Databases](databases.md).
- A row of yours that is missing after a successful sign-up — it was written with `a.DB()` or a different connection instead of the callback's `tx`, or in a goroutine after the callback returned.
- A verify mail for a user that does not exist — the mail was sent by your code inside the callback. Use `a.AfterCommit`.
- Requests that hang under load, then all fail together, with the database pool at its limit — a hook reads through an `*sql.DB` of its own while the library's transaction holds a connection (Step 6). Read through `a.Conn(ctx)`.
- `auth: a second pool connection was taken while this request's transaction holds one; read through auth.Conn(ctx) (query)` — a `PoolGuard` caught that read (Step 6); its `Stack` names the function that made it.

## Next

- [Databases](databases.md): the handle, the engines and reading the auth tables from your own queries.
- [Hooks](../extending/03-hooks.md): the plugin side of the same transaction.
