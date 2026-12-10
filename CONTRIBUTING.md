# Contributing to auth

## The gate

**Full and release gates run on GitHub Actions (test.yml via workflow_dispatch) on the exact commit; locally only per-package tests.** `.github/workflows/test.yml` runs `task check` (gofmt, vet and tests in every module, the SQLite integration suite plain and with every table prefixed, the regenerated gqlgen example, the negative type-check build, the PoC's wiring guards, the doc gates) and the integration suite on SQLite, Postgres and MySQL with the race detector, plain and with every table prefixed, as eight jobs at once (each pass split into four shards by test name with `scripts/test-shard.sh`, about 12 minutes each). It is started by hand only, never on push or pull request:

```sh
git push origin <branch>
task ci REF=<branch>   # gh workflow run test --ref <branch>
task ci:status         # the latest runs and the failing job's last log lines
```

While you work, run the touched packages' tests (`go test ./plugin/<name>/...`, or one integration test with `-run`). `task check`, `task test:engines` and `task cover` still work on a machine of your own, but they are not the gate and are not needed.

**Changes land through a PR, squash-merged, one commit per change on main; release tags go on the squashed commit after a green test.yml on it.** The order: a green run on the branch head, the squash merge, a green run on main at the squashed commit, then the tag. Nothing on main is rewritten.

## Releases

Every module is tagged on its own: the core as `vX.Y.Z`, a module in a subfolder as `<folder>/vX.Y.Z` (`plugin/sso/v0.1.4`). A tag goes on main's squashed commit after a green test.yml run on that commit. When a change spans modules, the core is tagged first, then each module that needs the change requires that core tag in its own `go.mod` (one small PR), and is tested and tagged in turn. Changes ship as patch releases (`v0.1.16` to `v0.1.17`) and stay backward compatible, except a security default closed on purpose (marked **[breaking]** in the CHANGELOG with its opt-back); a minor release (`v0.1.x` to `v0.2.0`) is the maintainers' decision, for a set of changes worth marking.

### A full security audit before each minor release

A minor version of the core or of any module is tagged only after a full security audit of the commit to be tagged. A patch release does not need one: it ships reviewed changes one pull request at a time, and every security-relevant change already carries its adversarial, break-verified tests.

What the audit covers:

- Every route, operation, option and hook added or changed since the last minor release, item by item against the [security checklist](docs/extending/12-security-checklist.md).
- The escape hatches: every switch that weakens a default is still opt-in, named for what it removes, logged at every start while it is on, and listed in the [security guide](docs/concepts/security.md#escape-hatches-and-what-each-one-opens).
- The security tests added since the last minor release, break-verified again on the candidate (each one, or a sample the auditors name when there are many), so a refactor has not turned one into a test of something else.
- `task fuzz FUZZTIME=10m` (every fuzz target, ten minutes each), and `govulncheck ./...` in every module for the third-party code it requires.
- `CHANGELOG.md` since the last minor release: every **[security]** and **[breaking]** entry says what changed and what an app that relied on the old behaviour must set.
- The open security advisories and issues.

Who: a maintainer, together with a reviewer who wrote none of the changes under review (another maintainer, or someone the maintainers name). An agent may do the legwork; a maintainer signs off.

Where the results go: a tracking issue, "Security audit for vX.Y.0", opened when the audit starts and closed when the tag is cut, holds the scope, the auditors, what was checked and every finding that is not a vulnerability with its follow-up issue; the release notes of the minor release link it. A vulnerability the audit finds is handled as [SECURITY.md](SECURITY.md) says, in a private security advisory, never in the tracking issue; it is fixed before the tag and listed in `CHANGELOG.md` under **[security]**.

## The rules a change is reviewed against

**Auth code is held to a higher bar.** A broken checkout produces a support ticket in an hour; a timing leak on a login endpoint produces nothing for years and then a breach. Every comparison of a secret is constant-time, every error path is enumeration-safe in message and timing, and no feature ships without the test that would catch its absence.

**A security-relevant change comes with adversarial tests, each break-verified.** A change is security-relevant when it touches who a caller is, what a session, token or key may do, a limit, an origin or a redirect, a fetch of an address a caller chose, a secret, or code that runs inside the library's transaction. Its tests play the attacker, not only the happy path, with the real attack rather than a stand-in: a stale session (the test clock moved past the fresh window), an impersonation session (started through the admin plugin), concurrency (the same token, code or refresh spent by two requests at once, and N requests on a pool of N connections, on a real database), and a token for the wrong audience (issued for another client or resource), plus another tenant and a replay where they apply. Each such test is break-verified: break the code on purpose (remove the check, widen the comparison, drop the limit), run the named test and see it fail for the reason it names, then restore the code by undoing that one edit. The pull request lists each test and what was broken to see it fail. A security test that still passes with the protection removed proves nothing, however many assertions it has. The [security checklist](docs/extending/12-security-checklist.md) names the test each property needs.

**The core module depends only on the standard library and sqlb** (`github.com/ubgo/sqlb` and sqlb's own `contrib/migrate`, which requires nothing but sqlb). `deps_test.go` fails otherwise. A package that needs a third-party module is its own module, listed in the root `go.work` for development (never a `replace` to a local path in its `go.mod`; it requires the core at a tagged version), added to the `contrib` task's list and the `cover` task's lists (its `for:` loop and `PKGS`, or its statements are never measured). So is a feature that is not authentication (organizations today; roles, permissions and other grouping later), even with no dependency, so an app that does not use it never carries it.

**Every feature is one typed operation.** Define it with `auth.Define[In, Out]`; the Go call, the HTTP route and the GraphQL resolver all run it through the same pipeline. Never add a route that calls store functions directly.

**Operator-only methods are plain methods until the core has an operator requirement.** `DeleteClient`, `PatchClient`, `RotateClientSecret` and `RevokeUserForClient` act for the operator's own tooling and shell (`auth oauth-client`), never for a request's caller, so they are Go methods, not `auth.Define` operations, and are never mounted on a route; when the core gains an operator requirement they become operations. `RevokeUserFamily` is a plain method too: the app's own page decides which user's session it ends (it passes the signed-in user's id), so it is never mounted as a route.

**Every limit and behaviour is an option with a documented default.** The default is today's value, so an app that sets nothing sees no change, with one exception: a default that leaves a security hole open is closed by the fix itself, marked **[breaking]** in the CHANGELOG, with the option that restores the old behaviour named where the feature is described (or, when there is none, why). For a limit, 0 or an empty value means off or no limit, except where 0 would remove a security protection: there `New` fails at start-up naming the option, so an unset setting read as 0 never starts a server without the protection. An option that existed before keeps the meaning its 0 had, and a new "no limit" gets its own name (`NoLimit`, `NO_LIMIT`). A behaviour deliberately kept fixed is listed with its reason in [Limits and options](docs/reference/options.md) and the module's guide. Other changes stay backward compatible; all ship as patch releases.

**Plugins never write core tables directly.** They go through the core API (`CreateIdentity`, `SetUserColumn`, …). `TestGuard_PluginsNeverWriteCoreTables` checks the syntax tree.

**Values are normalized in Go and compared exactly.** No `lower()` in SQL. Anything that depends on the engine gets a case in the integration suite.

**Every closed-set value is a named constant, every export has a doc comment** that says why it exists and what stays true, and no diagnostic is suppressed: no `//nolint`, no skipped test, no loosened assertion.

**A number a doc restates is bound to its constant.** Mark the constant with `//ds:def` (`ds def <file>#<Name>` writes it; the no-space form keeps it out of godoc) and cite it from the sentence with a `[text](ds:block?id=…)` link. `task docs:drift` (docsync's `ds check`) then fails when the constant changes until the sentence is fixed and acked. Every constant a package README names is bound this way (168 today).

**Guide code is copied, never typed.** A code block in `docs/` sits between `<!-- ds:block id=… -->` markers and is written by `ds refresh` from an example `task check` compiles and tests (docsync repo mode). `ds check` fails when a copy is edited by hand or its source changes; run `ds refresh` after changing the example.

**A test for every behaviour.** New logic comes with the test that fails without it. Database error paths are tested with the fault-injecting driver in `integration/faultdb_test.go` (`sweepFaults`), which fails each database call of an operation in turn.

## Adding a plugin

A plugin implements `Name()` plus the optional interfaces it needs: operations, hooks, columns on `auth_users`, its own tables and migrations, identifier kinds, delivery channels, session checks, second factors. The [extension guides](docs/extending) cover each one step by step. Look at `plugin/username` for the smallest complete one and `plugin/organization` for one that owns tables. Add its integration tests to `integration/`, and a cookbook example under `examples/` when it changes how an app is wired.

**One file per table.** Every table the core or a plugin declares lives in its own `table_<name>.go` in that folder (`table_session.go`, `plugin/twofactor/table_device.go`): a comment saying what one row is, then its columns one per line in their real order with the kind, nullability and default on that line, its key, and its unique constraints and indexes, each with a one-line comment naming the query or rule it serves. No helper closures that hide a column's kind and no several columns on one line; the core's tables use `column(t, name, ColumnKind, rule)`, a plugin's `auth.SchemaColumn` literals. `coreTables` and a plugin's `Schema` only list the tables, one line each. A layout change never changes a table: `TestDDL_DefaultIsByteIdentical` and `TestDDL_GenerationsAreRaisedWithEveryChange` must pass with their files untouched. Every table follows the naming convention ([The naming convention](docs/concepts/databases.md#the-naming-convention)): a core table's indexes through `conventionIndex`, a plugin's through `TableSchema.Type`; a renamed table or index keeps its old name in the frozen history and in a `Was`/`formerly` hint, so an existing database is renamed in place.

## Where a contribution lives

| You are adding | Where it goes | What it ships with |
|---|---|---|
| A framework adapter (a router, an RPC framework) | `contrib/<name>/`, its own module listed in the root `go.work`, added to the `contrib` task's list and the `cover` task's lists (its `for:` loop and `PKGS`, or its statements are never measured); it imports `authhttp`'s building blocks (`OperationHandler`, `Begin`, `WrapWriter`, `ApplyHeaderEffects`, `WriteError`) rather than reimplementing the transport | a fake-app test that signs up, signs in and reaches a protected route through the adapter, a README with the mount and the middleware, and a guide under `docs/integrations/`; `contrib/gin` is the model |
| An OAuth or OIDC provider | `plugin/oauth` when it is a constructor over the existing `OAuth2` or `OIDCProvider` types (as `Google`, `GitHub`, `Apple` are) with a profile fetcher and the provider's quirks documented at the constructor (a provider that renames `client_id`, joins scopes with commas, has no PKCE or needs a callback value at the exchange uses the `OAuth2` fields for it, as `TikTok`, `WeChat` and `VK` do); the shapes come from the provider's own documentation, named at the constants; anything that needs a dependency or a protocol of its own is its own module | a test against a fake provider server for the token exchange and the profile shape, and a row in the oauth README's provider table |
| A plugin that is authentication (a sign-in method, an identifier kind, a second factor) | `plugin/<name>/` in the core module when it needs only the standard library, its own module otherwise; it writes core tables only through the core API | integration tests on the three engines, a `sweepFaults` case for every database call, a README with options, routes, tables and errors, a guide under `docs/plugins/`, and an example under `examples/` when it changes how an app is wired |
| A plugin that is not authentication (grouping users, billing, roles) | its own module, even with no dependency, so an app that does not use it never carries it | the same as above; `plugin/organization` is the model |
| An opt-in protocol most apps never use (SSO, SCIM, device codes, an OAuth provider, agent authentication) | its own module, even with no dependency, so it is compiled only by apps that import it | the same as above; `plugin/oauthprovider` and `plugin/scim` are the models |
| Agent-facing documentation | `llms.txt` (one line per page), `AGENTS.md` (rules for changing this repository) and `skills/ubgo-auth/SKILL.md` (a skill for agents using the library in an app); each points at the guides rather than restating them, so a new guide gets a line in `llms.txt` and, when it is a task an app does, a row in the skill's table | `task docs:wrap` keeps them unwrapped |
| A plugin maintained outside this repository | your own module importing `github.com/ubgo/auth`; [ship a plugin](docs/extending/10-ship-a-plugin.md) is the checklist | the same tests, built with the public `authtest` package |

A core plugin is one the maintainers commit to keep working across releases; a community module tracks the core at its own pace. Open an issue before writing a core plugin so the scope is agreed first; an adapter or a provider needs no discussion beyond the pull request.

## Pull requests

A new plugin, option, route or hook passes the [security checklist](docs/extending/12-security-checklist.md) (session freshness, impersonation, rate limits on every path, CSRF and origin, SSRF, open redirect, a second pool connection inside the library's transaction, secure defaults with a documented way back, timing and enumeration, secrets in logs), and the pull request's "Security review" answers each item, or says why it does not apply.

Keep a pull request to one change; it lands squash-merged, so main gets one commit for it. Update the README, the example READMEs, and CHANGELOG.md for anything a user can see; tag a security fix **[security]** and a breaking change **[breaking]**.
