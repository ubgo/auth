# AGENTS.md

Instructions for AI agents working in this repository. Humans should read [CONTRIBUTING.md](./CONTRIBUTING.md), which says the same things in the same order.

## What this is

An embeddable authentication library for Go: users, sessions, sign-in methods and account security inside the application's own binary and database. Every sign-in method and identifier kind is a plugin. Every feature is one typed operation that Go, HTTP and GraphQL callers run through one pipeline.

Read [README.md](./README.md) for the surface, [examples/](./examples/) for runnable recipes, and [CHANGELOG.md](./CHANGELOG.md) for the security properties the tests pin.

## Before you finish

**Full and release gates run on GitHub Actions (test.yml via workflow_dispatch) on the exact commit; locally only per-package tests.** Push the branch, then `task ci REF=<branch>` (`gh workflow run test --ref <branch>`) and watch it to the end; `task ci:status` reads the failing job's log. test.yml runs `task check` (every module, the SQLite integration suite plain and prefixed, gqlgen example, type, dependency and doc gates) and the integration suite on SQLite, Postgres and MySQL with the race detector, plain and prefixed, in eight parallel jobs (four shards per pass, `scripts/test-shard.sh`). It stays manual: never add a push or pull_request trigger without the owner's yes. Locally run only the touched packages' tests; never a full `task check`, `task test:engines` or `task cover`.

**Changes land through a PR, squash-merged, one commit per change on main; release tags go on the squashed commit after a green test.yml on it.** Order: green run on the branch head, `gh pr merge --squash`, green run on main at the squashed commit, then the tag. Never push work commits straight to main, never a merge commit, never rewrite main.

If it is not green, the change is not done.

## Releases

Every module is tagged on its own (`vX.Y.Z` for the core, `<folder>/vX.Y.Z` for a module), on main's squashed commit after a green test.yml run on it; across modules the core is tagged first and each module then requires that tag in its own PR. Changes ship as patch releases; a minor release is the maintainers' decision.

**A full security audit before each minor release; a patch release does not need one.** It covers every route, operation, option and hook added or changed since the last minor release against the [security checklist](docs/extending/12-security-checklist.md), the escape hatches (opt-in, named, logged, listed), the security tests added since then break-verified again, `task fuzz FUZZTIME=10m` and `govulncheck ./...` in every module, the CHANGELOG's **[security]** and **[breaking]** entries, and the open advisories. A maintainer and a reviewer who wrote none of the changes do it; an agent may do the legwork, a maintainer signs off. Results go in a "Security audit for vX.Y.0" tracking issue linked from the release notes; a vulnerability goes in a private security advisory as SECURITY.md says, never in that issue, and is fixed before the tag. Never tag or release without the owner.

## Rules that override your defaults

**Never suppress a diagnostic to make a gate pass.** No `//nolint`, no deleted assertion, no skipped test, no loosened type. Fix the cause.

**A security-relevant change comes with adversarial tests, each break-verified.** Security-relevant: it touches who a caller is, what a session, token or key may do, a limit, an origin or a redirect, a fetch of an address a caller chose, a secret, or code inside the library's transaction. Test the real attack, not the happy path: a stale session (clock moved past the fresh window), an impersonation session, concurrency (one token, code or refresh spent by two requests at once; N requests on a pool of N, on a real database), a token for the wrong audience, plus another tenant and a replay where they apply. Break-verify each: break the code on purpose, run the named test and see it fail for the reason it names, restore by undoing that one edit by hand (never `git checkout`). The PR lists each test and what was broken. The [security checklist](docs/extending/12-security-checklist.md) names the test each property needs.

**The core module depends only on the standard library and `github.com/ubgo/sqlb` (with sqlb's own `contrib/migrate`, which requires nothing but sqlb).** `deps_test.go` enforces it. A package that needs another module is its own module (like `plugin/password`, `plugin/passkey`, `authui`, `contrib/*`) listed in the root `go.work`, and so is a feature that is not authentication (`plugin/organization`; permissions and ACL later), even with no dependency, and is added to the `contrib` task in `Taskfile.yml`. No `go.mod` carries a `replace` to a local path: the committed `go.work` joins the modules for development, and each `go.mod` requires the others at a tagged version.

**Auth code is held to a higher bar.** Every comparison of a secret is constant-time (`guard_test.go` checks the syntax tree), sign-in hashes a password even for an unknown account (a timing test), and every error path is enumeration-safe. No feature ships without the test that would catch its absence.

**Every feature is an operation.** Use `auth.Define[In, Out]`. Never add a route or a public Go function that bypasses the pipeline: the pipeline is where the rate limit, the origin check, the session requirement and the hooks live.

**Operator-only methods are plain methods until the core has an operator requirement.** `DeleteClient`, `PatchClient`, `RotateClientSecret` and `RevokeUserForClient` act for the operator's own tooling and shell (`auth oauth-client`), never for a request's caller, so they are Go methods, not `auth.Define` operations, and are never mounted on a route; when the core gains an operator requirement they become operations. `RevokeUserFamily` is a plain method too: the app's own page decides which user's session it ends (it passes the signed-in user's id), so it is never mounted as a route.

**Every limit and behaviour is an option with a documented default.** The default is today's value, so an app that sets nothing sees no change, with one exception: a default that leaves a security hole open is closed by the fix itself, marked **[breaking]** in the CHANGELOG, with the option that restores the old behaviour named where the feature is described (or, when there is none, why). For a limit, 0 or an empty value means off or no limit, except where 0 would remove a security protection: there `New` fails at start-up naming the option, so an unset setting read as 0 never starts a server without the protection. An option that existed before keeps the meaning its 0 had, and a new "no limit" gets its own name (`NoLimit`, `NO_LIMIT`). A behaviour deliberately kept fixed is listed with its reason in [Limits and options](docs/reference/options.md) and the module's guide. Other changes stay backward compatible; all ship as patch releases.

**Plugins write core tables only through the core API.** `TestGuard_PluginsNeverWriteCoreTables` enforces it.

**One file per table.** Every table the core or a plugin declares is its own `table_<name>.go`: what one row is, the columns one per line (kind, nullability, default on the line), the key, each unique constraint and index with a comment naming the query it serves. No closures that hide a column's kind, no several columns per line; `coreTables` and a plugin's `Schema` only list the tables. Names follow the naming convention (plural tables, `<type>_<columns>` indexes; `TableSchema.Type`); an existing name changes only with a rename hint (`Was`, `formerly`) and the frozen history keeps the old one. See CONTRIBUTING.

**Every closed-set value is a named constant; every export has its own doc comment** saying why it exists and what stays true.

**Database error paths are tested, not assumed.** Use `sweepFaults` from `integration/faultdb_test.go`: it fails each database call of an operation in turn and asserts the failure reaches the caller.

**Docs cite code, they do not copy it.** A value a README restates is a `//ds:def` block cited with `[text](ds:block?id=…)`; `task docs:drift` (`ds check`) lists every sentence whose code changed.

**Every new plugin, option, route or hook passes the [security checklist](docs/extending/12-security-checklist.md).** The pull request's "Security review" answers each of its ten items with the adversarial, break-verified test that proves it, or says why the item does not apply.

**Never commit or push without the owner's approval.**

## Where things live

| Path | What goes there |
|---|---|
| `/*.go` | the core: users, identities, sessions, codes, the operation pipeline, rate limits, migrations |
| `authhttp/` | the net/http transport and middleware |
| `authcli/` | `auth migrate`, `auth sweep` and `auth maintain` (plugins' scheduled jobs), for the app's own binary |
| `authui/` | optional server-rendered pages (own module) |
| `plugin/<name>/` | one sign-in method, identifier kind or feature each; `password`, `passkey` and `organization` are their own modules |
| `contrib/<name>/` | framework adapters and optional backends, each its own module |
| `integration/` | the end-to-end suite on real databases (own module, holds the drivers) |
| `examples/` | runnable recipes, each with a README and a test (own module) |
| `.lore/` | tasks and decisions; `lore task list` |

<!-- docsync:begin -->
# docsync rules for an AI writer and reviewer

The tool knows which sentence depends on which block and whether the block changed. Read only what `check` lists; acks are recorded against the hash.

Writing:
1. Never cite a path and line. `ds def <file>#<symbol>` for the block, then `ds:block?id=…`.
2. Never paste code. Write a `ds:block` directive; the build renders it.
3. Never type a fact. Run `ds facts`; cite with `ds:cfg` if it exists; otherwise define once with an inline `ds:def`, then cite.
4. External links go through `ds:url`. Behaviour claims cite the test with `assert=true` when one exists.
5. Add `covers` for every id a new page introduces.
6. Start a session with `ds map`. When editing a page, start from `ds context <doc> --budget N --since ack`; nothing outside it needs rereading. Use `find`, `read`, `locate` instead of grep and file reads.
7. Run `ds check` before declaring done. Run `ds impact` before proposing a code change that touches defined blocks.
8. After a code change, `ds check --json` is the complete work list.
9. Before deleting or renaming code, `ds why <id>`, and handle dependents in the same change.

Reviewing:
1. `ds check --json` is the whole list.
2. For each `unacked`, read the sentence, the class, and the diff. Still true: `ack --note`. Not true: edit, then `ack --note`. Never ack a page wholesale.
3. For each `broken`, decide from the diff whether the block was deleted or moved without its def; re-add the def or rewrite and remove the reference.
4. Produce the patch and stop; a person or an explicitly delegated agent records acks (`ack --agent --delegated-by <human>`).
5. Leave anything needing a human unacked and say why.
<!-- docsync:end -->
