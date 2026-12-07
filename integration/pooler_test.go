package integration

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/ubgo/sqlb"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
)

// Migrate and SweepIfDue behind a connection pooler in transaction mode:
// PgBouncer with pool_mode = transaction, the usual setting of a shared host,
// gives a client a server connection for one transaction only, and a
// statement outside a transaction to whichever server connection is free. A
// session-level advisory lock taken that way stays on the server connection
// that ran it, and its unlock can run on another, so the lock is left held by
// a pooled connection nobody owns: the next start's Migrate waits for it,
// and the sweep never runs again. These tests start Postgres and PgBouncer
// in Docker (skipped where Docker cannot be reached) and prove the default
// locks leave nothing held.

// Images the pooler tests run: Postgres 17 and PgBouncer 1.25.2, by digest so
// a retagged image cannot change what the test proves.
const (
	poolerPostgresImage  = "postgres:17"
	poolerPgBouncerImage = "edoburu/pgbouncer@sha256:4c1ca296ef525f108f5d3552cc337c0c09587cf8dae7f0067fd93349e47dc1cd"
)

// pgbouncerSettings are a shared host's pooler settings, the ones that shape
// how connections are handed out: transaction mode, prepared statements
// tracked across server connections, the pool sizes and the timeouts.
const pgbouncerSettings = `pool_mode = transaction
max_prepared_statements = 200
max_client_conn = 1000
default_pool_size = 20
min_pool_size = 5
reserve_pool_size = 5
reserve_pool_timeout = 3
max_db_connections = 100
max_user_connections = 100
server_idle_timeout = 600
client_idle_timeout = 0
client_login_timeout = 60
query_timeout = 0
query_wait_timeout = 120
`

// pooler is one Postgres with a PgBouncer in front of it; dsn returns the
// address of database db, directly or through the pooler.
type pooler struct {
	directHost, pooledHost string
}

func (p pooler) dsn(db string, pooled bool) string {
	host := p.directHost
	if pooled {
		host = p.pooledHost
	}
	// The role and its throwaway password are both "widgets".
	u := url.URL{Scheme: "postgres", User: url.UserPassword("widgets", "widgets"), Host: host, Path: "/" + db, RawQuery: "sslmode=disable"}
	return u.String()
}

// docker runs the docker CLI and returns its trimmed output.
func docker(args ...string) (string, error) {
	out, err := exec.Command("docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// startPooler starts Postgres and PgBouncer on a network of their own and
// removes both, the network and the config folder when the test ends,
// whatever its result. It skips the test when Docker cannot be reached.
func startPooler(t *testing.T) pooler {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("SKIPPED, NOT PASSED: no docker CLI to start Postgres and PgBouncer")
	}
	if out, err := docker("info", "--format", "{{.ServerVersion}}"); err != nil {
		t.Skipf("SKIPPED, NOT PASSED: docker not reachable: %s", out)
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	id := "auth-pooler-" + hex.EncodeToString(b[:])
	pg, bouncer := id+"-pg", id+"-bouncer"
	if out, err := docker("network", "create", id); err != nil {
		t.Fatalf("docker network create: %s", out)
	}
	t.Cleanup(func() {
		_, _ = docker("rm", "-f", "-v", bouncer, pg)
		_, _ = docker("network", "rm", id)
	})
	runContainer(t, pg, "--network", id, "-e", "POSTGRES_USER=widgets",
		"-e", "POSTGRES_PASSWORD=widgets", "-e", "POSTGRES_DB=widgets", "-p", "127.0.0.1::5432", poolerPostgresImage)
	// The config folder is read by PgBouncer's own user inside the
	// container, so it is world-readable; it holds a throwaway password.
	dir := t.TempDir()
	ini := "[databases]\n* = host=" + pg + " port=5432\n\n[pgbouncer]\nlisten_addr = 0.0.0.0\nlisten_port = 6432\n" +
		"auth_type = scram-sha-256\nauth_file = /etc/pgbouncer/userlist.txt\n" + pgbouncerSettings
	for name, body := range map[string]string{"pgbouncer.ini": ini, "userlist.txt": `"widgets" "widgets"` + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runContainer(t, bouncer, "--network", id, "-v", dir+":/etc/pgbouncer:ro",
		"-p", "127.0.0.1::6432", "--entrypoint", "pgbouncer", poolerPgBouncerImage, "/etc/pgbouncer/pgbouncer.ini")
	port := func(name, inner string) string {
		out, err := docker("port", name, inner)
		if err != nil {
			t.Fatalf("docker port %s: %s", name, out)
		}
		return strings.TrimSpace(strings.Split(out, "\n")[0])
	}
	p := pooler{directHost: port(pg, "5432/tcp"), pooledHost: port(bouncer, "6432/tcp")}
	ready(t, p.dsn("widgets", false))
	ready(t, p.dsn("widgets", true))
	return p
}

// runContainer starts a detached container called name. Publishing a port
// on a random host port can lose a race with another process taking the same
// port at that moment (rootless Docker reports it from its port manager), so
// that refusal is retried with a new port a few times; any other is fatal.
func runContainer(t *testing.T, name string, args ...string) {
	t.Helper()
	var out string
	var err error
	for range 5 {
		out, err = docker(append([]string{"run", "-d", "--name", name}, args...)...)
		if err == nil {
			return
		}
		_, _ = docker("rm", "-f", "-v", name)
		if !strings.Contains(out, "PortManager") && !strings.Contains(out, "address already in use") && !strings.Contains(out, "port is already allocated") {
			break
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("start %s: %s", name, out)
}

// ready waits up to two minutes for dsn to answer a query.
func ready(t *testing.T, dsn string) {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var last error
	for range 240 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, last = db.ExecContext(ctx, "SELECT 1")
		cancel()
		if last == nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s never answered: %v", dsn, last)
}

// openPG opens dsn with pgx and closes it when the test ends.
func openPG(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// freshDatabase creates database name on the server and returns its name.
func freshDatabase(t *testing.T, admin *sql.DB, name string) string {
	t.Helper()
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	return name
}

// noAdvisoryLocks fails the test when an advisory lock, granted or waited
// for, is still in pg_locks after the pooler had a moment to finish closing
// what a test ended.
func noAdvisoryLocks(t *testing.T, direct *sql.DB, when string) {
	t.Helper()
	var held []string
	for range 20 {
		held = held[:0]
		rows, err := direct.Query(`SELECT l.pid, l.granted, coalesce(a.state, '') FROM pg_locks l
			LEFT JOIN pg_stat_activity a ON a.pid = l.pid WHERE l.locktype = 'advisory'`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var pid int
			var granted bool
			var state string
			if err := rows.Scan(&pid, &granted, &state); err != nil {
				t.Fatal(err)
			}
			held = append(held, fmt.Sprintf("pid %d granted=%t state=%s", pid, granted, state))
		}
		_ = rows.Close()
		if len(held) == 0 {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("%s: advisory locks left in pg_locks: %v", when, held)
}

// noise is the rest of an app's traffic through the same pooler: short
// queries from several connections, so a server connection a statement
// released is soon handed to someone else, as on a busy host. Without it a
// pooler that hands the most recent connection back first can hide the
// fault. It stops when the test ends.
func noise(t *testing.T, dsn string) {
	t.Helper()
	db := openPG(t, dsn)
	db.SetMaxOpenConns(8)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				_, _ = db.ExecContext(ctx, "SELECT pg_sleep(0.002)")
			}
		}()
	}
	t.Cleanup(func() { cancel(); wg.Wait() })
}

// gatePlugin is a plugin whose migration and sweep wait for the test: its
// migration locks the gate table and its sweep updates the gate row, both of
// which the test holds, so a start or a sweep can be stopped inside its work.
type gatePlugin struct {
	a *auth.Auth
	// gated adds the waiting migration; without it the plugin has none.
	gated bool
}

func (*gatePlugin) Name() string              { return "widgets" }
func (g *gatePlugin) Init(a *auth.Auth) error { g.a = a; return nil }
func (g *gatePlugin) Migrations(string) ([]auth.Migration, error) {
	if !g.gated {
		return nil, nil
	}
	return []auth.Migration{{Owner: "widgets", Name: "0001_gated", Statements: []string{
		"LOCK TABLE widgets_gate IN ACCESS EXCLUSIVE MODE",
		"CREATE TABLE widgets_after_gate (id INTEGER)",
	}}}, nil
}
func (g *gatePlugin) Sweep(ctx context.Context, _ time.Time) (int64, error) {
	res, err := g.a.DB().ExecContext(ctx, "UPDATE widgets_gate SET n = n + 1")
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// poolerAuth is one process's Auth on dsn: the core, the email, password
// and organization plugins and the gate plugin, with the sweep schedule on.
func poolerAuth(t testing.TB, dsn string, gated bool, opts ...auth.Option) (*auth.Auth, *sql.DB) {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	all := append([]auth.Option{
		auth.WithDB(db, sqlb.PostgresDialect{}), auth.WithBaseURL(testBaseURL),
		auth.WithRateStore(auth.NewMemoryRateStore(time.Now)), auth.WithSweepSchedule(),
		auth.WithPlugins(email.New(email.Login(), email.Recover(), email.WithMailer(&mailbox{})), password.New(password.Argon2(fastArgon2)),
			organization.New(), &gatePlugin{gated: gated}),
	}, opts...)
	a, err := auth.New(all...)
	if err != nil {
		_ = db.Close()
		t.Fatalf("auth.New: %v", err)
	}
	return a, db
}

// makeGate creates the gate table with its one row in database db.
func makeGate(t *testing.T, direct *sql.DB) {
	t.Helper()
	if _, err := direct.Exec("CREATE TABLE IF NOT EXISTS widgets_gate (n INTEGER NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err := direct.Exec("INSERT INTO widgets_gate (n) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM widgets_gate)"); err != nil {
		t.Fatal(err)
	}
}

// holdGate holds the gate (the table lock a gated migration needs, and the
// row a sweep updates) from a direct connection while fn runs.
func holdGate(t *testing.T, direct *sql.DB, fn func()) {
	t.Helper()
	tx, err := direct.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("SELECT n FROM widgets_gate FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	fn()
}

// waitForGate waits until a backend waits for a lock on the gate with a
// statement starting with prefix: the start or the sweep is inside its work.
func waitForGate(t *testing.T, direct *sql.DB, prefix string) {
	t.Helper()
	for range 120 {
		var n int
		if err := direct.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1`, prefix+"%").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("nothing reached the gate (%s)", prefix)
}

// envPoolerHelper makes the test binary a process that is killed: "migrate
// <dsn>" starts with the gated migration, "sweep <dsn>" sweeps, and the
// parent kills it at the gate.
const envPoolerHelper = "AUTH_POOLER_HELPER"

// TestPoolerHelperProcess is not a test: it is the killed process of
// TestMigrateAndSweep_BehindATransactionPooler, run as a child process.
func TestPoolerHelperProcess(t *testing.T) {
	what, dsn, ok := strings.Cut(os.Getenv(envPoolerHelper), " ")
	if !ok {
		t.Skip("only a child process of TestMigrateAndSweep_BehindATransactionPooler runs this")
	}
	a, _ := poolerAuth(t, dsn, what == "migrate")
	if what == "migrate" {
		_, _ = a.Migrate(context.Background())
	} else {
		_, _ = a.SweepIfDue(context.Background(), time.Hour, time.Hour)
	}
	os.Exit(3) // never reached while the gate is held: the parent kills it
}

// killAtGate runs the helper process as what on dsn, waits until it is at
// the gate, and kills it.
func killAtGate(t *testing.T, direct *sql.DB, what, dsn, gatePrefix string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPoolerHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), envPoolerHelper+"="+what+" "+dsn)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForGate(t, direct, gatePrefix)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
}

// TestMigrateAndSweep_BehindATransactionPooler is the start that hung and the
// sweep that never ran: several processes starting at once, a start
// cancelled and one killed inside a migration, a sweep killed inside its
// work, all through PgBouncer in transaction mode, and after each no
// advisory lock may be left in pg_locks and the next start or sweep must
// finish promptly. With the session lock of v0.1.11 the lock is left held by
// an idle pooled connection.
func TestMigrateAndSweep_BehindATransactionPooler(t *testing.T) {
	p := startPooler(t)
	admin := openPG(t, p.dsn("widgets", false))
	noise(t, p.dsn("widgets", true))
	ctx := context.Background()

	t.Run("starts at once, then sweeps at once", func(t *testing.T) {
		for round := 1; round <= 3; round++ {
			name := freshDatabase(t, admin, fmt.Sprintf("widgets_r%d", round))
			pooled := p.dsn(name, true)
			var wg sync.WaitGroup
			var mu sync.Mutex
			var all []string
			var errs []error
			auths := make([]*auth.Auth, 3)
			for i := range auths {
				a, db := poolerAuth(t, pooled, false)
				t.Cleanup(func() { _ = a.Close(); _ = db.Close() })
				auths[i] = a
			}
			ms := pendingChanges(t, auths[0])
			for _, a := range auths {
				wg.Add(1)
				go func() {
					defer wg.Done()
					runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
					defer cancel()
					got, err := a.Migrate(runCtx)
					mu.Lock()
					defer mu.Unlock()
					all = append(all, got...)
					if err != nil {
						errs = append(errs, err)
					}
				}()
			}
			wg.Wait()
			if len(errs) > 0 {
				t.Fatalf("round %d: a start failed: %v", round, errs)
			}
			slices.Sort(all)
			if len(all) != len(ms) || len(slices.Compact(slices.Clone(all))) != len(ms) {
				t.Fatalf("round %d: the starts applied %d changes (%v), want each of the %d exactly once", round, len(all), all, len(ms))
			}
			direct := openPG(t, p.dsn(name, false))
			noAdvisoryLocks(t, direct, fmt.Sprintf("round %d, after the starts", round))
			makeGate(t, direct)
			ran := 0
			for _, a := range auths {
				wg.Add(1)
				go func() {
					defer wg.Done()
					runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
					defer cancel()
					out, err := a.SweepIfDue(runCtx, time.Hour, time.Hour)
					mu.Lock()
					defer mu.Unlock()
					if err != nil {
						errs = append(errs, err)
					}
					if out.Ran {
						ran++
					}
				}()
			}
			wg.Wait()
			if len(errs) > 0 || ran != 1 {
				t.Fatalf("round %d: sweeps at once: %d ran, errors %v; want exactly one and none", round, ran, errs)
			}
			noAdvisoryLocks(t, direct, fmt.Sprintf("round %d, after the sweeps", round))
		}
	})

	t.Run("a start cancelled inside a migration", func(t *testing.T) {
		name := freshDatabase(t, admin, "widgets_cancel")
		direct := openPG(t, p.dsn(name, false))
		makeGate(t, direct)
		holdGate(t, direct, func() {
			a, db := poolerAuth(t, p.dsn(name, true), true)
			defer func() { _ = a.Close(); _ = db.Close() }()
			runCtx, cancel := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() { _, err := a.Migrate(runCtx); done <- err }()
			waitForGate(t, direct, "LOCK TABLE widgets_gate")
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("a cancelled start reported success")
				}
			case <-time.After(30 * time.Second):
				t.Fatal("a cancelled start did not return")
			}
		})
		noAdvisoryLocks(t, direct, "after a cancelled start")
		nextStartIsPrompt(t, p.dsn(name, true))
	})

	t.Run("a start killed inside a migration", func(t *testing.T) {
		name := freshDatabase(t, admin, "widgets_kill")
		direct := openPG(t, p.dsn(name, false))
		makeGate(t, direct)
		holdGate(t, direct, func() { killAtGate(t, direct, "migrate", p.dsn(name, true), "LOCK TABLE widgets_gate") })
		noAdvisoryLocks(t, direct, "after a killed start")
		nextStartIsPrompt(t, p.dsn(name, true))
	})

	t.Run("a sweep killed inside its work", func(t *testing.T) {
		name := freshDatabase(t, admin, "widgets_sweep")
		direct := openPG(t, p.dsn(name, false))
		a, db := poolerAuth(t, p.dsn(name, true), false)
		defer func() { _ = a.Close(); _ = db.Close() }()
		if _, err := a.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		makeGate(t, direct)
		holdGate(t, direct, func() { killAtGate(t, direct, "sweep", p.dsn(name, true), "UPDATE widgets_gate") })
		noAdvisoryLocks(t, direct, "after a killed sweep")
		runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		out, err := a.SweepIfDue(runCtx, time.Hour, time.Hour)
		if err != nil || !out.Ran {
			t.Fatalf("the next sweep: %+v, %v; want it to run promptly (the killed one recorded nothing)", out, err)
		}
		noAdvisoryLocks(t, direct, "after the next sweep")
	})
}

// pendingChanges is every change Migrate would make for a, on a database
// nobody migrated: what concurrent starts must apply exactly once between
// them.
func pendingChanges(t *testing.T, a *auth.Auth) []auth.MigrationState {
	t.Helper()
	st, err := a.MigrationStatus(context.Background())
	if err != nil || len(st) == 0 {
		t.Fatalf("status before the starts: %v, %v", st, err)
	}
	return st
}

// nextStartIsPrompt starts again with the gated migration and the gate free,
// and requires Migrate to finish within fifteen seconds: no lock was left.
func nextStartIsPrompt(t *testing.T, pooled string) {
	t.Helper()
	a, db := poolerAuth(t, pooled, true)
	defer func() { _ = a.Close(); _ = db.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	got, err := a.Migrate(ctx)
	if err != nil || !slices.Contains(got, a.PluginOwnerName("widgets")+`: migration "0001_gated"`) {
		t.Fatalf("the next start: %v, %v (want the gated migration applied promptly)", got, err)
	}
}

// TestLocks_OnPostgres pins every lock kind and wait on a real Postgres,
// direct (the session lock is for direct connections only): the session
// kind serializes starts, none takes no lock, a held lock fails a start that
// may wait only so long with ErrLocked before anything is applied, and a
// sweep set to try once skips while another process sweeps.
func TestLocks_OnPostgres(t *testing.T) {
	p := startPooler(t)
	admin := openPG(t, p.dsn("widgets", false))
	ctx := context.Background()
	// hold takes the session lock named name on a connection of db until the
	// returned release.
	hold := func(t *testing.T, db *sql.DB, name string) func() {
		t.Helper()
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		l := auth.PostgresAdvisoryLock{Key: auth.AdvisoryKey(name)}
		if err := l.Lock(ctx, conn); err != nil {
			t.Fatal(err)
		}
		return func() { _ = l.Unlock(ctx, conn); _ = conn.Close() }
	}

	t.Run("the session lock serializes starts on a direct connection", func(t *testing.T) {
		dsn := p.dsn(freshDatabase(t, admin, "widgets_session"), false)
		probe, probeDB := poolerAuth(t, dsn, false)
		ms := pendingChanges(t, probe)
		_ = probe.Close()
		_ = probeDB.Close()
		var wg sync.WaitGroup
		var mu sync.Mutex
		total := 0
		var errs []error
		for range 3 {
			a, db := poolerAuth(t, dsn, false, auth.WithMigrationLock(auth.LockConfig{Kind: auth.LockSession}))
			t.Cleanup(func() { _ = a.Close(); _ = db.Close() })
			wg.Add(1)
			go func() {
				defer wg.Done()
				got, err := a.Migrate(ctx)
				mu.Lock()
				defer mu.Unlock()
				total += len(got)
				if err != nil {
					errs = append(errs, err)
				}
			}()
		}
		wg.Wait()
		if len(errs) > 0 || total != len(ms) {
			t.Fatalf("session-locked starts applied %d of %d, errors %v", total, len(ms), errs)
		}
		noAdvisoryLocks(t, openPG(t, dsn), "after session-locked starts")
	})

	t.Run("a held lock and a wait", func(t *testing.T) {
		dsn := p.dsn(freshDatabase(t, admin, "widgets_wait"), false)
		direct := openPG(t, dsn)
		for _, tc := range []struct {
			name string
			c    auth.LockConfig
			min  time.Duration
		}{
			{"transaction, a wait", auth.LockConfig{Wait: 400 * time.Millisecond}, 400 * time.Millisecond},
			{"transaction, no wait", auth.LockConfig{Wait: auth.LockNoWait}, 0},
			{"session, a wait", auth.LockConfig{Kind: auth.LockSession, Wait: 400 * time.Millisecond}, 400 * time.Millisecond},
		} {
			t.Run(tc.name, func(t *testing.T) {
				release := hold(t, direct, "ubgo_auth_migrate")
				defer release()
				a, db := poolerAuth(t, dsn, false, auth.WithMigrationLock(tc.c))
				defer func() { _ = a.Close(); _ = db.Close() }()
				start := time.Now()
				if _, err := a.Migrate(ctx); !errors.Is(err, auth.ErrLocked) {
					t.Fatalf("a held lock: %v, want ErrLocked", err)
				}
				if took := time.Since(start); took < tc.min || took > 5*time.Second {
					t.Fatalf("gave up after %s, want at least %s", took, tc.min)
				}
				var n int
				if err := direct.QueryRow("SELECT count(*) FROM pg_tables WHERE tablename LIKE 'auth\\_%'").Scan(&n); err != nil || n != 0 {
					t.Fatalf("a refused start created %d tables (%v)", n, err)
				}
			})
		}
		t.Run("a context deadline ends the default wait", func(t *testing.T) {
			release := hold(t, direct, "ubgo_auth_migrate")
			defer release()
			a, db := poolerAuth(t, dsn, false)
			defer func() { _ = a.Close(); _ = db.Close() }()
			short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			defer cancel()
			if _, err := a.Migrate(short); !errors.Is(err, auth.ErrLocked) {
				t.Fatalf("a held lock past the deadline: %v, want ErrLocked", err)
			}
		})
		t.Run("none takes no lock", func(t *testing.T) {
			release := hold(t, direct, "ubgo_auth_migrate")
			defer release()
			a, db := poolerAuth(t, dsn, false, auth.WithMigrationLock(auth.LockConfig{Kind: auth.LockNone}))
			defer func() { _ = a.Close(); _ = db.Close() }()
			short, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if _, err := a.Migrate(short); err != nil {
				t.Fatalf("LockNone with the lock held elsewhere: %v", err)
			}
		})
		noAdvisoryLocks(t, direct, "after the waits")
	})

	t.Run("a sweep that tries once skips while another sweeps", func(t *testing.T) {
		dsn := p.dsn(freshDatabase(t, admin, "widgets_skip"), false)
		direct := openPG(t, dsn)
		a, db := poolerAuth(t, dsn, false, auth.WithSweepLock(auth.LockConfig{Wait: auth.LockNoWait, OnTimeout: auth.LockTimeoutSkip}))
		defer func() { _ = a.Close(); _ = db.Close() }()
		if _, err := a.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		makeGate(t, direct)
		release := hold(t, direct, "ubgo_auth_sweep")
		start := time.Now()
		out, err := a.SweepIfDue(ctx, time.Hour, time.Hour)
		if err != nil || !out.Skipped || out.Ran || time.Since(start) > 2*time.Second {
			t.Fatalf("a held sweep lock: %+v, %v after %s; want Skipped at once", out, err, time.Since(start))
		}
		f, fdb := poolerAuth(t, dsn, false, auth.WithSweepLock(auth.LockConfig{Wait: 300 * time.Millisecond}))
		defer func() { _ = f.Close(); _ = fdb.Close() }()
		if _, err := f.SweepIfDue(ctx, time.Hour, time.Hour); !errors.Is(err, auth.ErrLocked) {
			t.Fatalf("a held sweep lock, fail: %v, want ErrLocked", err)
		}
		release()
		if out, err := a.SweepIfDue(ctx, time.Hour, time.Hour); err != nil || !out.Ran {
			t.Fatalf("the lock free again: %+v, %v; want the sweep to run", out, err)
		}
	})
}
