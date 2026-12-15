// Command members-only runs an app installed for one company: nobody signs
// up. The people who can sign in are the first owners the operator named in
// configuration, and whoever an owner or admin adds to an organization by
// email address; a person removed from their last organization stops being a
// user. Sign-in is a mailed link, and Google or the company's own single
// sign-on once an owner sets one up on the settings page, with no restart.
//
//	OWNER_EMAILS=alice@example.com CHECK_MAIL_DOMAIN=off go run ./members-only
//
// Mail is printed to the log instead of sent.
package main

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/contrib/publicsuffix"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/magiclink"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "members-only.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// The app's own routes.
	renamePath    = "/widgets/rename"
	signInsPath   = "/settings/sign-ins"
	historyPath   = "/settings/history"
	redirectsPath = "/setup/redirects"
	signInPath    = "/settings/sign-in"
	signInOffPath = "/settings/sign-in/remove"
	// firstOrgName names the organization made at the first start.
	firstOrgName = "Acme"
	// sweepEvery is how often the library's sweep runs, whichever process
	// looks first; sweepLook is how often this process looks.
	sweepEvery = 24 * time.Hour
	sweepLook  = time.Hour
	// renameOp and appPlugin name the app's own mutation in the audit log.
	renameOp  auth.EndpointID = "widgets.rename"
	appPlugin                 = "widgets"
	// readHeaderTimeout bounds how long a client may take to send headers, so
	// a slow client cannot hold a connection open forever.
	readHeaderTimeout = 5 * time.Second
)

var (
	// port is the port the app listens on: 8081, or $PORT when it is set, so
	// two examples can run side by side.
	port = cmp.Or(os.Getenv("PORT"), "8081")
	// addr is where the server listens: this machine only, for development.
	addr = "localhost:" + port
	// baseURL is the app's public URL. Its origin is the only one allowed to
	// send cookie-authenticated POSTs, and links in mail point at it.
	baseURL = "http://localhost:" + port
	// providerKinds are the providers the set-up page shows a redirect
	// address for, and the ones an owner may set up on the settings page.
	providerKinds = []oauth.Settings{{Kind: oauth.KindGoogle}, {Kind: oauth.KindOIDC}}
)

// sqlitePragmas are the settings every SQLite connection needs: WAL so readers
// do not block the writer, and a busy timeout instead of an immediate
// "database is locked".
const sqlitePragmas = "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"

// sqliteDSN builds the SQLite URI for a database file, escaping the path so a
// "#" or "?" in it cannot start the URI's fragment or query.
func sqliteDSN(path string) string {
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + sqlitePragmas
}

func main() {
	db, err := sql.Open("sqlite", sqliteDSN(dbFile))
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	// A bad callback origin fails the start, with or without a provider.
	origin := os.Getenv("CALLBACK_ORIGIN")
	callbacks, err := oauth.NewCallbacks(baseURL, origin)
	if err != nil {
		log.Fatal(err)
	}
	signIn := newSignInSettings()
	a, err := newAuth(db, logMailer{}, signIn, origin, addressCheck(os.Getenv("CHECK_MAIL_DOMAIN") == "off"))
	if err != nil {
		log.Fatal(err) // a broken plugin combination fails here, not in production
	}
	defer a.Close()
	ctx := context.Background()
	if _, err := a.Migrate(ctx); err != nil {
		log.Fatal(err)
	}
	res, err := bringOwnersIn(ctx, a, strings.Split(os.Getenv("OWNER_EMAILS"), ","))
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("first owners: made %v, already users %v, not put back %v", res.Created, res.Existing, res.NotPutBack)
	h, err := newHandler(a, callbacks, signIn)
	if err != nil {
		log.Fatal(err)
	}
	go sweepDaily(ctx, a)

	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// addressCheck is the check every address an owner or admin types goes
// through before the person is added: one plain address, a top-level
// domain on the public suffix list, and a domain that receives mail (a DNS
// lookup through the system resolver, at most DefaultMXTimeout). A typo is
// refused with a sentence naming the domain, "No email can reach
// acme.exmaple: check the spelling."; when DNS does not answer the person
// is added anyway. noDNS (CHECK_MAIL_DOMAIN=off) keeps the first two
// steps only: the walkthrough adds people at example.com, which publishes
// the null MX record, so no mail can reach it.
//
//ds:def id=membersonly-addresscheck-6p3wq8zn owner=@khanakia stability=stable
func addressCheck(noDNS bool) email.AddressCheck {
	return email.AddressChecker{KnownTopLevelDomain: publicsuffix.KnownTopLevelDomain, NoDNS: noDNS}.AddressCheck()
}

// newOrganizations builds the organization plugin for an app whose users
// exist only as members. No invitations: AddByAddress adds a person by
// address and makes them a user when they are not one, after check
// (CheckAddresses) said the address can receive mail. MemberEmails and
// MemberActions give the Members page each member's address and what the
// caller may do to them; PreciseRefusals makes a refusal say which rule
// refused. UsersNeedMembership deletes the user of a person left in no
// organization. FirstOwners turns EnsureOwners on, and EnsureOwnersLock
// makes copies of the app starting at once bring the owners in one after
// another, so none fails on an owner another copy is making.
//
//ds:def id=membersonly-neworganizations-5t8kq3wn owner=@khanakia stability=stable
func newOrganizations(check email.AddressCheck) *organization.Plugin {
	return organization.New(
		organization.WithoutInvitations(),
		organization.AddByAddress(),
		organization.CheckAddresses(check),
		organization.MemberEmails(),
		organization.MemberActions(),
		organization.PreciseRefusals(),
		organization.UsersNeedMembership(),
		organization.FirstOwners(),
		organization.EnsureOwnersLock(auth.LockConfig{}),
	)
}

// newAudit builds the audit log: every sign-in, refused ones included, and
// everything done while an admin is signed in as a user ranked at least
// warn, so a review by severity finds it.
//
//ds:def id=membersonly-newaudit-2w7nx9qk owner=@khanakia stability=stable
func newAudit() *audit.Plugin {
	return audit.New(audit.AllSignIns(), audit.ImpersonatedSeverity(audit.SeverityWarn))
}

// plugins is the plugin list, shared with the test's harness. The mailed
// link signs in and never signs up: only a person brought in by address has
// a user to sign in to. The same holds for the providers an owner sets up
// (NoSignUp); they are asked of signIn on every request
// (WithProviderSource), so one saved on the settings page is a way in at
// once and one removed is gone at once. origin is CALLBACK_ORIGIN, given to
// the plugin as to NewCallbacks so both name the same redirect addresses.
// An owner types the issuer, so every call to a provider goes through the
// library's network guard (PublicNetworkOnly): public addresses over https
// only, checked after DNS, so an issuer on the app's own network, such as
// the cloud metadata address, is never called. check is addressCheck (the
// test's harness passes the same checker with a stand-in resolver).
func plugins(m email.Mailer, signIn *signInSettings, origin string, check email.AddressCheck) []auth.Plugin {
	return []auth.Plugin{
		email.New(email.Login(), email.WithMailer(m)),
		magiclink.New(),
		newOrganizations(check),
		newAudit(),
		oauth.New(oauth.WithProviderSource(signIn, signIn.names()...), oauth.NoSignUp(), oauth.CallbackOrigin(origin), oauth.PublicNetworkOnly()),
	}
}

// options are the core options, shared with the test's harness.
// WithSweepSchedule creates the table SweepIfDue keeps its last run in.
func options() []auth.Option {
	return []auth.Option{auth.WithSweepSchedule(), sweepLock()}
}

// sweepLock makes a copy that finds another copy sweeping skip its turn
// instead of waiting for it: SweepIfDue tries the lock once and, when it is
// held, returns an outcome with Skipped set and no error. The lock itself is
// the default, Postgres's transaction-level advisory lock, which works
// behind a connection pooler in transaction mode (none on SQLite, which this
// example uses).
//
//ds:def id=membersonly-sweeplock-4w9kq2xd owner=@khanakia stability=stable
func sweepLock() auth.Option {
	return auth.WithSweepLock(auth.LockConfig{Wait: auth.LockNoWait, OnTimeout: auth.LockTimeoutSkip})
}

// newAuth wires the library.
func newAuth(db *sql.DB, m email.Mailer, signIn *signInSettings, origin string, check email.AddressCheck) (*auth.Auth, error) {
	return auth.New(append(options(),
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(plugins(m, signIn, origin, check)...),
	)...)
}

// bringOwnersIn runs at every start: each configured address that is not a
// user becomes one and an owner of the first organization, which is created
// when the app has none. Someone removed since is not put back, and an
// address taken out of the setting removes nobody.
//
//ds:def id=membersonly-bringownersin-7k4wm2xq owner=@khanakia stability=stable
func bringOwnersIn(ctx context.Context, a *auth.Auth, addresses []string) (organization.EnsureOwnersResult, error) {
	orgs, err := auth.PluginOf[*organization.Plugin](a)
	if err != nil {
		return organization.EnsureOwnersResult{}, err
	}
	return orgs.EnsureOwners(ctx, organization.EnsureOwnersRequest{Emails: addresses, OrgName: firstOrgName})
}

// sweepOnce deletes what stopped mattering (ended sessions, spent links,
// audit events past their retention) when the last sweep was a day ago or
// more, whichever process asks first; the others find it done.
//
//ds:def id=membersonly-sweeponce-9q3tk6wm owner=@khanakia stability=stable
func sweepOnce(ctx context.Context, a *auth.Auth) (auth.SweepOutcome, error) {
	return a.SweepIfDue(ctx, sweepEvery, auth.DefaultSweepRetention)
}

// sweepDaily looks every hour whether the sweep is due.
func sweepDaily(ctx context.Context, a *auth.Auth) {
	for {
		if out, err := sweepOnce(ctx, a); err != nil {
			log.Printf("sweep: %v", err)
		} else if out.Ran {
			log.Printf("sweep: removed %d rows", out.Total())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(sweepLook):
		}
	}
}

// newHandler mounts the library's routes and the app's own, behind the
// callback relay.
func newHandler(a *auth.Auth, callbacks *oauth.Callbacks, signIn *signInSettings) (http.Handler, error) {
	orgs, err := auth.PluginOf[*organization.Plugin](a)
	if err != nil {
		return nil, err
	}
	events, err := auth.PluginOf[*audit.Plugin](a)
	if err != nil {
		return nil, err
	}
	signedIn := authhttp.Middleware(a)
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.Handle("POST "+renamePath, signedIn(authhttp.RequireUser(renameHandler(events))))
	mux.Handle("GET "+signInsPath, signedIn(authhttp.RequireUser(signInsHandler(orgs, events))))
	mux.Handle("GET "+historyPath, signedIn(authhttp.RequireUser(historyHandler(a, orgs, events))))
	mux.Handle("GET "+redirectsPath, redirectsHandler(callbacks))
	mux.Handle("POST "+signInPath, signedIn(authhttp.RequireUser(saveSignInHandler(orgs, signIn))))
	mux.Handle("POST "+signInOffPath, signedIn(authhttp.RequireUser(removeSignInHandler(orgs, signIn))))
	return callbacks.Relay(mux), nil
}

// rename is the app's own mutation: it is no operation of the library, so
// no pipeline hook records it. RecordRequest writes it to the audit log with
// what the pipeline fills for an operation: who is signed in, their session,
// the admin behind them when it is an impersonation, the client address and
// user agent.
//
//ds:def id=membersonly-rename-4n8wq2tk owner=@khanakia stability=stable
func rename(ctx context.Context, events *audit.Plugin, orgID, name string) error {
	ok := strings.TrimSpace(name) != ""
	ev := audit.Event{Op: renameOp, Plugin: appPlugin, OK: ok, OrgID: orgID}
	if !ok {
		ev.Code = "widgets.name_required"
	}
	return events.RecordRequest(ctx, ev)
}

// renameRequest is the body of the rename route.
type renameRequest struct {
	OrgID string `json:"orgId"`
	Name  string `json:"name"`
}

func renameHandler(events *audit.Plugin) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in renameRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			authhttp.WriteErrorFor(w, r, auth.ErrBadRequest)
			return
		}
		if err := rename(r.Context(), events, in.OrgID, in.Name); err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		writeJSON(w, auth.Done{OK: true})
	})
}

// errSignInsOwnersOnly refuses the sign-ins page to a member who is no owner.
var errSignInsOwnersOnly = auth.NewError("widgets.sign_ins_owners_only", http.StatusForbidden, "Only the organization's owners see its sign-ins.")

// signIns is the sign-ins that concern an organization, for its owners: each
// sign-in of a member, each refused try that named a member's address, and
// each try that named nobody the app knows (a stranger, a mistyped address, a
// broken link), which every organization's owners see because they are whom
// such a person asks. A try that named a user of another organization is
// theirs and is not here. The members are asked for with their addresses
// (MemberEmails), and the audit log answers in one paged query, newest
// first.
//
//ds:def id=membersonly-signins-6x2mk9wq owner=@khanakia stability=stable
func signIns(ctx context.Context, orgs *organization.Plugin, events *audit.Plugin, orgID string) (audit.Page, error) {
	role, err := orgs.Role(ctx, orgID) // the caller's own; ErrNotMember for anyone else
	if err != nil {
		return audit.Page{}, err
	}
	if !role.Has(organization.RoleOwner) {
		return audit.Page{}, errSignInsOwnersOnly
	}
	members, err := orgs.MembersFor(ctx, organization.OrgRequest{OrgID: orgID, Limit: organization.MaxMembersPage})
	if err != nil {
		return audit.Page{}, err
	}
	var ids, addresses []string
	for _, m := range members.Members {
		ids = append(ids, m.User.ID)
		if m.Email != "" {
			addresses = append(addresses, m.Email)
		}
	}
	return events.Events(ctx, audit.Query{Type: audit.TypeUserSignedIn, UserIDs: ids, Identifiers: addresses, AboutNobody: true})
}

func signInsHandler(orgs *organization.Plugin, events *audit.Plugin) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out, err := signIns(r.Context(), orgs, events, r.URL.Query().Get("orgId"))
		if err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		writeJSON(w, out)
	})
}

// historyLine is one member change, in words.
type historyLine struct {
	At   time.Time `json:"at"`
	Text string    `json:"text"`
}

// memberEventTypes are the audit event types history reads.
var memberEventTypes = []audit.EventType{audit.TypeMemberAdded, audit.TypeMemberRemoved, audit.TypeMemberRoleUpdated, organization.EventTypeFirstOwner}

// history is an organization's member changes that took effect, in
// sentences that name people by address. Whom a change was about is the
// event's own identifier, which the organization plugin recorded and which
// outlives the person's user; who made it is looked up for the whole page in
// one query (email.PrimaryOf).
//
//ds:def id=membersonly-history-3k9wn5xt owner=@khanakia stability=stable
func history(ctx context.Context, a *auth.Auth, orgs *organization.Plugin, events *audit.Plugin, orgID string) ([]historyLine, error) {
	if _, err := orgs.Role(ctx, orgID); err != nil {
		return nil, err
	}
	page, err := events.Events(ctx, audit.Query{OrgID: orgID, Types: memberEventTypes})
	if err != nil {
		return nil, err
	}
	var actors []string
	for _, ev := range page.Events {
		if ev.ActorID != "" {
			actors = append(actors, ev.ActorID)
		}
	}
	addresses, err := email.PrimaryOf(ctx, a, actors...)
	if err != nil {
		return nil, err
	}
	out := []historyLine{}
	for _, ev := range page.Events {
		if ev.OK { // a refused change changed nothing
			who := cmp.Or(addresses[ev.ActorID], "A former member")
			out = append(out, historyLine{At: ev.At, Text: sentence(ev, who, cmp.Or(ev.Identifier, "a former member"))})
		}
	}
	return out, nil
}

// sentence words one member change: who did it, to whom.
func sentence(ev audit.Event, who, whom string) string {
	switch {
	case ev.Type == audit.TypeMemberAdded:
		return who + " added " + whom
	case ev.Type == audit.TypeMemberRemoved && ev.ActorID == ev.SubjectID:
		return whom + " left"
	case ev.Type == audit.TypeMemberRemoved:
		return who + " removed " + whom
	case ev.Type == audit.TypeMemberRoleUpdated:
		return who + " changed the role of " + whom
	}
	return whom + " became an owner when the app started"
}

func historyHandler(a *auth.Auth, orgs *organization.Plugin, events *audit.Plugin) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out, err := history(r.Context(), a, orgs, events, r.URL.Query().Get("orgId"))
		if err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		writeJSON(w, out)
	})
}

// redirects is what the set-up page shows before any provider is
// configured: the redirect address to register for each kind the app can be
// given. The addresses come from Callbacks, the code the plugin itself runs
// on, so the page needs no plugin and answers the same before and after a
// provider is set up.
//
//ds:def id=membersonly-redirects-8w4qk7nm owner=@khanakia stability=stable
func redirects(callbacks *oauth.Callbacks) map[string]string {
	out := map[string]string{}
	for _, kind := range providerKinds {
		out[kind.RouteID()] = callbacks.RedirectURI(kind.RouteID())
	}
	return out
}

func redirectsHandler(callbacks *oauth.Callbacks) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, redirects(callbacks)) })
}

// signInSettings are the sign-in providers an owner set up on the settings
// page, one per kind, kept in memory: a real app keeps them in its database
// with the client secret sealed (auth.Sealer), and builds a provider again
// only when the row changed, so every process sees the same providers.
type signInSettings struct {
	mu   sync.RWMutex
	byID map[string]oauth.Provider
}

func newSignInSettings() *signInSettings {
	return &signInSettings{byID: map[string]oauth.Provider{}}
}

// names are the provider names the plugin mounts routes for: one per kind
// an owner may set up (google, sso).
func (s *signInSettings) names() []string {
	out := make([]string, 0, len(providerKinds))
	for _, k := range providerKinds {
		out = append(out, k.RouteID())
	}
	return out
}

// Provider is the oauth.ProviderSource the plugin asks on every request.
//
//ds:def id=membersonly-signinsource-6wq3kn8x owner=@khanakia stability=stable
func (s *signInSettings) Provider(_ context.Context, name string) (oauth.Provider, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.byID[name]
	return p, ok, nil
}

// errSignInOwnersOnly refuses the sign-in settings to a member who is no owner.
var errSignInOwnersOnly = auth.NewError("widgets.sign_in_owners_only", http.StatusForbidden, "Only an owner sets up sign-in.")

// errSignInKind is a kind the settings page does not offer.
var errSignInKind = auth.NewError("widgets.sign_in_kind", http.StatusBadRequest, "Set up Google or single sign-on.")

// signInRequest is what the settings page sends: the organization the owner
// acts from and one provider's settings (the secret only on save).
type signInRequest struct {
	OrgID        string             `json:"orgId"`
	Kind         oauth.ProviderKind `json:"kind"`
	Title        string             `json:"title,omitempty"`
	Issuer       string             `json:"issuer,omitempty"`
	ClientID     string             `json:"clientId,omitempty"`
	ClientSecret string             `json:"clientSecret,omitempty"`
}

// ownerOf refuses anyone who is not an owner of orgID.
func ownerOf(ctx context.Context, orgs *organization.Plugin, orgID string) error {
	role, err := orgs.Role(ctx, orgID) // the caller's own; ErrNotMember for anyone else
	if err != nil {
		return err
	}
	if !role.Has(organization.RoleOwner) {
		return errSignInOwnersOnly
	}
	return nil
}

// saveSignIn checks the settings the way the plugin will use them
// (FromSettings: a half-set provider, an issuer that is no http(s) URL) and
// puts the provider in use: the next request to its routes or to the
// providers list finds it.
//
//ds:def id=membersonly-savesignin-3nq8wk5x owner=@khanakia stability=stable
func (s *signInSettings) saveSignIn(ctx context.Context, orgs *organization.Plugin, in signInRequest) error {
	if err := ownerOf(ctx, orgs, in.OrgID); err != nil {
		return err
	}
	if in.Kind != oauth.KindGoogle && in.Kind != oauth.KindOIDC {
		return errSignInKind
	}
	built, err := oauth.FromSettings(oauth.Settings{Kind: in.Kind, Title: in.Title, Issuer: in.Issuer, ClientID: in.ClientID, ClientSecret: in.ClientSecret})
	if err != nil {
		return auth.NewError("widgets.sign_in_settings", http.StatusBadRequest, strings.TrimPrefix(err.Error(), oauth.ErrSettings.Error()+": "))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[built[0].Name()] = built[0]
	return nil
}

// removeSignIn takes a provider out of use; its routes answer
// oauth.provider_not_set_up from the next request on.
func (s *signInSettings) removeSignIn(ctx context.Context, orgs *organization.Plugin, in signInRequest) error {
	if err := ownerOf(ctx, orgs, in.OrgID); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byID, oauth.Settings{Kind: in.Kind}.RouteID())
	return nil
}

func saveSignInHandler(orgs *organization.Plugin, s *signInSettings) http.Handler {
	return signInHandler(orgs, s.saveSignIn)
}

func removeSignInHandler(orgs *organization.Plugin, s *signInSettings) http.Handler {
	return signInHandler(orgs, s.removeSignIn)
}

// signInHandler decodes the request and answers {"ok":true} or the error.
func signInHandler(orgs *organization.Plugin, do func(context.Context, *organization.Plugin, signInRequest) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in signInRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			authhttp.WriteErrorFor(w, r, auth.NewError("widgets.bad_request", http.StatusBadRequest, "The request is not valid JSON."))
			return
		}
		if err := do(r.Context(), orgs, in); err != nil {
			authhttp.WriteErrorFor(w, r, err)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
}

// writeJSON answers v as JSON.
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v) // a client that hung up cannot be told
}

// logMailer prints mail instead of sending it. Replace it with SMTP, an email
// API or a queue.
type logMailer struct{}

// Send logs the message, including the link, so you can open it by hand.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}
