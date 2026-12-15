package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/contrib/publicsuffix"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/magiclink"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/organization"
)

const (
	aliceEmail = "alice@example.com"
	bobEmail   = "bob@example.com"
	carolEmail = "carol@example.com"
	// callbackOrigin is where the test's providers send callbacks.
	callbackOrigin = "http://localhost:2350"
)

// app is the example on the test harness: SQLite in memory, recorded mail,
// the example's own plugin list, options and routes, started the way main
// starts it: alice is the first owner of Acme.
type app struct {
	t    *testing.T
	env  *authtest.Env
	orgs *organization.Plugin
	h    http.Handler
	acme string
}

func newApp(t *testing.T) *app {
	t.Helper()
	signIn := newSignInSettings()
	env := authtest.New(t, authtest.WithBaseURL(baseURL), authtest.WithOptions(options()...), authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
		return plugins(e.Mail, signIn, callbackOrigin, testAddressCheck())
	}))
	callbacks, err := oauth.NewCallbacks(baseURL, callbackOrigin)
	if err != nil {
		t.Fatal(err)
	}
	h, err := newHandler(env.Auth, callbacks, signIn)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{t: t, env: env, h: h}
	if a.orgs, err = auth.PluginOf[*organization.Plugin](env.Auth); err != nil {
		t.Fatal(err)
	}
	res, err := bringOwnersIn(context.Background(), env.Auth, []string{aliceEmail})
	if err != nil || res.OrgID == "" {
		t.Fatalf("first start: %+v %v", res, err)
	}
	a.acme = res.OrgID
	return a
}

// userOf is the user whose verified address is addr, "" when nobody's.
func (a *app) userOf(addr string) string {
	a.t.Helper()
	idn, err := a.env.Auth.FindIdentity(context.Background(), email.KindEmail, addr, true)
	if err != nil {
		return ""
	}
	return idn.UserID
}

// as is a browser signed in as the user of addr.
func (a *app) as(addr string) *authtest.Browser {
	a.t.Helper()
	b := a.env.Browser(a.h)
	b.SetSession(a.env.SignIn(a.userOf(addr)))
	return b
}

// add adds addr to Acme as by, over the route.
func (a *app) add(by, addr string, role organization.Role) organization.AddByAddressResult {
	a.t.Helper()
	var out organization.AddByAddressResult
	a.as(by).Post(authPrefix+"/organization/add-member", organization.AddByAddressRequest{OrgID: a.acme, Email: addr, Role: role}).Expect(http.StatusOK).Decode(&out)
	return out
}

// TestStart_BringsTheOwnersInOnce: the first start made alice a user and
// the owner of Acme; a second start changes nothing; an owner removed since
// is not put back while the setting still names her.
func TestStart_BringsTheOwnersInOnce(t *testing.T) {
	a := newApp(t)
	ctx := context.Background()
	if r, err := a.orgs.RoleOf(ctx, a.acme, a.userOf(aliceEmail)); err != nil || r != organization.RoleOwner {
		t.Fatalf("alice: %q %v", r, err)
	}
	again, err := bringOwnersIn(ctx, a.env.Auth, []string{aliceEmail, " "})
	if err != nil || len(again.Created) != 0 || again.OrgID != "" || !slices.Equal(again.Existing, []string{aliceEmail}) {
		t.Fatalf("second start: %+v %v", again, err)
	}
	a.add(aliceEmail, bobEmail, organization.RoleOwner)
	a.as(bobEmail).Post(authPrefix+"/organization/remove-member", organization.MemberRequest{OrgID: a.acme, UserID: a.userOf(aliceEmail)}).Expect(http.StatusOK)
	third, err := bringOwnersIn(ctx, a.env.Auth, []string{aliceEmail})
	if err != nil || !slices.Equal(third.NotPutBack, []string{aliceEmail}) || a.userOf(aliceEmail) != "" {
		t.Fatalf("third start: %+v %v, alice a user: %v", third, err, a.userOf(aliceEmail) != "")
	}
}

// TestStart_CopiesAtOnce: four starts bring the same new owner in at the
// same moment; each succeeds, and exactly one of them makes her.
func TestStart_CopiesAtOnce(t *testing.T) {
	a := newApp(t)
	ctx := context.Background()
	results := make([]organization.EnsureOwnersResult, 4)
	errs := make([]error, len(results))
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = bringOwnersIn(ctx, a.env.Auth, []string{aliceEmail, carolEmail})
		}()
	}
	wg.Wait()
	made := 0
	for i, err := range errs {
		if err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		made += len(results[i].Created)
	}
	if made != 1 || a.userOf(carolEmail) == "" {
		t.Fatalf("carol made %d times, want once", made)
	}
}

// TestAddMember_MakesAPersonWhoCanSignIn: bob is nobody until alice adds his
// address; from then on the mailed link signs him in. carol, whom nobody
// added, gets no link that works.
func TestAddMember_MakesAPersonWhoCanSignIn(t *testing.T) {
	a := newApp(t)
	b := a.env.Browser(a.h)
	b.Post(authPrefix+"/magiclink/send", map[string]string{"identifier": bobEmail}).Expect(http.StatusOK)
	if _, ok := a.env.Mail.Last(bobEmail); ok {
		t.Fatal("a link was mailed to someone who is not a user")
	}
	res := a.add(aliceEmail, bobEmail, organization.RoleMember)
	if !res.Created || res.Member.Email != bobEmail || res.Member.Role != organization.RoleMember {
		t.Fatalf("add: %+v", res)
	}
	b.Post(authPrefix+"/magiclink/send", map[string]string{"identifier": bobEmail}).Expect(http.StatusOK)
	var in magiclink.SignInResult
	b.Post(authPrefix+"/magiclink/sign-in", map[string]string{"token": a.env.Mail.LastToken(bobEmail).Reveal()}).Expect(http.StatusOK).Decode(&in)
	if in.User.ID != res.Member.User.ID || in.Created {
		t.Fatalf("bob's sign-in: %+v", in)
	}
	var list organization.ListResult
	b.Get(authPrefix + "/organization/list").Expect(http.StatusOK).Decode(&list)
	if len(list.Orgs) != 1 || list.Orgs[0].ID != a.acme {
		t.Fatalf("bob's organizations: %+v", list.Orgs)
	}
}

// mailDNS stands in for the system resolver: example.com receives mail,
// every other name does not exist. The tests never ask real DNS.
type mailDNS struct{}

func (mailDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if name == "example.com" {
		return []*net.MX{{Host: "mx.example.com.", Pref: 10}}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (mailDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// testAddressCheck is addressCheck(false) with mailDNS in place of the
// system resolver.
func testAddressCheck() email.AddressCheck {
	return email.AddressChecker{Resolver: mailDNS{}, KnownTopLevelDomain: publicsuffix.KnownTopLevelDomain}.AddressCheck()
}

// TestAddMember_RefusesAnAddressNoMailCanReach: a typo in the top-level
// domain, a domain with no mail and a malformed address are refused with
// 400 and the check's code, and nobody is made a user.
func TestAddMember_RefusesAnAddressNoMailCanReach(t *testing.T) {
	a := newApp(t)
	for addr, code := range map[string]string{
		"dsfaf@dsfa.sdfasdascom": email.ErrAddressUnreachable.Code,
		"pat@acme.exmaple":       email.ErrAddressUnreachable.Code,
		"pat@nowhere-at-all.com": email.ErrAddressUnreachable.Code,
		"Pat <pat@example.com>":  auth.ErrIdentifierInvalid.Code,
		"pat@example.com.":       email.ErrAddressFormat.Code,
	} {
		body := a.as(aliceEmail).Post(authPrefix+"/organization/add-member", organization.AddByAddressRequest{OrgID: a.acme, Email: addr, Role: organization.RoleMember}).Expect(http.StatusBadRequest).Body
		if !strings.Contains(string(body), `"`+code+`"`) {
			t.Errorf("%s: %s, want %s", addr, body, code)
		}
		if a.userOf(strings.ToLower(addr)) != "" {
			t.Errorf("%s was made a user", addr)
		}
	}
}

// TestMembersPage_OffersWhatTheServerAllows: each row says what the caller
// may do, and the server answers a refused change with the rule that
// refused.
func TestMembersPage_OffersWhatTheServerAllows(t *testing.T) {
	a := newApp(t)
	a.add(aliceEmail, bobEmail, organization.RoleAdmin)
	a.add(aliceEmail, carolEmail, organization.RoleMember)
	rows := func(as string) map[string]organization.AllowedActions {
		var got organization.MembersResult
		a.as(as).Get(authPrefix + "/organization/members?orgId=" + a.acme).Expect(http.StatusOK).Decode(&got)
		out := map[string]organization.AllowedActions{}
		for _, m := range got.Members {
			out[m.Email] = *m.Actions
		}
		return out
	}
	bob := rows(bobEmail)
	if r := bob[aliceEmail]; r.Removable || len(r.RoleChoices) != 0 || r.Locked != organization.ErrOwnersOnly.Code {
		t.Fatalf("an admin looking at the owner: %+v", r)
	}
	if r := bob[carolEmail]; !r.Removable || !slices.Equal(r.RoleChoices, []organization.Role{organization.RoleAdmin}) {
		t.Fatalf("an admin looking at a member: %+v", r)
	}
	if r := rows(aliceEmail)[aliceEmail]; r.Removable || r.Locked != organization.ErrLastOwner.Code {
		t.Fatalf("the last owner looking at herself: %+v", r)
	}
	if r := rows(carolEmail)[bobEmail]; r.Removable || len(r.RoleChoices) != 0 || r.Locked != "" {
		t.Fatalf("a member looking at the admin: %+v", r)
	}
	remove := func(as, whom string) *authtest.Response {
		return a.as(as).Post(authPrefix+"/organization/remove-member", organization.MemberRequest{OrgID: a.acme, UserID: a.userOf(whom)})
	}
	if code := remove(bobEmail, aliceEmail).Expect(http.StatusForbidden).ErrorCode(); code != organization.ErrOwnersOnly.Code {
		t.Fatalf("an admin removes the owner: %q", code)
	}
	if code := remove(carolEmail, bobEmail).Expect(http.StatusForbidden).ErrorCode(); code != organization.ErrMembersRole.Code {
		t.Fatalf("a member removes the admin: %q", code)
	}
	if code := remove(aliceEmail, aliceEmail).Expect(http.StatusConflict).ErrorCode(); code != organization.ErrLastOwner.Code {
		t.Fatalf("the last owner leaves: %q", code)
	}
	gone := a.as(aliceEmail).Post(authPrefix+"/organization/set-role", organization.SetRoleRequest{OrgID: a.acme, UserID: "usr_gone", Role: organization.RoleMember})
	if code := gone.Expect(http.StatusNotFound).ErrorCode(); code != organization.ErrMemberGone.Code {
		t.Fatalf("a role for someone gone: %q", code)
	}
}

// TestRemoval_EndsTheUser: carol, removed from her only organization, is no
// user any more and her open browser is signed out; bob leaves himself and
// the answer to his own request says his user went with it.
func TestRemoval_EndsTheUser(t *testing.T) {
	a := newApp(t)
	a.add(aliceEmail, bobEmail, organization.RoleMember)
	carol := a.add(aliceEmail, carolEmail, organization.RoleMember).Member.User.ID
	carolBrowser := a.as(carolEmail)
	carolBrowser.Get(authPrefix + "/organization/list").Expect(http.StatusOK)
	var res organization.RemoveResult
	a.as(aliceEmail).Post(authPrefix+"/organization/remove-member", organization.MemberRequest{OrgID: a.acme, UserID: carol}).Expect(http.StatusOK).Decode(&res)
	if !res.UserDeleted || a.userOf(carolEmail) != "" {
		t.Fatalf("remove carol: %+v, still a user: %v", res, a.userOf(carolEmail) != "")
	}
	carolBrowser.Get(authPrefix + "/organization/list").Expect(http.StatusUnauthorized)

	bobBrowser := a.as(bobEmail)
	res = organization.RemoveResult{}
	bobBrowser.Post(authPrefix+"/organization/remove-member", organization.MemberRequest{OrgID: a.acme, UserID: a.userOf(bobEmail)}).Expect(http.StatusOK).Decode(&res)
	if !res.UserDeleted || a.userOf(bobEmail) != "" {
		t.Fatalf("bob leaves: %+v, still a user: %v", res, a.userOf(bobEmail) != "")
	}
	bobBrowser.Get(authPrefix + "/organization/list").Expect(http.StatusUnauthorized)
}

// TestRename_IsInTheAuditLog: the app's own mutation is recorded with the
// signed-in person, their session and where the request came from; done
// while an admin is signed in as bob it names the admin and ranks warn; a
// refused one is recorded as refused.
func TestRename_IsInTheAuditLog(t *testing.T) {
	a := newApp(t)
	ctx := context.Background()
	events, err := auth.PluginOf[*audit.Plugin](a.env.Auth)
	if err != nil {
		t.Fatal(err)
	}
	a.add(aliceEmail, bobEmail, organization.RoleMember)
	last := func() audit.Event {
		t.Helper()
		pg, err := events.Events(ctx, audit.Query{Op: renameOp, Limit: 1})
		if err != nil || len(pg.Events) != 1 {
			t.Fatalf("rename events: %+v %v", pg.Events, err)
		}
		return pg.Events[0]
	}
	a.as(bobEmail).Post(renamePath, renameRequest{OrgID: a.acme, Name: "Sprocket"}).Expect(http.StatusOK)
	if ev := last(); !ev.OK || ev.ActorID != a.userOf(bobEmail) || ev.SessionID == "" || ev.ImpersonatorID != "" || ev.OrgID != a.acme ||
		ev.Severity != audit.SeverityInfo || ev.Transport != auth.TransportHTTP || ev.UserAgent == "" {
		t.Fatalf("bob's rename: %+v", ev)
	}
	// alice, the operator, signed in as bob.
	a.env.Clock.Advance(time.Second)
	_, tok, err := a.env.Auth.CreateImpersonationSession(ctx, a.userOf(bobEmail), a.userOf(aliceEmail), auth.Client{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	acting := a.env.Browser(a.h)
	acting.SetSession(&authtest.Session{Token: tok})
	acting.Post(renamePath, renameRequest{OrgID: a.acme, Name: ""}).Expect(http.StatusOK)
	if ev := last(); ev.OK || ev.Code != "widgets.name_required" || ev.ActorID != a.userOf(bobEmail) || ev.ImpersonatorID != a.userOf(aliceEmail) || ev.Severity != audit.SeverityWarn {
		t.Fatalf("a rename made as bob: %+v", ev)
	}
	a.env.Browser(a.h).Post(renamePath, renameRequest{OrgID: a.acme, Name: "x"}).Expect(http.StatusUnauthorized)
}

// TestSignIns_AreTheOrganizationsOwn: the owners' page lists the sign-ins of
// Acme's members and the refused try that named nobody, in the log's order,
// and nothing of a user of another organization; an admin is refused the
// page.
func TestSignIns_AreTheOrganizationsOwn(t *testing.T) {
	a := newApp(t)
	ctx := context.Background()
	a.add(aliceEmail, bobEmail, organization.RoleAdmin)
	// carol is a user of another organization.
	carol, _, err := email.EnsureUser(ctx, a.env.Auth, carolEmail)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.orgs.CreateFor(ctx, carol, organization.CreateRequest{Name: "Widgets", Slug: "widgets"}); err != nil {
		t.Fatal(err)
	}
	signIn := func(addr string) {
		t.Helper()
		a.env.Clock.Advance(time.Second)
		b := a.env.Browser(a.h)
		b.Post(authPrefix+"/magiclink/send", map[string]string{"identifier": addr}).Expect(http.StatusOK)
		b.Post(authPrefix+"/magiclink/sign-in", map[string]string{"token": a.env.Mail.LastToken(addr).Reveal()}).Expect(http.StatusOK)
	}
	signIn(bobEmail)
	signIn(carolEmail)
	// A broken link: a try that names nobody.
	a.env.Clock.Advance(time.Second)
	a.env.Browser(a.h).Post(authPrefix+"/magiclink/sign-in", map[string]string{"token": "not-a-token"}).Expect(http.StatusBadRequest)
	signIn(aliceEmail)
	var page audit.Page
	a.as(aliceEmail).Get(signInsPath + "?orgId=" + a.acme).Expect(http.StatusOK).Decode(&page)
	var who []string
	for _, ev := range page.Events {
		who = append(who, ev.ActorID)
	}
	if !slices.Equal(who, []string{a.userOf(aliceEmail), "", a.userOf(bobEmail)}) || page.Events[1].OK {
		t.Fatalf("sign-ins of Acme: %v (alice %s, bob %s, carol %s)", who, a.userOf(aliceEmail), a.userOf(bobEmail), carol)
	}
	if code := a.as(bobEmail).Get(signInsPath + "?orgId=" + a.acme).Expect(http.StatusForbidden).ErrorCode(); code != errSignInsOwnersOnly.Code {
		t.Fatalf("an admin reads the sign-ins: %q", code)
	}
	a.as(carolEmail).Get(signInsPath + "?orgId=" + a.acme).Expect(http.StatusNotFound)
}

// TestHistory_NamesPeopleByAddress: the member changes of Acme read as
// sentences, newest first, and still name carol after her user is gone.
func TestHistory_NamesPeopleByAddress(t *testing.T) {
	a := newApp(t)
	step := func() { a.env.Clock.Advance(time.Second) }
	step()
	a.add(aliceEmail, bobEmail, organization.RoleAdmin)
	step()
	carol := a.add(bobEmail, carolEmail, organization.RoleMember).Member.User.ID
	step()
	a.as(aliceEmail).Post(authPrefix+"/organization/set-role", organization.SetRoleRequest{OrgID: a.acme, UserID: carol, Role: organization.RoleAdmin}).Expect(http.StatusOK)
	step()
	a.as(carolEmail).Post(authPrefix+"/organization/remove-member", organization.MemberRequest{OrgID: a.acme, UserID: a.userOf(aliceEmail)}).Expect(http.StatusForbidden)
	step()
	a.as(bobEmail).Post(authPrefix+"/organization/remove-member", organization.MemberRequest{OrgID: a.acme, UserID: carol}).Expect(http.StatusOK)
	var lines []historyLine
	a.as(aliceEmail).Get(historyPath + "?orgId=" + a.acme).Expect(http.StatusOK).Decode(&lines)
	var got []string
	for _, l := range lines {
		got = append(got, l.Text)
	}
	want := []string{
		"bob@example.com removed carol@example.com",
		"alice@example.com changed the role of carol@example.com",
		"bob@example.com added carol@example.com",
		"alice@example.com added bob@example.com",
		"alice@example.com became an owner when the app started",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("history:\n%s", strings.Join(got, "\n"))
	}
}

// TestSweep_RunsOnceADay: the first look sweeps, a look the same day does
// nothing and says when it last ran, a look a day later sweeps again.
func TestSweep_RunsOnceADay(t *testing.T) {
	a := newApp(t)
	ctx := context.Background()
	first, err := sweepOnce(ctx, a.env.Auth)
	if err != nil || !first.Ran {
		t.Fatalf("first look: %+v %v", first, err)
	}
	a.env.Clock.Advance(sweepLook)
	if out, err := sweepOnce(ctx, a.env.Auth); err != nil || out.Ran || !out.LastRanAt.Equal(first.LastRanAt) {
		t.Fatalf("a look the same day: %+v %v", out, err)
	}
	a.env.Clock.Advance(sweepEvery)
	if out, err := sweepOnce(ctx, a.env.Auth); err != nil || !out.Ran {
		t.Fatalf("a look a day later: %+v %v", out, err)
	}
}

// TestSetup_ShowsRedirectAddressesAndRelays: with no provider configured
// the set-up page already shows the address to register for each kind, on
// the callback origin; a callback arriving there is relayed to the base
// URL; a bad callback origin is refused before the app starts.
func TestSetup_ShowsRedirectAddressesAndRelays(t *testing.T) {
	a := newApp(t)
	var got map[string]string
	a.env.Browser(a.h).Get(redirectsPath).Expect(http.StatusOK).Decode(&got)
	want := map[string]string{"google": callbackOrigin + "/auth/oauth/google/callback", "sso": callbackOrigin + "/auth/oauth/sso/callback"}
	if len(got) != len(want) || got["google"] != want["google"] || got["sso"] != want["sso"] {
		t.Fatalf("redirect addresses: %v", got)
	}
	req := httptest.NewRequest(http.MethodGet, callbackOrigin+"/auth/oauth/google/callback?code=c1&state=s1", nil)
	rec := httptest.NewRecorder()
	a.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != baseURL+"/auth/oauth/google/callback?code=c1&state=s1" {
		t.Fatalf("relay: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if _, err := oauth.NewCallbacks(baseURL, "localhost:2350"); err == nil {
		t.Fatal("a callback origin without a scheme was accepted")
	}
}

// TestSignInSettings_OwnerSetsUpAProviderWithoutRestart: nothing is set up
// at first (no button, its start answers oauth.provider_not_set_up); an
// admin may not set one up; alice, an owner, saves Google, and at once it
// is listed and its start sends the browser to Google with the redirect
// address the set-up page showed; half-set settings are refused with what
// is missing and no secret; removed, it is gone at once.
func TestSignInSettings_OwnerSetsUpAProviderWithoutRestart(t *testing.T) {
	a := newApp(t)
	a.add(aliceEmail, bobEmail, organization.RoleAdmin)
	providers := func() string {
		t.Helper()
		var out oauth.ProvidersResult
		a.env.Browser(a.h).Get(authPrefix + "/oauth/providers").Expect(http.StatusOK).Decode(&out)
		var ids []string
		for _, p := range out.Providers {
			ids = append(ids, p.ID)
		}
		return strings.Join(ids, ",")
	}
	if got := providers(); got != "" {
		t.Fatalf("before set up: %q", got)
	}
	if code := a.env.Browser(a.h).Get(authPrefix + "/oauth/google/start").Expect(http.StatusNotFound).ErrorCode(); code != oauth.ErrProviderNotSetUp.Code {
		t.Fatalf("start before set up: %q", code)
	}
	google := signInRequest{OrgID: a.acme, Kind: oauth.KindGoogle, ClientID: "cid.apps.googleusercontent.com", ClientSecret: "never-in-an-answer"}
	if code := a.as(bobEmail).Post(signInPath, google).Expect(http.StatusForbidden).ErrorCode(); code != errSignInOwnersOnly.Code {
		t.Fatalf("an admin sets up sign-in: %q", code)
	}
	half := google
	half.ClientSecret = ""
	if body := a.as(aliceEmail).Post(signInPath, half).Expect(http.StatusBadRequest).Body; !strings.Contains(string(body), "client secret") || strings.Contains(string(body), "never-in") {
		t.Fatalf("half-set settings: %s", body)
	}
	a.as(aliceEmail).Post(signInPath, google).Expect(http.StatusOK)
	if got := providers(); got != "google" {
		t.Fatalf("after set up: %q", got)
	}
	to := a.env.Browser(a.h).Get(authPrefix + "/oauth/google/start").Expect(http.StatusFound).Header.Get("Location")
	if !strings.HasPrefix(to, "https://accounts.google.com/") || !strings.Contains(to, "redirect_uri="+url.QueryEscape(callbackOrigin+"/auth/oauth/google/callback")) {
		t.Fatalf("start after set up: %s", to)
	}
	a.as(aliceEmail).Post(signInOffPath, signInRequest{OrgID: a.acme, Kind: oauth.KindGoogle}).Expect(http.StatusOK)
	if got := providers(); got != "" {
		t.Fatalf("after removal: %q", got)
	}
	a.env.Browser(a.h).Get(authPrefix + "/oauth/google/start").Expect(http.StatusNotFound)
}

// TestSignInSettings_InternalIssuerIsNeverCalled: an owner saves single
// sign-on whose issuer is on the app's own network (a listener on this
// machine, the cloud metadata address) or plain http; the network guard
// refuses each before connecting, so the start fails as a provider failure
// and the listener never sees a connection.
func TestSignInSettings_InternalIssuerIsNeverCalled(t *testing.T) {
	a := newApp(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	for _, issuer := range []string{"https://" + ln.Addr().String(), "https://169.254.169.254", "http://login.example.com"} {
		sso := signInRequest{OrgID: a.acme, Kind: oauth.KindOIDC, Issuer: issuer, ClientID: "cid", ClientSecret: "secret"}
		a.as(aliceEmail).Post(signInPath, sso).Expect(http.StatusOK)
		if code := a.env.Browser(a.h).Get(authPrefix + "/oauth/sso/start").Expect(http.StatusBadGateway).ErrorCode(); code != oauth.ErrProviderFailed.Code {
			t.Fatalf("%s: start answered %q, want %q", issuer, code, oauth.ErrProviderFailed.Code)
		}
	}
	if n := accepted.Load(); n != 0 {
		t.Fatalf("the issuer on this machine was connected to %d times", n)
	}
}
