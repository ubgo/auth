package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
)

// addrDNS is a resolver for the synthetic domains of the address-check
// tests: example.com and widgets.test receive mail, nullmx.example refuses
// it, everything else does not exist; down makes every lookup a timeout.
// It counts the lookups, so a test can prove none was made.
type addrDNS struct {
	mu      sync.Mutex
	down    bool
	lookups int
}

func (d *addrDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lookups++
	switch {
	case d.down:
		return nil, &net.DNSError{Err: "timeout", Name: name, IsTimeout: true}
	case name == "example.com" || name == "widgets.test":
		return []*net.MX{{Host: "mx." + name + ".", Pref: 10}}, nil
	case name == "nullmx.example":
		return []*net.MX{{Host: ".", Pref: 0}}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (d *addrDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lookups++
	if d.down {
		return nil, &net.DNSError{Err: "timeout", Name: host, IsTimeout: true}
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (d *addrDNS) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lookups
}

func (d *addrDNS) setDown(down bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.down = down
}

// addrChecker is the checker an app wires: synthetic top-level domains in
// place of the public suffix list.
func addrChecker(dns *addrDNS) email.AddressCheck {
	return email.AddressChecker{Resolver: dns, KnownTopLevelDomain: func(tld string) bool {
		return tld == "com" || tld == "test" || tld == "example"
	}}.AddressCheck()
}

// wantAddressError asserts err is an AddressError for reason naming domain.
func wantAddressError(t *testing.T, what string, err error, reason email.AddressReason, domain string) {
	t.Helper()
	var ae *email.AddressError
	if !errors.As(err, &ae) || ae.Reason != reason || ae.Domain != domain {
		t.Fatalf("%s: got %v, want an AddressError %s for %s", what, err, reason, domain)
	}
}

// TestOrgAddressCheck_AddMember: with CheckAddresses, add-member refuses an
// address whose top-level domain is invented, whose domain receives no
// mail or that is not one address, with one sentence naming the domain and
// nothing written; a good address is added; when DNS is down the address is
// added and noted as unchecked; an address that already belongs to a user
// gets the same answer as an unknown one at the same domain.
func TestOrgAddressCheck_AddMember(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		dns := &addrDNS{}
		w := newPeopleWorld(t, e, peopleOptions(organization.CheckAddresses(addrChecker(dns)))...)
		add := func(ctx context.Context, addr string) (organization.AddByAddressResult, error) {
			return w.org.AddMemberByAddress(ctx, organization.AddByAddressRequest{OrgID: w.acme, Email: addr, Role: organization.RoleMember})
		}
		users := func() int64 { return countRows(t, e, w.a, auth.TableUser) }
		before := users()

		_, err := add(w.as(w.olive), "dsfaf@dsfa.sdfasdascom")
		wantAddressError(t, "an invented top-level domain", err, email.ReasonTopLevelDomain, "dsfa.sdfasdascom")
		if err.Error() != "No email can reach dsfa.sdfasdascom: check the spelling." || !errors.Is(err, email.ErrAddressUnreachable) {
			t.Fatalf("the refusal reads %q", err.Error())
		}
		_, err = add(w.as(w.olive), "dan@nowhere.example")
		wantAddressError(t, "a domain with no mail", err, email.ReasonNoMailHost, "nowhere.example")
		_, err = add(w.as(w.olive), "dan@nullmx.example")
		wantAddressError(t, "a null MX", err, email.ReasonNullMX, "nullmx.example")
		_, err = add(w.as(w.olive), "dan@example.com.")
		if !errors.Is(err, email.ErrAddressFormat) && !errors.Is(err, auth.ErrIdentifierInvalid) {
			t.Fatalf("a trailing dot: %v", err)
		}
		if after := users(); after != before || w.isUser("dsfaf@dsfa.sdfasdascom") || w.isUser("dan@nowhere.example") {
			t.Fatalf("users %d -> %d: a refused address was made a user", before, after)
		}

		if res, err := add(w.as(w.olive), " Dan@Widgets.test "); err != nil || !res.Created || res.Member.Email != "dan@widgets.test" || res.AddressUnchecked {
			t.Fatalf("a good address: %+v %v", res, err)
		}

		// DNS down: added, and both the answer and the caller's own notes
		// say it was not checked.
		dns.setDown(true)
		ctx, notes := email.WithCheckNotes(w.as(w.olive))
		res, err := add(ctx, "eve@nowhere.example")
		if err != nil {
			t.Fatalf("an outage refused the address: %v", err)
		}
		if !res.AddressUnchecked {
			t.Fatalf("an outage: the answer does not say the address was not checked: %+v", res)
		}
		if got := notes.Unchecked(); len(got) != 1 || got[0] != "eve@nowhere.example" {
			t.Fatalf("unchecked notes %v", got)
		}
		dns.setDown(false)

		// eve is a user now, at a domain with no mail. Adding her to
		// another organization is refused exactly as an unknown address
		// at that domain: the answer tells nothing about accounts.
		other := must[organization.Org](t)(w.org.CreateFor(context.Background(), w.olive, organization.CreateRequest{Name: "Other", Slug: "other"}))
		addOther := func(addr string) error {
			_, err := w.org.AddMemberByAddress(w.as(w.olive), organization.AddByAddressRequest{OrgID: other.ID, Email: addr, Role: organization.RoleMember})
			return err
		}
		known, unknown := addOther("eve@nowhere.example"), addOther("fay@nowhere.example")
		wantAddressError(t, "an existing user at a dead domain", known, email.ReasonNoMailHost, "nowhere.example")
		wantAddressError(t, "an unknown address at a dead domain", unknown, email.ReasonNoMailHost, "nowhere.example")
		if known.Error() != unknown.Error() {
			t.Fatalf("answers differ: %q vs %q", known, unknown)
		}
	})
}

// TestOrgAddressCheck_NoLookupBeforePermission: a caller who may not add
// (a member, a non-member) is refused before any DNS lookup, so the route
// cannot be used to make the server query domains.
func TestOrgAddressCheck_NoLookupBeforePermission(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		dns := &addrDNS{}
		w := newPeopleWorld(t, e, peopleOptions(organization.CheckAddresses(addrChecker(dns)))...)
		stranger := must[auth.User](t)(w.a.CreateUser(context.Background(), auth.NewUser{Name: "x"}))
		before := dns.count()
		_, err := w.org.AddMemberByAddress(w.as(w.max), organization.AddByAddressRequest{OrgID: w.acme, Email: "dan@probe.widgets.test", Role: organization.RoleMember})
		wantErr(t, "a member adds", err, organization.ErrMembersRole)
		_, err = w.org.AddMemberByAddress(w.as(stranger.ID), organization.AddByAddressRequest{OrgID: w.acme, Email: "dan@probe.widgets.test", Role: organization.RoleMember})
		wantErr(t, "a non-member adds", err, organization.ErrNotMember)
		_, err = w.org.AddMemberByAddress(w.as(w.amy), organization.AddByAddressRequest{OrgID: w.acme, Email: "dan@probe.widgets.test", Role: organization.RoleOwner})
		wantErr(t, "an admin adds an owner", err, organization.ErrOwnersOnly)
		if n := dns.count() - before; n != 0 {
			t.Fatalf("%d DNS lookups for refused callers", n)
		}
	})
}

// TestOrgAddressCheck_Invite: invite checks the address the same way, after
// the caller's permission, before the invitation is written or mailed.
func TestOrgAddressCheck_Invite(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		dns := &addrDNS{}
		w := orgSetup(t, e, organization.CheckAddresses(addrChecker(dns)))
		owner := request(w.a, w.owner.Token)
		invite := func(ctx context.Context, addr string) error {
			return w.org.Invite(ctx, organization.InviteRequest{OrgID: w.o.ID, Email: addr, Role: organization.RoleMember})
		}
		wantAddressError(t, "an invented top-level domain", invite(owner, "kim@acme.exmaple"), email.ReasonTopLevelDomain, "acme.exmaple")
		wantAddressError(t, "a domain with no mail", invite(owner, "kim@nowhere.example"), email.ReasonNoMailHost, "nowhere.example")
		if pending := must[[]organization.Invitation](t)(w.org.ListInvitations(owner, w.o.ID)); len(pending) != 0 {
			t.Fatalf("a refused address was invited: %+v", pending)
		}
		if res, err := w.org.InviteWithResult(owner, organization.InviteRequest{OrgID: w.o.ID, Email: "kim@widgets.test", Role: organization.RoleMember}); err != nil || !res.OK || res.AddressUnchecked {
			t.Fatalf("a good address: %+v %v", res, err)
		}
		// A user who may not invite is refused before any lookup.
		u := w.orgUser(t, e, "lee@example.com")
		before := dns.count()
		wantErr(t, "a non-member invites", invite(request(w.a, u.Token), "kim@probe.widgets.test"), organization.ErrNotMember)
		if n := dns.count() - before; n != 0 {
			t.Fatalf("%d DNS lookups for a refused caller", n)
		}
	})
}

// TestOrgAddressCheck_OffByDefault: without CheckAddresses an address at an
// invented top-level domain is added and invited as before.
func TestOrgAddressCheck_OffByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newPeopleWorld(t, e, peopleOptions()...)
		if _, err := w.org.AddMemberByAddress(w.as(w.olive), organization.AddByAddressRequest{OrgID: w.acme, Email: "dan@dsfa.sdfasdascom", Role: organization.RoleMember}); err != nil {
			t.Fatalf("add-member without the option: %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		o := orgSetup(t, e)
		if err := o.org.Invite(request(o.a, o.owner.Token), organization.InviteRequest{OrgID: o.o.ID, Email: "kim@dsfa.sdfasdascom", Role: organization.RoleMember}); err != nil {
			t.Fatalf("invite without the option: %v", err)
		}
	})
}

// TestOrgAddressCheck_UncheckedInTheAnswer: when DNS does not answer, invite
// and add-member let the address through and their answers say so
// (addressUnchecked), in Go and over HTTP, for a first invitation and a
// resend alike; notes a caller put on the context still hear it; with DNS
// answering the field is false.
func TestOrgAddressCheck_UncheckedInTheAnswer(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		dns := &addrDNS{}
		w := orgSetup(t, e, organization.CheckAddresses(addrChecker(dns)))
		owner := func() context.Context { return request(w.a, w.owner.Token) }
		inv := func(ctx context.Context, addr string, resend bool) organization.InviteResult {
			t.Helper()
			res, err := w.org.InviteWithResult(ctx, organization.InviteRequest{OrgID: w.o.ID, Email: addr, Role: organization.RoleMember, Resend: resend})
			if err != nil || !res.OK {
				t.Fatalf("invite %s: %+v %v", addr, res, err)
			}
			return res
		}

		dns.setDown(true)
		ctx, notes := email.WithCheckNotes(owner())
		if res := inv(ctx, "kim@nowhere.example", false); !res.AddressUnchecked {
			t.Fatalf("an outage: the invite answer does not say the address was not checked: %+v", res)
		}
		if got := notes.Unchecked(); len(got) != 1 || got[0] != "kim@nowhere.example" {
			t.Fatalf("the caller's notes %v", got)
		}
		if pending := must[[]organization.Invitation](t)(w.org.ListInvitations(owner(), w.o.ID)); len(pending) != 1 {
			t.Fatalf("the invitation was not recorded: %+v", pending)
		}
		// Resending the same invitation during the outage says so too.
		if res := inv(owner(), "kim@nowhere.example", true); !res.AddressUnchecked {
			t.Fatalf("a resend during an outage: %+v", res)
		}

		// Over HTTP the JSON carries the field.
		h := authhttp.Handler(w.a, authhttp.Prefix("/auth"))
		hdr := http.Header{"Cookie": {authhttp.CookieName + "=" + w.owner.Token.Reveal()}, "Origin": {testBaseURL}}
		post := func(path, body string) map[string]any {
			t.Helper()
			rec := c1Do(h, http.MethodPost, path, "application/json", body, hdr)
			var out map[string]any
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
				t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
			}
			return out
		}
		if got := post("/auth/organization/invite", `{"orgId":"`+w.o.ID+`","email":"lee@nowhere.example","role":"member"}`); got["ok"] != true || got["addressUnchecked"] != true {
			t.Fatalf("invite over HTTP during an outage: %v", got)
		}

		dns.setDown(false)
		if res := inv(owner(), "pat@widgets.test", false); res.AddressUnchecked {
			t.Fatalf("a checked address reads unchecked: %+v", res)
		}
		if got := post("/auth/organization/invite", `{"orgId":"`+w.o.ID+`","email":"sam@widgets.test","role":"member"}`); got["ok"] != true || got["addressUnchecked"] != false {
			t.Fatalf("invite over HTTP with DNS answering: %v", got)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		dns := &addrDNS{}
		w := newPeopleWorld(t, e, peopleOptions(organization.CheckAddresses(addrChecker(dns)))...)
		_, tok, err := w.a.CreateSession(context.Background(), w.olive, auth.Client{IP: "203.0.113.7", UserAgent: "test"})
		if err != nil {
			t.Fatal(err)
		}
		h := authhttp.Handler(w.a, authhttp.Prefix("/auth"))
		hdr := http.Header{"Cookie": {authhttp.CookieName + "=" + tok.Reveal()}, "Origin": {testBaseURL}}
		add := func(addr string) map[string]any {
			t.Helper()
			rec := c1Do(h, http.MethodPost, "/auth/organization/add-member", "application/json", `{"orgId":"`+w.acme+`","email":"`+addr+`","role":"member"}`, hdr)
			var out map[string]any
			if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
				t.Fatalf("add-member %s: %d %s", addr, rec.Code, rec.Body.String())
			}
			return out
		}
		dns.setDown(true)
		if got := add("kim@nowhere.example"); got["addressUnchecked"] != true {
			t.Fatalf("add-member over HTTP during an outage: %v", got)
		}
		dns.setDown(false)
		if got := add("lee@widgets.test"); got["addressUnchecked"] != false {
			t.Fatalf("add-member over HTTP with DNS answering: %v", got)
		}
	})
}
