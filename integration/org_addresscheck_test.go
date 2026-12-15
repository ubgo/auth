package integration

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/ubgo/auth"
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

		if res, err := add(w.as(w.olive), " Dan@Widgets.test "); err != nil || !res.Created || res.Member.Email != "dan@widgets.test" {
			t.Fatalf("a good address: %+v %v", res, err)
		}

		// DNS down: added, and the caller can read that it was not checked.
		dns.setDown(true)
		ctx, notes := email.WithCheckNotes(w.as(w.olive))
		if _, err := add(ctx, "eve@nowhere.example"); err != nil {
			t.Fatalf("an outage refused the address: %v", err)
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
		if err := invite(owner, "kim@widgets.test"); err != nil {
			t.Fatalf("a good address: %v", err)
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
