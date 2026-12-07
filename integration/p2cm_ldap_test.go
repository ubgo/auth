package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ubgo/auth/plugin/ldap"
)

// fixedDirectory answers every bind with entry, as a directory would for
// the right password.
type fixedDirectory struct{ entry ldap.Entry }

func (d *fixedDirectory) Authenticate(context.Context, string, string) (ldap.Entry, error) {
	return d.entry, nil
}

func ldapEntry(dn, uuid, mail string) ldap.Entry {
	attrs := map[string][]string{"mail": {mail}, "cn": {"Person"}}
	if uuid != "" {
		attrs["entryUUID"] = []string{uuid}
	}
	return ldap.Entry{DN: dn, Attributes: attrs}
}

// A directory account is linked by the entry's immutable id by default: a
// new hire given a departed person's uid (same DN, new entryUUID) gets a
// new account, not the old one. An account linked by DN before the change
// moves to the immutable id at its next sign-in. SubjectDN keeps the DN.
func TestLDAP_LinksOnTheImmutableEntryID(t *testing.T) {
	const dn = "uid=alice,ou=people,dc=acme,dc=example"
	eachEngine(t, func(t *testing.T, e *env) {
		dir := &fixedDirectory{entry: ldapEntry(dn, "uuid-1", "alice@acme.example")}
		lp := ldap.New(ldap.WithDirectory(dir))
		a := e.newAuth(t, nil, e.emailPlugin(), lp)
		first := must[ldap.SignInResult](t)(lp.SignIn(anon(a), "alice", "pw"))
		dir.entry = ldapEntry(dn, "uuid-2", "alice2@acme.example") // the DN reused for a new hire
		second := must[ldap.SignInResult](t)(lp.SignIn(anon(a), "alice", "pw"))
		if second.User.ID == first.User.ID {
			t.Fatal("a reused DN signed in to the previous holder's account")
		}
		dir.entry = ldapEntry(dn, "uuid-1", "alice@acme.example")
		if again := must[ldap.SignInResult](t)(lp.SignIn(anon(a), "alice", "pw")); again.User.ID != first.User.ID {
			t.Fatal("the original entry lost its account")
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		// Linked by DN (as before the change, SubjectDN), then signed in
		// with the default subject: the link moves to the entryUUID.
		dir := &fixedDirectory{entry: ldapEntry(dn, "uuid-1", "alice@acme.example")}
		byDN := ldap.New(ldap.WithDirectory(dir), ldap.MapAttributes(ldap.AttributeMap{Subject: ldap.SubjectDN}))
		a := e.newAuth(t, nil, e.emailPlugin(), byDN)
		first := must[ldap.SignInResult](t)(byDN.SignIn(anon(a), "alice", "pw"))
		lp := ldap.New(ldap.WithDirectory(dir))
		b := e.newAuth(t, nil, e.emailPlugin(), lp)
		if moved := must[ldap.SignInResult](t)(lp.SignIn(anon(b), "alice", "pw")); moved.User.ID != first.User.ID {
			t.Fatal("a DN link did not move to the entryUUID")
		}
		dir.entry = ldapEntry(dn, "uuid-2", "alice2@acme.example")
		if hire := must[ldap.SignInResult](t)(lp.SignIn(anon(b), "alice", "pw")); hire.User.ID == first.User.ID {
			t.Fatal("after the move a reused DN still reached the account")
		}
	})
}

// An account linked by DN before the immutable id became the default moves
// to the entry's id at its next sign-in, but only for the entry it was
// linked for: when the DN was given to a new person whose entry the
// directory created after the link (createTimestamp, whenCreated), the new
// person's first sign-in gets an account of their own, and the original
// entry still moves the old account when it signs in.
func TestLDAP_ReusedDNDoesNotTakeALegacyAccount(t *testing.T) {
	const dn = "uid=alice,ou=people,dc=acme,dc=example"
	eachEngine(t, func(t *testing.T, e *env) {
		born := func(entry ldap.Entry, at time.Time) ldap.Entry {
			entry.Attributes["createTimestamp"] = []string{at.UTC().Format("20060102150405Z")}
			return entry
		}
		original := born(ldapEntry(dn, "uuid-1", "alice@acme.example"), e.clock.Now().Add(-365*24*time.Hour))
		dir := &fixedDirectory{entry: original}
		byDN := ldap.New(ldap.WithDirectory(dir), ldap.MapAttributes(ldap.AttributeMap{Subject: ldap.SubjectDN}))
		a := e.newAuth(t, nil, e.emailPlugin(), byDN)
		first := must[ldap.SignInResult](t)(byDN.SignIn(anon(a), "alice", "pw"))

		e.clock.Advance(30 * 24 * time.Hour)
		lp := ldap.New(ldap.WithDirectory(dir))
		b := e.newAuth(t, nil, e.emailPlugin(), lp)
		dir.entry = born(ldapEntry(dn, "uuid-2", "alice2@acme.example"), e.clock.Now().Add(-24*time.Hour))
		hire := must[ldap.SignInResult](t)(lp.SignIn(anon(b), "alice", "pw"))
		if hire.User.ID == first.User.ID || !hire.Created {
			t.Fatalf("a reused DN whose entry is newer than the link took the account: %+v", hire)
		}
		dir.entry = original
		if moved := must[ldap.SignInResult](t)(lp.SignIn(anon(b), "alice", "pw")); moved.User.ID != first.User.ID {
			t.Fatal("the original entry did not move its DN link")
		}
	})
}

// A first directory sign-in whose mail is an existing user's verified
// address answers ErrAccountExists by default (a directory user may be
// able to write their own mail); LinkByDirectoryEmail links it.
func TestLDAP_DoesNotLinkByDirectoryEmailByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		dir := &fixedDirectory{entry: ldapEntry("uid=mallory,ou=people,dc=acme,dc=example", "uuid-m", alice)}
		em, pw := e.emailPlugin(), e.passwordPlugin()
		lp := ldap.New(ldap.WithDirectory(dir))
		a := e.newAuth(t, nil, em, pw, lp)
		signUpVerified(t, e, a, pw, em) // alice, with a password
		if _, err := lp.SignIn(anon(a), "mallory", "pw"); !errors.Is(err, ldap.ErrAccountExists) {
			t.Fatalf("directory mail of an existing account: %v, want ErrAccountExists", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		dir := &fixedDirectory{entry: ldapEntry("uid=alice,ou=people,dc=acme,dc=example", "uuid-a", alice)}
		em, pw := e.emailPlugin(), e.passwordPlugin()
		lp := ldap.New(ldap.WithDirectory(dir), ldap.LinkByDirectoryEmail())
		a := e.newAuth(t, nil, em, pw, lp)
		up := signUpVerified(t, e, a, pw, em)
		res, err := lp.SignIn(anon(a), "alice", "pw")
		if err != nil || !res.Linked || res.User.ID != up.User.ID {
			t.Fatalf("LinkByDirectoryEmail: %+v %v", res, err)
		}
	})
}
