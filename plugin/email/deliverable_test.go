package email

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ubgo/auth"
)

// knownTLDs stands in for the public suffix list in these tests.
func knownTLDs(tld string) bool {
	switch tld {
	case "com", "org", "example", "test":
		return true
	}
	return false
}

// checkerDNS answers for the synthetic domains of these tests.
func checkerDNS() *fakeDNS {
	return &fakeDNS{
		mx: map[string][]*net.MX{
			"example.com":    {{Host: "mx.example.com.", Pref: 10}},
			"widgets.test":   {{Host: "mx.widgets.test.", Pref: 10}},
			"nullmx.example": {{Host: ".", Pref: 0}},
		},
		hosts: map[string][]string{"acme.example": {"192.0.2.10"}},
	}
}

func TestAddressChecker_Format(t *testing.T) {
	c := AddressChecker{NoDNS: true}
	refused := []string{
		"",
		"   ",
		"pat",
		"pat@",
		"@example.com",
		"pat@@example.com",
		"pat@acme@example.com",
		"Pat Doe <pat@example.com>",
		"<pat@example.com>",
		"pat doe@example.com",
		`"pat"@example.com`,
		"pat(work)@example.com",
		"pat,kim@example.com",
		"pat;@example.com",
		".pat@example.com",
		"pat.@example.com",
		"pa..t@example.com",
		"pat@example",
		"pat@example.com.",
		"pat@.example.com",
		"pat@example..com",
		"pat@-example.com",
		"pat@example-.com",
		"pat@exa_mple.com",
		"pat@[192.0.2.1]",
		"pat@exam\tple.com",
		"pat\n@example.com",
		"pat@exam ple.com",
		strings.Repeat("a", 65) + "@example.com",
		"pat@" + strings.Repeat("a", 64) + ".com",
		"pat@" + strings.Repeat("abcdefghi.", 26) + "com",
		"pat@ex\xffample.com",
	}
	for _, raw := range refused {
		_, err := c.Check(context.Background(), raw)
		var ae *AddressError
		if !errors.As(err, &ae) || ae.Reason != ReasonFormat || !errors.Is(err, ErrAddressFormat) {
			t.Errorf("%q: %v, want a ReasonFormat AddressError", raw, err)
			continue
		}
		if ae.Sentence() != "Write one email address, like name@example.com." {
			t.Errorf("%q: sentence %q", raw, ae.Sentence())
		}
	}
	accepted := map[string]string{
		"pat@example.com":               "pat@example.com",
		"  Pat.Doe@Example.COM  ":       "pat.doe@example.com",
		"pat+news@widgets.test":         "pat+news@widgets.test",
		"o'brien@acme.example":          "o'brien@acme.example",
		"pat@mail.eu.acme.example":      "pat@mail.eu.acme.example",
		"pat@xn--bcher-kva.example":     "pat@xn--bcher-kva.example",
		"pat@bücher.example":            "pat@bücher.example",
		"pat_doe-1{x}@a-b.widgets.test": "pat_doe-1{x}@a-b.widgets.test",
	}
	for raw, want := range accepted {
		got, err := c.Check(context.Background(), raw)
		if err != nil || got.Address != want || got.Unchecked {
			t.Errorf("%q: %+v, %v; want %q", raw, got, err, want)
		}
	}
}

func TestAddressChecker_TopLevelDomain(t *testing.T) {
	dns := checkerDNS()
	c := AddressChecker{Resolver: dns, KnownTopLevelDomain: knownTLDs}
	_, err := c.Check(context.Background(), "dsfaf@dsfa.sdfasdascom")
	var ae *AddressError
	if !errors.As(err, &ae) || ae.Reason != ReasonTopLevelDomain || ae.Domain != "dsfa.sdfasdascom" {
		t.Fatalf("an invented top-level domain: %v", err)
	}
	if got := err.Error(); got != "No email can reach dsfa.sdfasdascom: check the spelling." {
		t.Fatalf("sentence %q", got)
	}
	if !errors.Is(err, ErrAddressUnreachable) || errors.Is(err, ErrAddressFormat) {
		t.Fatalf("wire error of %v", err)
	}
	if dns.sawDeadline {
		t.Fatal("an invented top-level domain was looked up in DNS")
	}
	// The list is asked about the last label only, as typed in lower case.
	var asked []string
	c.KnownTopLevelDomain = func(tld string) bool { asked = append(asked, tld); return true }
	if _, err := c.Check(context.Background(), "pat@Widgets.TEST"); err != nil || strings.Join(asked, ",") != "test" {
		t.Fatalf("asked %v, err %v", asked, err)
	}
}

func TestAddressChecker_DNS(t *testing.T) {
	dns := checkerDNS()
	c := AddressChecker{Resolver: dns, KnownTopLevelDomain: knownTLDs}
	cases := map[string]AddressReason{
		"pat@example.com":       "",
		"pat@widgets.test":      "",
		"pat@acme.example":      "", // no MX, an address record (RFC 5321 §5.1)
		"pat@nullmx.example":    ReasonNullMX,
		"pat@nowhere.example":   ReasonNoMailHost,
		"pat@typo.widgets.test": ReasonNoMailHost,
	}
	for raw, want := range cases {
		got, err := c.Check(context.Background(), raw)
		var ae *AddressError
		switch {
		case want == "" && (err != nil || got.Unchecked):
			t.Errorf("%s: %+v, %v; want accepted and checked", raw, got, err)
		case want != "" && (!errors.As(err, &ae) || ae.Reason != want):
			t.Errorf("%s: %v, want %s", raw, err, want)
		case want != "" && ae.Sentence() != "No email can reach "+ae.Domain+": check the spelling.":
			t.Errorf("%s: sentence %q", raw, ae.Sentence())
		}
	}
	if !dns.sawDeadline {
		t.Error("lookups ran without a timeout")
	}
}

func TestAddressChecker_DNSDownLetsThroughUnchecked(t *testing.T) {
	dns := checkerDNS()
	dns.fail = true
	c := AddressChecker{Resolver: dns}
	got, err := c.Check(context.Background(), "pat@nowhere.example")
	if err != nil || !got.Unchecked || got.Address != "pat@nowhere.example" {
		t.Fatalf("an outage: %+v, %v; want accepted, unchecked", got, err)
	}
	// The host lookup failing after a not-found MX answer is no answer
	// either.
	dns.fail = false
	if got, err := c.Check(context.Background(), "pat@broken.example"); err != nil || !got.Unchecked {
		t.Fatalf("a failed host lookup: %+v, %v", got, err)
	}
	// A cancelled context is no answer: let through, unchecked.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := (AddressChecker{}).Check(ctx, "pat@example.com"); err != nil || !got.Unchecked {
		t.Fatalf("the default resolver under a cancelled context: %+v, %v", got, err)
	}
	// NoDNS asks nothing and so never reports unchecked.
	dns.fail = true
	if got, err := (AddressChecker{Resolver: dns, NoDNS: true}).Check(context.Background(), "pat@nowhere.example"); err != nil || got.Unchecked {
		t.Fatalf("NoDNS: %+v, %v", got, err)
	}
}

func TestAddressChecker_AddressCheckAndNotes(t *testing.T) {
	dns := checkerDNS()
	check := AddressChecker{Resolver: &lockedDNS{f: dns}, KnownTopLevelDomain: knownTLDs}.AddressCheck()
	ctx, notes := WithCheckNotes(context.Background())
	if err := check(ctx, "pat@example.com"); err != nil {
		t.Fatal(err)
	}
	err := check(ctx, "pat@nowhere.example")
	if !errors.Is(err, ErrAddressUnreachable) {
		t.Fatalf("refusal through AddressCheck: %v", err)
	}
	if len(notes.Unchecked()) != 0 {
		t.Fatalf("checked addresses noted: %v", notes.Unchecked())
	}
	dns.fail = true // no lookup is running
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := check(ctx, " Kim@Acme.example "); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if err := check(ctx, "lee@widgets.test"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(notes.Unchecked(), ","); got != "kim@acme.example,lee@widgets.test" {
		t.Fatalf("unchecked notes %q", got)
	}
	// Without notes on the context nothing is recorded and nothing fails.
	if err := check(context.Background(), "kim@acme.example"); err != nil {
		t.Fatal(err)
	}
}

// TestCheckNotes_ChainToOuter: notes taken inside a call (an operation
// reading its own, to answer addressUnchecked) pass every address on to the
// notes the caller put around the call, so neither hides it from the other;
// notes taken beside each other stay apart.
func TestCheckNotes_ChainToOuter(t *testing.T) {
	dns := checkerDNS()
	dns.fail = true
	check := AddressChecker{Resolver: &lockedDNS{f: dns}}.AddressCheck()
	outerCtx, outer := WithCheckNotes(context.Background())
	innerCtx, inner := WithCheckNotes(outerCtx)
	if err := check(innerCtx, "kim@acme.example"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(inner.Unchecked(), ","); got != "kim@acme.example" {
		t.Fatalf("inner notes %q", got)
	}
	if got := strings.Join(outer.Unchecked(), ","); got != "kim@acme.example" {
		t.Fatalf("outer notes %q: the inner notes hid the address from the caller", got)
	}
	// A note on the outer notes alone does not reach the inner ones.
	if err := check(outerCtx, "lee@widgets.test"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(inner.Unchecked(), ","); got != "kim@acme.example" {
		t.Fatalf("inner notes after an outer check %q", got)
	}
	// A sibling started from the outer context hears only its own.
	sibCtx, sib := WithCheckNotes(outerCtx)
	if err := check(sibCtx, "kim@acme.example"); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(sib.Unchecked(), ","); got != "kim@acme.example" {
		t.Fatalf("sibling notes %q", got)
	}
	if got := strings.Join(outer.Unchecked(), ","); got != "kim@acme.example,lee@widgets.test" {
		t.Fatalf("outer notes %q: each address once, in order", got)
	}
}

func TestAddressChecker_WireErrors(t *testing.T) {
	for _, e := range []*auth.Error{ErrAddressFormat, ErrAddressUnreachable} {
		if e.Status != http.StatusBadRequest {
			t.Errorf("%s: status %d", e.Code, e.Status)
		}
	}
	err := error(&AddressError{Reason: ReasonNullMX, Address: "pat@nullmx.example", Domain: "nullmx.example"})
	var wire *auth.Error
	if !errors.As(err, &wire) || wire.Code != "email.address_unreachable" {
		t.Fatalf("a transport finds %v", wire)
	}
	// A refusal with no domain cannot name one.
	if s := (&AddressError{Reason: ReasonNoMailHost}).Sentence(); s != ErrAddressFormat.Message {
		t.Fatalf("no domain: %q", s)
	}
}

func TestAddressChecker_InCheckAddresses(t *testing.T) {
	// Plugged into the plugin's CheckAddresses, its refusal reaches the
	// caller as itself, not as ErrAddressRejected.
	p := New(CheckAddresses(AddressChecker{Resolver: checkerDNS(), KnownTopLevelDomain: knownTLDs}.AddressCheck()))
	err := p.checkAddress(context.Background(), "pat@acme.exmaple")
	var ae *AddressError
	if !errors.As(err, &ae) || ae.Reason != ReasonTopLevelDomain || errors.Is(err, ErrAddressRejected) {
		t.Fatalf("got %v", err)
	}
}

// lockedDNS serializes a fakeDNS, which records what it saw, for the
// concurrent calls of a test.
type lockedDNS struct {
	mu sync.Mutex
	f  *fakeDNS
}

func (l *lockedDNS) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.LookupMX(ctx, name)
}

func (l *lockedDNS) LookupHost(ctx context.Context, host string) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.LookupHost(ctx, host)
}
