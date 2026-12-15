package email

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ubgo/auth"
)

// AddressChecker checks an address a person typed for someone else, or for
// themself, before it is stored: that it is one plain address, that its
// top-level domain exists, and that its domain can receive mail. It exists
// because a mistyped address ("pat@acme.exmaple", "pat@acme.com.") is
// otherwise stored as it is and only found out when nobody can reach the
// person; an admin adding a member or sending an invitation needs to hear at
// once which part is wrong, in one sentence that names it.
//
// The zero value is ready to use: the format check and a DNS lookup through
// net.DefaultResolver bounded by DefaultMXTimeout, and no top-level-domain
// list. Set KnownTopLevelDomain to refuse an invented top-level domain
// without a lookup; contrib/publicsuffix's KnownTopLevelDomain reads the
// public suffix list.
//
// Use Check where you want the answer yourself, AddressCheck to plug it into
// CheckAddresses (sign-up, add, change) or into the organization plugin's
// add-member and invite.
//
//ds:def id=email-addresschecker-7kd2wq9m owner=@khanakia stability=stable
type AddressChecker struct {
	// Resolver answers the DNS lookups; nil is net.DefaultResolver.
	Resolver MXResolver
	// Timeout bounds the lookups of one Check; 0 is DefaultMXTimeout. A
	// check often runs inside a writing transaction, so a slow resolver
	// must not hold it open.
	Timeout time.Duration
	// NoDNS skips the lookups: the format and the top-level domain are
	// still checked. For a check at start-up, where a DNS outage must not
	// stop the process, and for tests.
	NoDNS bool
	// KnownTopLevelDomain reports whether tld (the last label of the
	// domain, lower case, as typed) is a top-level domain that exists. Nil
	// checks no list: an invented top-level domain is then refused by the
	// DNS lookup instead (the domain does not exist), and let through when
	// NoDNS is set.
	KnownTopLevelDomain func(tld string) bool
}

// AddressReason is why an AddressChecker refused an address: a closed set,
// so a caller can choose its own words per reason.
type AddressReason string

// The reasons an AddressChecker refuses an address.
const (
	// ReasonFormat: not one plain address (a display name, a second "@",
	// a space, no dot in the domain, an empty label, a domain literal).
	ReasonFormat AddressReason = "format"
	// ReasonTopLevelDomain: the last label of the domain is no top-level
	// domain (KnownTopLevelDomain said so), "pat@acme.comm".
	ReasonTopLevelDomain AddressReason = "top_level_domain"
	// ReasonNoMailHost: DNS answered that the domain has no MX record and
	// no address record to fall back to (RFC 5321 §5.1), which is also the
	// answer for a domain that does not exist: resolvers do not tell the
	// two apart reliably.
	ReasonNoMailHost AddressReason = "no_mail_host"
	// ReasonNullMX: the domain publishes the null MX record (RFC 7505), it
	// accepts no mail.
	ReasonNullMX AddressReason = "null_mx"
)

// ErrAddressFormat is the wire error of an AddressError with ReasonFormat:
// the text is not one plain address.
var ErrAddressFormat = auth.NewError("email.address_format", http.StatusBadRequest, "Write one email address, like name@example.com.")

// ErrAddressUnreachable is the wire error of an AddressError for every
// other reason: no mail can reach the address's domain. The wire message
// names no domain, because a registered error's message is fixed; the
// AddressError's own text (Error, Sentence) names it.
var ErrAddressUnreachable = auth.NewError("email.address_unreachable", http.StatusBadRequest, "No email can reach this address: check the spelling.")

// AddressError is an AddressChecker's refusal. errors.Is matches
// ErrAddressFormat or ErrAddressUnreachable, so a transport answers with
// that code; a caller that shows the person a sentence uses Sentence (or
// Error), which names the domain they typed, and Reason for its own words.
// It holds only what the person typed, never whether an account exists.
type AddressError struct {
	// Reason is why the address was refused.
	Reason AddressReason
	// Address is the address as checked: trimmed and lower case.
	Address string
	// Domain is the part after the "@", "" when there is none.
	Domain string
}

// Sentence is one sentence for the person who typed the address:
// "No email can reach acme.exmaple: check the spelling.", or for a
// malformed one "Write one email address, like name@example.com.".
func (e *AddressError) Sentence() string {
	if e.Reason == ReasonFormat || e.Domain == "" {
		return ErrAddressFormat.Message
	}
	return "No email can reach " + e.Domain + ": check the spelling."
}

// Error is Sentence.
func (e *AddressError) Error() string { return e.Sentence() }

// Unwrap is the wire error: ErrAddressFormat for ReasonFormat,
// ErrAddressUnreachable otherwise.
func (e *AddressError) Unwrap() error {
	if e.Reason == ReasonFormat {
		return ErrAddressFormat
	}
	return ErrAddressUnreachable
}

// CheckedAddress is an address an AddressChecker let through.
type CheckedAddress struct {
	// Address is the address trimmed and in lower case.
	Address string
	// Domain is the part after the "@".
	Domain string
	// Unchecked is true when DNS could not answer (a timeout, a resolver
	// that is down, a cancelled context): the address was let through
	// without knowing whether its domain receives mail, so a page can say
	// it could not be checked. Always false under NoDNS, which asks for no
	// lookup.
	Unchecked bool
}

// Check checks raw and returns it trimmed and in lower case, or an
// *AddressError saying why it was refused. A lookup that fails for a
// reason other than a DNS answer lets the address through with Unchecked
// set: an outage of the app's DNS must not stop everyone from adding
// people. Check returns no other error.
func (c AddressChecker) Check(ctx context.Context, raw string) (CheckedAddress, error) {
	addr := strings.ToLower(strings.TrimSpace(raw))
	// ToLower would turn invalid UTF-8 into U+FFFD, so it is judged first.
	domain, ok := plainAddress(addr)
	if !utf8.ValidString(raw) {
		ok = false
	}
	if !ok {
		return CheckedAddress{}, &AddressError{Reason: ReasonFormat, Address: addr, Domain: domain}
	}
	refuse := func(r AddressReason) (CheckedAddress, error) {
		return CheckedAddress{}, &AddressError{Reason: r, Address: addr, Domain: domain}
	}
	if c.KnownTopLevelDomain != nil && !c.KnownTopLevelDomain(domain[strings.LastIndexByte(domain, '.')+1:]) {
		return refuse(ReasonTopLevelDomain)
	}
	out := CheckedAddress{Address: addr, Domain: domain}
	if c.NoDNS {
		return out, nil
	}
	r := c.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultMXTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	switch reach := lookupMail(ctx, r, domain); reach {
	case mailReachable:
		return out, nil
	case mailUnknown:
		out.Unchecked = true
		return out, nil
	case mailNullMX:
		return refuse(ReasonNullMX)
	case mailNoHost:
		return refuse(ReasonNoMailHost)
	default:
		return out, errors.New("email: unknown mail lookup result " + string(reach))
	}
}

// AddressCheck is c as an AddressCheck, for CheckAddresses and the
// organization plugin's CheckAddresses. Its refusal is the *AddressError
// (wire code email.address_format or email.address_unreachable), not
// ErrAddressRejected: the person learns which part of what they typed is
// wrong, which tells nothing about any account. An address let through
// unchecked is noted on the context's CheckNotes, when there is one.
func (c AddressChecker) AddressCheck() AddressCheck {
	return func(ctx context.Context, address string) error {
		res, err := c.Check(ctx, address)
		if err == nil && res.Unchecked {
			if n, ok := ctx.Value(checkNotesKey{}).(*CheckNotes); ok {
				n.add(res.Address)
			}
		}
		return err
	}
}

// CheckNotes collects the addresses an AddressChecker let through without a
// DNS answer while one request ran, so the caller of an operation that
// takes an AddressCheck (an add-member, an invite) can still tell the
// person their address could not be checked. Safe for concurrent use.
type CheckNotes struct {
	mu        sync.Mutex
	unchecked []string
	// outer is the CheckNotes the context carried when this one was made
	// (WithCheckNotes): every note is passed on to it, so an operation
	// that notes for its own answer never hides an address from a caller
	// who asked first.
	outer *CheckNotes
}

// checkNotesKey is the context key of a request's CheckNotes.
type checkNotesKey struct{}

// WithCheckNotes returns a context whose AddressCheck calls note on the
// returned CheckNotes; pass it to the operation, then read Unchecked. When
// ctx already carries CheckNotes, every address noted on the new ones is
// noted on those too, so notes taken further in (the organization plugin
// reads its own to answer addressUnchecked) and notes the caller took
// around the call both see it.
func WithCheckNotes(ctx context.Context) (context.Context, *CheckNotes) {
	n := &CheckNotes{}
	n.outer, _ = ctx.Value(checkNotesKey{}).(*CheckNotes)
	return context.WithValue(ctx, checkNotesKey{}, n), n
}

// Unchecked lists the addresses let through without a DNS answer, in the
// order they were checked, each once.
func (n *CheckNotes) Unchecked() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.unchecked...)
}

// add notes address once, here and on every outer CheckNotes.
func (n *CheckNotes) add(address string) {
	for ; n != nil; n = n.outer {
		n.addOne(address)
	}
}

// addOne notes address once on n alone.
func (n *CheckNotes) addOne(address string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, a := range n.unchecked {
		if a == address {
			return
		}
	}
	n.unchecked = append(n.unchecked, address)
}

// Limits of plainAddress (RFC 5321 §4.5.3.1, RFC 1035 §2.3.4).
const (
	maxLocalPartLength = 64
	maxDomainLength    = 253
	maxLabelLength     = 63
)

// localSpecials are the characters other than letters and digits a local
// part may hold unquoted (RFC 5322 atext); "." is handled apart.
const localSpecials = "!#$%&'*+-/=?^_`{|}~"

// plainAddress reports whether addr (already trimmed and in lower case) is
// one plain address: a dot-atom local part, one "@", and a domain of two or
// more labels of letters, digits and inner hyphens (or non-ASCII letters of
// an internationalized name). No display name, comment, quoted local part
// or domain literal: a person typing an address for someone never needs
// them, and each is a common paste mistake. It returns the domain, or what
// follows the last "@" when the address is refused.
func plainAddress(addr string) (domain string, ok bool) {
	at := strings.IndexByte(addr, '@')
	if at < 0 {
		return "", false
	}
	local, domain := addr[:at], addr[at+1:]
	if strings.IndexByte(domain, '@') >= 0 {
		return domain[strings.LastIndexByte(domain, '@')+1:], false
	}
	if len(addr) > maxEmailLength {
		return domain, false
	}
	if local == "" || len(local) > maxLocalPartLength || local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") {
		return domain, false
	}
	for _, r := range local {
		if r < utf8.RuneSelf && !isASCIIAlnum(r) && r != '.' && !strings.ContainsRune(localSpecials, r) {
			return domain, false
		}
	}
	if len(domain) > maxDomainLength {
		return domain, false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return domain, false
	}
	for _, l := range labels {
		if l == "" || len(l) > maxLabelLength || l[0] == '-' || l[len(l)-1] == '-' {
			return domain, false
		}
		for _, r := range l {
			if r < utf8.RuneSelf && !isASCIIAlnum(r) && r != '-' {
				return domain, false
			}
		}
	}
	return domain, true
}

// isASCIIAlnum reports an ASCII letter or digit.
func isASCIIAlnum(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
}

// mailReach is what DNS says about a domain's mail: the one lookup
// RequireMX and AddressChecker share.
type mailReach string

// The answers of lookupMail.
const (
	// mailReachable: an MX record, or none and an address record.
	mailReachable mailReach = "reachable"
	// mailNullMX: the null MX record (RFC 7505).
	mailNullMX mailReach = "null_mx"
	// mailNoHost: no MX and no address record, or no such domain.
	mailNoHost mailReach = "no_host"
	// mailUnknown: DNS gave no answer (a timeout, a resolver that is
	// down).
	mailUnknown mailReach = "unknown"
)

// lookupMail asks r where mail for domain goes: the MX records, else the
// domain's own address (RFC 5321 §5.1).
func lookupMail(ctx context.Context, r MXResolver, domain string) mailReach {
	mxs, err := r.LookupMX(ctx, domain)
	switch {
	case err == nil && len(mxs) > 0:
		if len(mxs) == 1 && (mxs[0].Host == "." || mxs[0].Host == "") {
			return mailNullMX
		}
		return mailReachable
	case err != nil && !notFound(err):
		return mailUnknown
	}
	// No MX record: mail goes to the domain's own address, if it has one.
	_, err = r.LookupHost(ctx, domain)
	switch {
	case err == nil:
		return mailReachable
	case notFound(err):
		return mailNoHost
	}
	return mailUnknown
}
