package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/ubgo/auth"
)

// Owned domains: Google sign-in open to every Google account, with the
// addresses at the app's own domains held to their Google Workspace.
//
// An organisation that signs its staff in with Google Workspace (example.com)
// and lets partners in by their own addresses (bob@partner.example, a
// personal Gmail) cannot use GoogleWorkspace: every sign-in would have to
// carry hd=example.com, and the partners would be locked out. Without any
// check, a personal Google account that holds an @example.com address
// (Google lets anyone make one for an address they can receive mail at; a
// former employee whose Workspace account was deleted can) signs in with that
// verified address and matches every rule written for "@example.com".
//
// The owned-domains rule closes that without closing the door: an address at
// one of the owned domains is accepted only when Google's hd claim, the
// Workspace the account belongs to, is that same domain; any other address
// is not looked at here, and the app's own rules (an AllowList, a
// ValidateProfile hook) decide about it. The authorization URL carries no hd
// hint, so Google's account chooser stays open to every account.

// CodeNotWorkspaceAccount is the code of ErrNotWorkspaceAccount, the one a
// sign-in page keys its sentence on (?error=oauth.not_workspace_account).
//
//ds:def id=oauth-codenotworkspaceaccount-6vq2nk8w owner=@khanakia stability=stable
const CodeNotWorkspaceAccount = "oauth.not_workspace_account"

// ErrNotWorkspaceAccount is the answer to a sign-in whose address is at one
// of the provider's owned domains (GoogleOwnedDomains, Settings.OwnedDomains,
// IDTokenConfig.OwnedDomains) while the Google account is not that domain's
// Workspace account: a personal account made with the address, or an account
// of another Workspace. Its own code, apart from ErrNotInHostedDomain, lets
// the app's error page say "use your organization account" to someone who
// may well have one, rather than "you are not allowed". It is the answer on
// the redirect flow and on the ID-token route alike.
//
//ds:def id=oauth-errnotworkspaceaccount-4kw9qn3x owner=@khanakia stability=stable
var ErrNotWorkspaceAccount = auth.NewError(CodeNotWorkspaceAccount, http.StatusForbidden, "This address belongs to an organization that signs in with its Google Workspace accounts, and this Google account is not one of them. Sign in with your organization account.")

// ErrOwnedDomain is a Google profile refused by the owned-domains rule: its
// address is at an owned domain and its hd claim is another domain or none.
// It wraps ErrExchange; a callback or the ID-token route answers it as
// ErrNotWorkspaceAccount, and the log says which hd answered.
var ErrOwnedDomain = fmt.Errorf("%w: the address is at an owned domain and the account is not that domain's Google Workspace account", ErrExchange)

// ErrOwnedDomainEntry is an owned domain that is not a plain host name:
// ParseOwnedDomains' refusal, FromSettings' (wrapped in ErrSettings) and
// ValidateProvider's for IDTokenConfig.OwnedDomains. A provider whose
// profile reader was built from such a list refuses every sign-in rather
// than run without the check.
var ErrOwnedDomainEntry = errors.New("oauth: an owned domain must be a plain ASCII host name with a dot, like example.com (an internationalized domain in its xn-- form)")

// maxDomainLength and maxLabelLength are the DNS limits on a host name and
// on each of its labels (RFC 1035 section 2.3.4).
const (
	maxDomainLength = 253
	maxLabelLength  = 63
)

// ParseOwnedDomains turns a list of owned domains as an operator writes them
// into the list the rule compares with: every entry may hold several domains
// separated by commas; each is trimmed, lower-cased, stripped of one leading
// "@" and one trailing "."; empty and repeated entries are dropped. An entry
// that is not then a plain ASCII host name with at least one dot is refused
// with ErrOwnedDomainEntry, naming it: a domain that could never match an
// address (a wildcard, a URL, an address, a Unicode spelling of a domain
// Google may send in its xn-- form) must not leave that domain unchecked.
//
// A subdomain is not its parent: owning example.com says nothing about
// eu.example.com, which is listed itself when it is owned too.
//
//ds:def id=oauth-parseowneddomains-8nq3wk5v owner=@khanakia stability=stable
func ParseOwnedDomains(entries ...string) ([]string, error) {
	var out []string
	for _, entry := range entries {
		for _, d := range strings.Split(entry, ",") {
			d = strings.TrimSpace(d)
			d = strings.TrimPrefix(d, "@")
			d = strings.TrimSuffix(strings.ToLower(d), ".")
			if d == "" {
				continue
			}
			if !plainHostName(d) {
				return nil, fmt.Errorf("%w: %q", ErrOwnedDomainEntry, d)
			}
			if !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	return out, nil
}

// plainHostName reports whether d (already lower-cased) is an ASCII host
// name of at least two labels, each 1 to 63 letters, digits and hyphens
// that neither starts nor ends with a hyphen.
func plainHostName(d string) bool {
	if len(d) > maxDomainLength {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > maxLabelLength || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// normalizeDomain is a domain as the rule compares it: trimmed, lower-cased,
// without a trailing dot.
func normalizeDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

// isASCII reports whether s holds only ASCII bytes.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// ownedDomainOf applies the owned-domains rule to an address and the hd claim
// the provider sent with it. It returns the owned domain the address is at
// (the domain the account must belong to), and whether the account is
// refused. An address that is not at an owned domain, or no address at all,
// is not checked ("", false). An address whose domain is not plain ASCII is
// refused when any domain is owned: it cannot be compared with the owned list
// safely (Google may name an internationalized domain in either form), and
// accepting it unchecked could let an owned domain through.
func ownedDomainOf(owned []string, email, hd string) (domain string, refused bool) {
	if len(owned) == 0 {
		return "", false
	}
	addr := strings.TrimSpace(email)
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return "", false
	}
	domain = normalizeDomain(addr[at+1:])
	switch {
	case domain == "":
		return "", false
	case !isASCII(domain):
		return domain, true
	case !slices.Contains(owned, domain):
		return "", false
	}
	return domain, normalizeDomain(hd) != domain
}

// GoogleOwnedDomains is Google sign-in open to every Google account, with
// the addresses at the app's own domains held to their Google Workspace: an
// address at one of owned is accepted only when the profile's hd claim is
// that same domain, so a personal Google account made with the address (or
// an account of another Workspace, another owned domain's included) is
// refused with ErrNotWorkspaceAccount. Any other address (a partner's, a
// personal Gmail) is not checked here; the app's own rules decide about it.
// The authorization URL carries no hd hint, so the account chooser offers
// every account.
//
// owned is read by ParseOwnedDomains (entries may be comma-separated; case,
// a leading "@" and a trailing dot do not matter; a subdomain is not its
// parent). An entry that is not a plain host name makes every sign-in
// through the provider fail (ErrProviderFailed, the reason logged) rather
// than run without the check; FromSettings refuses such a list at start-up
// instead. An empty list is plain Google. Use GoogleWorkspace instead when
// every account must belong to one Workspace.
//
// A provider built here can come from a WithProviderSource source, so an
// app whose owned domains are a run-time setting rebuilds it when the
// setting changes; FromSettings builds it from Settings.OwnedDomains. The
// preset accepts no ID tokens; an app that adds native ID-token sign-in sets
// IDToken to GoogleIDTokensOwned(owned, audiences...), which holds that path
// to the same rule. OnWorkspaceRefused hears of every refusal, for an audit
// trail.
//
//ds:def id=oauth-googleowneddomains-3wq8kn6v owner=@khanakia stability=stable
func GoogleOwnedDomains(clientID, clientSecret string, owned ...string) *OAuth2 {
	g := Google(clientID, clientSecret)
	if list, err := ParseOwnedDomains(owned...); err != nil || len(list) > 0 {
		g.FetchProfile = GoogleProfileOwned(GoogleUserInfoURL, owned...)
	}
	return g
}

// GoogleProfileOwned is GoogleProfile holding the addresses at the owned
// domains to their Workspace, GoogleOwnedDomains' profile reader: a userinfo
// answer whose address is at one of owned and whose hd claim is not that
// domain is refused (ErrOwnedDomain, answered ErrNotWorkspaceAccount). Use it
// with a userinfo URL of your own (a test's fake Google). An owned list
// ParseOwnedDomains refuses gives a reader that refuses every profile.
//
//ds:def id=oauth-googleprofileowned-7kn2wq4x owner=@khanakia stability=stable
func GoogleProfileOwned(u string, owned ...string) func(ctx context.Context, hc *http.Client, accessToken string) (Profile, error) {
	list, err := ParseOwnedDomains(owned...)
	if err != nil {
		return func(context.Context, *http.Client, string) (Profile, error) {
			return Profile{}, fmt.Errorf("%w: %w", ErrExchange, err)
		}
	}
	return userInfoProfile(u, "", ownedCheck(list))
}

// ownedCheck is the owned-domains rule as a userinfo check.
func ownedCheck(owned []string) profileCheck {
	if len(owned) == 0 {
		return nil
	}
	return func(p Profile, hd string) error {
		if domain, refused := ownedDomainOf(owned, p.Email, hd); refused {
			return &workspaceRefusal{rule: WorkspaceRuleOwnedDomain, cause: ErrOwnedDomain, profile: p, claimed: hd, required: domain}
		}
		return nil
	}
}

// GoogleIDTokensOwned is GoogleIDTokens holding the addresses at the owned
// domains to their Workspace, the native counterpart of GoogleOwnedDomains:
// a token whose email is at one of owned and whose hd claim is not that
// domain is refused with ErrNotWorkspaceAccount; any other token is checked
// as GoogleIDTokens checks it. ValidateProvider refuses an owned list
// ParseOwnedDomains refuses.
//
//ds:def id=oauth-googleidtokensowned-5vk8nq2w owner=@khanakia stability=stable
func GoogleIDTokensOwned(owned []string, audiences ...string) IDTokenConfig {
	cfg := GoogleIDTokens(audiences...)
	cfg.OwnedDomains = slices.Clone(owned)
	return cfg
}

// WorkspaceRule names which Google Workspace rule refused an account.
type WorkspaceRule string

// The Workspace rules.
const (
	// WorkspaceRuleHostedDomain: every account must belong to one Workspace
	// (GoogleWorkspace, GoogleProfileFor, Settings.HostedDomain,
	// IDTokenConfig.HostedDomain).
	WorkspaceRuleHostedDomain WorkspaceRule = "hosted_domain"
	// WorkspaceRuleOwnedDomain: an address at an owned domain must belong to
	// that domain's Workspace (GoogleOwnedDomains, GoogleProfileOwned,
	// Settings.OwnedDomains, IDTokenConfig.OwnedDomains).
	WorkspaceRuleOwnedDomain WorkspaceRule = "owned_domain"
)

// workspaceRefusal is the error a Workspace rule returns: it unwraps to the
// rule's sentinel (ErrHostedDomain or ErrOwnedDomain on the redirect flow,
// ErrIDTokenInvalid or ErrOwnedDomain on the ID-token path) and carries the
// profile it refused, so the plugin can tell OnWorkspaceRefused hooks who
// was turned away.
type workspaceRefusal struct {
	rule     WorkspaceRule
	cause    error
	profile  Profile
	claimed  string
	required string
}

// Error keeps the shape the log has always shown: the rule, then the hd
// that answered and the domain that was wanted.
func (e *workspaceRefusal) Error() string {
	return fmt.Sprintf("%v: hd %q, want %q", e.cause, e.claimed, e.required)
}

// Unwrap is the rule's sentinel, for errors.Is.
func (e *workspaceRefusal) Unwrap() error { return e.cause }

// WorkspaceRefusalEvent is what a WorkspaceRefusalHook sees: a Google
// account the provider's Workspace rule turned away before the person was
// looked up or anything was written.
//
//ds:def id=oauth-workspacerefusalevent-2nq7wk4v owner=@khanakia stability=stable
type WorkspaceRefusalEvent struct {
	// Provider is the provider's name (its route id).
	Provider string
	// Rule is the rule that refused: WorkspaceRuleHostedDomain or
	// WorkspaceRuleOwnedDomain.
	Rule WorkspaceRule
	// Code is the error code the request was answered with:
	// oauth.hosted_domain, oauth.not_workspace_account, or
	// oauth.id_token_invalid for a hosted-domain refusal on the ID-token
	// route (which answers one code for every refused token).
	Code string
	// Subject, Email and EmailVerified are the refused account as the
	// provider described it.
	Subject       string
	Email         string
	EmailVerified bool
	// HostedDomain is the hd claim the provider sent, "" for none (a
	// personal account).
	HostedDomain string
	// Domain is the Workspace domain the account had to belong to: the
	// provider's hosted domain, or the owned domain the address is at.
	Domain string
	// IDToken is true when the refusal came on an ID-token route (sign-in
	// or re-authentication) rather than the redirect flow.
	IDToken bool
}

// WorkspaceRefusalHook hears of every account a Workspace rule refused. It
// runs once the call's transaction has ended (an auth.OperationHook
// Finally), so a row it writes for the audit trail is not rolled back with
// the refusal; it must use the database handle, not the transaction. Its
// error is logged; the refusal stands either way.
//
//ds:def id=oauth-workspacerefusalhook-9wk3nq7x owner=@khanakia stability=stable
type WorkspaceRefusalHook func(ctx context.Context, c *auth.Call, ev WorkspaceRefusalEvent) error

// OnWorkspaceRefused adds a WorkspaceRefusalHook, which hears of every
// Google account the provider's Workspace rule refused (GoogleWorkspace's
// hosted domain, GoogleOwnedDomains' owned domains, and their ID-token
// counterparts), on sign-in, link and re-authentication, for the redirect
// flow, provider-initiated sign-in and the ID-token routes. Several run in
// order. Without it a refusal is only logged; with it the app can keep an
// audit row of who was turned away and why.
//
//ds:def id=oauth-onworkspacerefused-6kq2wn8v owner=@khanakia stability=stable
func OnWorkspaceRefused(fn WorkspaceRefusalHook) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauth.OnWorkspaceRefused", fn) {
			return
		}
		p.onWorkspace = append(p.onWorkspace, fn)
	}
}

// workspaceRefusals holds the refusals a call found until its Finally hook
// reports them, keyed by the call.
type workspaceRefusals struct {
	mu sync.Mutex
	m  map[*auth.Call][]WorkspaceRefusalEvent
}

func (s *workspaceRefusals) add(c *auth.Call, ev WorkspaceRefusalEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[*auth.Call][]WorkspaceRefusalEvent{}
	}
	s.m[c] = append(s.m[c], ev)
}

func (s *workspaceRefusals) take(c *auth.Call) []WorkspaceRefusalEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	evs := s.m[c]
	delete(s.m, c)
	return evs
}

// noteWorkspaceRefusal queues err for the OnWorkspaceRefused hooks when it
// is a Workspace rule's refusal and there are hooks; answered is the error
// the request is answered with. A call without an *auth.Call (none in the
// Go API's direct paths) has no Finally to report it in.
func (p *Plugin) noteWorkspaceRefusal(c *auth.Call, provider string, err, answered error, idToken bool) {
	if len(p.onWorkspace) == 0 || c == nil {
		return
	}
	var r *workspaceRefusal
	if !errors.As(err, &r) {
		return
	}
	ev := WorkspaceRefusalEvent{
		Provider: provider, Rule: r.rule, Subject: r.profile.Subject, Email: r.profile.Email, EmailVerified: r.profile.EmailVerified,
		HostedDomain: r.claimed, Domain: r.required, IDToken: idToken,
	}
	var ae *auth.Error
	if errors.As(answered, &ae) {
		ev.Code = ae.Code
	}
	p.workspace.add(c, ev)
}

// reportWorkspaceRefusals runs the OnWorkspaceRefused hooks for the
// refusals a call found; the operation hook's Finally calls it.
func (p *Plugin) reportWorkspaceRefusals(ctx context.Context, c *auth.Call) {
	for _, ev := range p.workspace.take(c) {
		for _, fn := range p.onWorkspace {
			if err := fn(ctx, c, ev); err != nil {
				c.Auth.Logger().Error("oauth: an OnWorkspaceRefused hook failed", "provider", ev.Provider, "error", err)
			}
		}
	}
}
