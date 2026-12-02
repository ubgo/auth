package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ubgo/auth"
)

// Allow says who may sign in through the providers. An app whose client at a
// provider can be reached by every account of that provider (any Google
// account, any account of an issuer) is open to all of them unless it names
// who it is for; Allow is that naming, and AllowList enforces it.
//
// The rule, in order:
//   - a provider named in Exempt is not held to the list at all;
//   - Anyone admits every profile, verified or not;
//   - otherwise the provider must vouch for the address (a verified email),
//     and the address must be in Emails or its domain in Domains;
//   - for Google, when Domains holds exactly one domain and Emails is empty,
//     the account must also belong to that Google Workspace (its hd claim),
//     so a personal Google account that carries the domain's address is
//     refused too (HostedDomain).
//
// Entries are trimmed and compared in lower case; a domain may be written
// with a leading "@"; an empty entry is dropped, so a list read from a
// comma-separated setting needs no cleaning. A subdomain is not its parent:
// "eu.example.com" must be listed itself.
//
//ds:def id=oauth-allow-4kx9wq2m owner=@khanakia stability=stable
type Allow struct {
	// Domains are the email domains admitted ("example.com").
	Domains []string
	// Emails are the single addresses admitted ("alice@example.com").
	Emails []string
	// Anyone turns the lists off on purpose (a public demo): every profile
	// of every provider is admitted, and Domains and Emails are ignored.
	Anyone bool
	// Exempt are provider names (route ids) never held to the list, such as
	// a development stand-in that signs in made-up people.
	Exempt []string
	// Contact is whom a refused person should ask ("it@example.com", "the
	// data team"). Optional; RefusalMessage and the refusal's message name
	// it.
	Contact string
	// Development says the app runs in development, where a list that
	// names nobody is not a mistake: auth.New starts, and every sign-in
	// through a provider that is not exempt is refused until someone is
	// named. Outside development (the default) auth.New refuses such a
	// list with ErrAllowNobody.
	Development bool
}

// CodeEmailNotAllowed is the code of ErrEmailNotAllowed, the one a sign-in
// page keys its sentence on (?error=oauth.email_not_allowed).
//
//ds:def id=oauth-codeemailnotallowed-7nq3wk5x owner=@khanakia stability=stable
const CodeEmailNotAllowed = "oauth.email_not_allowed"

// ErrEmailNotAllowed refuses a sign-up, sign-in, link or re-authentication
// whose profile AllowList does not admit, before anything is written. The
// error a request receives carries Allow.RefusalMessage as its message, so
// it names the contact when one is set; it matches this value under
// errors.Is either way.
var ErrEmailNotAllowed = auth.NewError(CodeEmailNotAllowed, http.StatusForbidden, allowRefusal+" "+allowAskNobody)

// ErrAllowNobody is auth.New's refusal of an AllowList that names nobody
// (no domain, no address) without Anyone while a provider is held to it:
// either nobody could sign in, or the list was forgotten and the app was
// meant to be closed. Name who may sign in, or set Anyone on purpose;
// Allow.Development starts anyway and admits nobody.
var ErrAllowNobody = errors.New("oauth.AllowList: a provider is set but nobody is named who may sign in: list Domains or Emails, or set Anyone on purpose")

// ErrAllowListTwice is auth.New's refusal of two AllowList options: one
// answer to "who may sign in" is the point of the list.
var ErrAllowListTwice = errors.New("oauth.AllowList: given more than once; who may sign in is one list")

// The two halves of the refusal sentence.
const (
	allowRefusal   = "This email address is not allowed to sign in."
	allowAskNobody = "Ask the person who runs this app to add your address or its domain."
)

// googleName is the name of the Google preset (Google), the provider the
// hosted-domain rule applies to.
const googleName = "google"

// googleHostedDomainClaim is the claim in which Google names the Workspace
// domain of an account; absent for a personal account. The same name is the
// authorization parameter that narrows Google's account chooser.
const googleHostedDomainClaim = "hd"

// normalized returns the rule with every entry trimmed, lower-cased, a
// leading "@" removed, and empty and repeated entries dropped.
func (r Allow) normalized() Allow {
	clean := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, v := range in {
			v = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "@")))
			if v != "" && !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
		return out
	}
	r.Domains = clean(r.Domains)
	r.Emails = clean(r.Emails)
	r.Contact = strings.TrimSpace(r.Contact)
	return r
}

// Restricted reports whether the rule limits who may sign in: a domain or an
// address is listed and Anyone is off.
func (r Allow) Restricted() bool {
	r = r.normalized()
	return !r.Anyone && (len(r.Domains) > 0 || len(r.Emails) > 0)
}

// HostedDomain is the one Google Workspace domain Google accounts must
// belong to: the single entry of Domains when Emails is empty and Anyone is
// off, else "" (no Workspace is pinned). With it set, AllowList refuses a
// Google profile whose hd claim is another domain or absent, and narrows
// Google's account chooser to the domain (a hint only; the claim check is
// the enforcement).
//
//ds:def id=oauth-allow-hosteddomain-2wk8nq5x owner=@khanakia stability=stable
func (r Allow) HostedDomain() string {
	r = r.normalized()
	if r.Anyone || len(r.Domains) != 1 || len(r.Emails) != 0 {
		return ""
	}
	return r.Domains[0]
}

// Admits reports whether a profile from provider (its name, the route id)
// may sign in under the rule. AllowList applies exactly this.
//
//ds:def id=oauth-allow-admits-9qx3mk7w owner=@khanakia stability=stable
func (r Allow) Admits(provider string, prof Profile) bool {
	if slices.Contains(r.Exempt, provider) {
		return true
	}
	r = r.normalized()
	if r.Anyone {
		return true
	}
	addr := strings.ToLower(strings.TrimSpace(prof.Email))
	at := strings.LastIndexByte(addr, '@')
	if !prof.EmailVerified || at <= 0 || at == len(addr)-1 {
		return false
	}
	if provider == googleName {
		if hd := r.HostedDomain(); hd != "" && !strings.EqualFold(allowClaim(prof.Claims, googleHostedDomainClaim), hd) {
			return false
		}
	}
	return slices.Contains(r.Emails, addr) || slices.Contains(r.Domains, addr[at+1:])
}

// allowClaim reads a string claim from the provider's raw answer; "" when
// absent or not a JSON string.
func allowClaim(claims map[string]json.RawMessage, name string) string {
	raw, ok := claims[name]
	if !ok {
		return ""
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	return v
}

// RefusalMessage is the sentence for a refused person: that the address is
// not allowed, and whom to ask (Contact when set). It is the message of the
// error a refused request receives; a sign-in page that lands on
// ?error=oauth.email_not_allowed shows it, or its own words.
//
//ds:def id=oauth-allow-refusalmessage-5nk2wq8x owner=@khanakia stability=stable
func (r Allow) RefusalMessage() string {
	if c := strings.TrimSpace(r.Contact); c != "" {
		return allowRefusal + " Ask " + c + " to add your address or its domain."
	}
	return allowRefusal + " " + allowAskNobody
}

// refusal is ErrEmailNotAllowed carrying this rule's message.
func (r Allow) refusal() *auth.Error {
	return &auth.Error{Code: ErrEmailNotAllowed.Code, Status: ErrEmailNotAllowed.Status, Message: r.RefusalMessage()}
}

// AllowList holds every provider sign-in to rule: a profile the rule does
// not admit (Allow.Admits) is refused with ErrEmailNotAllowed before
// anything is written, on sign-up, sign-in, link and re-authentication, for
// the redirect flow and for ID tokens alike. It is a ValidateProfile hook,
// so it runs in option order with any other.
//
// auth.New refuses a rule that names nobody while a provider is held to it
// (ErrAllowNobody), unless Allow.Anyone says so on purpose or
// Allow.Development says the app runs in development; and a second
// AllowList (ErrAllowListTwice). When the rule pins one Google Workspace
// (Allow.HostedDomain), the Google preset's account chooser is narrowed to
// it, unless its AuthParams already carry an hd value.
//
// Off by default: without the option every profile a provider returns may
// sign in, as before.
//
//ds:def id=oauth-allowlist-6wq3nk8x owner=@khanakia stability=stable
func AllowList(rule Allow) Option {
	return func(p *Plugin) {
		p.allowLists++
		p.allow = &rule
		refusal := rule.refusal()
		p.validate = append(p.validate, func(_ context.Context, _ *auth.Call, ev ProfileEvent) error {
			if rule.Admits(ev.Provider, ev.Profile) {
				return nil
			}
			return refusal
		})
	}
}

// validateAllowList is AllowList's part of Validate.
func (p *Plugin) validateAllowList() error {
	if p.allow == nil {
		return nil
	}
	if p.allowLists > 1 {
		return ErrAllowListTwice
	}
	if p.allow.Anyone || p.allow.Restricted() || p.allow.Development {
		return nil
	}
	for _, prov := range p.providers {
		if !slices.Contains(p.allow.Exempt, prov.Name()) {
			return fmt.Errorf("%w (provider %q)", ErrAllowNobody, prov.Name())
		}
	}
	return nil
}

// hintHostedDomain narrows the Google preset's account chooser to the one
// Workspace AllowList pins, leaving an hd the app set itself alone.
func (p *Plugin) hintHostedDomain() {
	if p.allow == nil {
		return
	}
	hd := p.allow.HostedDomain()
	if hd == "" || slices.Contains(p.allow.Exempt, googleName) {
		return
	}
	for _, prov := range p.providers {
		g, ok := prov.(*OAuth2)
		if !ok || g.ID != googleName || g.AuthParams.Get(googleHostedDomainClaim) != "" {
			continue
		}
		params := url.Values{}
		for k, v := range g.AuthParams {
			params[k] = append([]string(nil), v...)
		}
		params.Set(googleHostedDomainClaim, hd)
		g.AuthParams = params
	}
}
