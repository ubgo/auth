package oauth

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// ProviderKind is how a provider described by Settings talks to the app. It
// is a closed set: FromSettings refuses any other value.
type ProviderKind string

// The provider kinds FromSettings builds.
//
//ds:def id=oauth-providerkinds-5wn3kq8x owner=@khanakia stability=stable
const (
	// KindGoogle is Google sign-in through the Google preset. Its name
	// (route id) is always "google".
	KindGoogle ProviderKind = "google"
	// KindOIDC is any OpenID Connect issuer (Okta, Entra ID, Keycloak, a
	// customer's own single sign-on): an issuer, a client id and a secret
	// are all it needs.
	KindOIDC ProviderKind = "oidc"
)

// ProviderKindValues is every ProviderKind, for validation and
// documentation.
var ProviderKindValues = []ProviderKind{KindGoogle, KindOIDC}

// Defaults of an OpenID Connect provider whose Settings name neither.
//
//ds:def id=oauth-settingsdefaults-2kq7wn4x owner=@khanakia stability=stable
const (
	// DefaultOIDCID is the provider's name (its route id, and the provider
	// name its accounts are stored under) when Settings.ID is empty:
	// /auth/oauth/sso/start.
	DefaultOIDCID = "sso"
	// DefaultOIDCTitle is the provider's display name when Settings.Title
	// is empty: "Continue with Single sign-on".
	DefaultOIDCTitle = "Single sign-on"
)

// settingsReserved are the names an OpenID Connect provider may not take:
// the Google preset's, and the development stand-in's (oauthdev.ProviderID),
// whose accounts must never collide with a real provider's.
var settingsReserved = []string{googleName, "dev"}

// Settings is one sign-in provider as an app's configuration describes it:
// plain strings, the way they arrive from environment variables or a
// settings file. Which fields are used depends on Kind:
//
//   - KindGoogle: ClientID, ClientSecret, and optionally HostedDomain (a
//     Google Workspace domain the accounts must belong to: GoogleWorkspace)
//     or OwnedDomains (the app's own domains, whose addresses must belong
//     to their Workspace while any other address is let through:
//     GoogleOwnedDomains), not both. ID, Title and Issuer are ignored (the
//     name is "google", the display name "Google").
//   - KindOIDC: Issuer, ClientID, ClientSecret, and optionally ID (the
//     name, DefaultOIDCID when empty) and Title (the display name,
//     DefaultOIDCTitle when empty). HostedDomain and OwnedDomains are
//     refused: they check a Google claim.
//
//ds:def id=oauth-settings-7wk3nq9x owner=@khanakia stability=stable
type Settings struct {
	Kind         ProviderKind
	ID           string
	Title        string
	Issuer       string
	ClientID     string
	ClientSecret string
	// HostedDomain holds a Google provider to one Workspace domain: the
	// account chooser is narrowed to it and a profile without the verified
	// hd claim of that domain is refused (ErrNotInHostedDomain). Empty
	// accepts every Google account.
	HostedDomain string
	// OwnedDomains are the app's own domains: an address at one of them
	// signs in only with a Google account of that domain's Workspace (its
	// verified hd claim), so a personal account made with the address is
	// refused (ErrNotWorkspaceAccount); any other address is not checked
	// here. The account chooser stays open. A comma-separated list, as an
	// environment variable or a settings field holds it ("example.com,
	// example.org"), read by ParseOwnedDomains; a string, like every field,
	// so Settings stays comparable. Empty checks nothing. Refused together
	// with HostedDomain, which already holds every account to one Workspace.
	OwnedDomains string
}

// ErrSettings wraps every refusal of FromSettings, so a caller can tell a
// configuration mistake from any other failure at start-up.
var ErrSettings = errors.New("oauth.FromSettings")

// RouteID is the name of the provider these settings build: its route
// segment (/auth/oauth/<RouteID>/start) and the provider name its accounts
// are stored under, so it must never change for a provider in use. "" for a
// Kind FromSettings does not know.
//
//ds:def id=oauth-settings-routeid-4nq8wk2x owner=@khanakia stability=stable
func (s Settings) RouteID() string {
	switch s.Kind {
	case KindGoogle:
		return googleName
	case KindOIDC:
		if s.ID == "" {
			return DefaultOIDCID
		}
		return s.ID
	}
	return ""
}

// build turns one Settings into its provider, or says what is missing. A
// refusal names the kind and the missing part, never a value: a client
// secret must not reach a log through a start-up error.
func (s Settings) build() (Provider, error) {
	switch s.Kind {
	case KindGoogle:
		if s.ClientID == "" || s.ClientSecret == "" {
			return nil, fmt.Errorf("%w: Google needs both a client id and a client secret", ErrSettings)
		}
		owned, err := ParseOwnedDomains(s.OwnedDomains)
		if err != nil {
			return nil, fmt.Errorf("%w: Google's owned domains must be plain host names like example.com", ErrSettings)
		}
		if s.HostedDomain != "" && len(owned) > 0 {
			return nil, fmt.Errorf("%w: Google takes a hosted domain or owned domains, not both", ErrSettings)
		}
		g := GoogleWorkspace(s.ClientID, s.ClientSecret, s.HostedDomain)
		if len(owned) > 0 {
			g = GoogleOwnedDomains(s.ClientID, s.ClientSecret, owned...)
		}
		g.Icon = IconGoogle
		return g, nil
	case KindOIDC:
		if s.Issuer == "" || s.ClientID == "" || s.ClientSecret == "" {
			return nil, fmt.Errorf("%w: OIDC needs an issuer, a client id and a client secret", ErrSettings)
		}
		if s.HostedDomain != "" || strings.TrimSpace(s.OwnedDomains) != "" {
			return nil, fmt.Errorf("%w: a hosted domain or owned domains are Google settings; an OIDC issuer limits its own accounts", ErrSettings)
		}
		u, err := url.Parse(s.Issuer)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return nil, fmt.Errorf("%w: the OIDC issuer must be an http(s) URL", ErrSettings)
		}
		id := s.RouteID()
		if slices.Contains(settingsReserved, id) {
			return nil, fmt.Errorf("%w: the OIDC provider's id %q is taken by another provider", ErrSettings, id)
		}
		p := OIDC(id, strings.TrimSuffix(s.Issuer, "/"), s.ClientID, s.ClientSecret)
		p.DisplayName = s.Title
		if p.DisplayName == "" {
			p.DisplayName = DefaultOIDCTitle
		}
		p.Icon = IconSSO
		return p, nil
	}
	return nil, fmt.Errorf("%w: unknown provider kind %q", ErrSettings, s.Kind)
}

// FromSettings builds the providers an app's configuration describes, in
// the order given (the order of the buttons): Google through the Google
// preset with IconGoogle (GoogleWorkspace when HostedDomain is set, GoogleOwnedDomains when OwnedDomains is), an OpenID Connect issuer through OIDC with its
// display name and IconSSO. Pass the result to WithProviders.
//
// It refuses, with an error that wraps ErrSettings and names the kind and
// what is missing but never a value: a Google provider without both client
// values, a Google provider with both HostedDomain and OwnedDomains or an
// owned domain that is not a plain host name, an OIDC provider without an
// issuer and both client values or whose issuer is not an http(s) URL or
// that names a HostedDomain or OwnedDomains, an OIDC id that is "google" or "dev"
// or not a route-safe name, a name used twice, and an unknown kind. No
// settings at all is an empty list and no error, for an app that starts
// before its provider is configured.
//
//ds:def id=oauth-fromsettings-9wq2nk6x owner=@khanakia stability=stable
func FromSettings(list ...Settings) ([]Provider, error) {
	out := make([]Provider, 0, len(list))
	seen := make([]string, 0, len(list))
	for _, s := range list {
		prov, err := s.build()
		if err != nil {
			return nil, err
		}
		if slices.Contains(seen, prov.Name()) {
			return nil, fmt.Errorf("%w: the provider id %q is used twice", ErrSettings, prov.Name())
		}
		if err := ValidateProvider(prov); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSettings, err)
		}
		seen = append(seen, prov.Name())
		out = append(out, prov)
	}
	return out, nil
}
