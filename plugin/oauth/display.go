package oauth

import (
	"context"

	"github.com/ubgo/auth"
)

// Labeler is a Provider with a name for people, shown on a sign-in button
// ("Google", "Okta at Acme"). *OAuth2 and *OIDCProvider implement it through
// their DisplayName; a Provider that does not is listed under its Name.
//
//ds:def id=labeler-c5wq8nxt owner=@khanakia stability=stable
type Labeler interface {
	Provider
	// Label is the display name; "" falls back to Name.
	Label() string
}

// Describer is a Provider that says more for a sign-in page than its name:
// the key of its mark and whether it is a development stand-in. *OAuth2 and
// *OIDCProvider implement it through their Icon and Development fields; a
// Provider that does not is listed with neither.
//
//ds:def id=oauth-describer-3wq8nk5x owner=@khanakia stability=stable
type Describer interface {
	Provider
	// Describe is what the providers list adds to the id and the name.
	Describe() Description
}

// Description is what a Describer adds to its entry of the providers list.
type Description struct {
	// Icon is the key of the provider's mark (IconGoogle, IconSSO, or the
	// app's own key); "" for none.
	Icon string
	// Development is true for a stand-in that exists only in development.
	Development bool
}

// The icon keys the library itself uses. A key names a mark and is never a
// picture: the page maps it, and falls back to a generic mark for a key it
// does not know.
//
//ds:def id=oauth-iconkeys-8kq2wn5x owner=@khanakia stability=stable
const (
	// IconGoogle is Google's mark.
	IconGoogle = "google"
	// IconSSO is the generic single sign-on mark: an OpenID Connect issuer,
	// a development stand-in.
	IconSSO = "sso"
)

// ProviderInfo is one provider in the providers list: its id, the route
// segment of its start link, its display name, and what the provider says
// of itself for a sign-in page (Describer). Nothing secret. Icon and
// Development are left out of the JSON when the provider sets neither, so
// the answer of an app that sets neither is what it was.
//
//ds:def id=providerinfo-x2kt7wnq owner=@khanakia stability=stable
type ProviderInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Icon is the key of the provider's mark, "" when it names none.
	Icon string `json:"icon,omitempty"`
	// Development is true for a development stand-in only.
	Development bool `json:"development,omitempty"`
}

// ProvidersResult is the output of the providers route.
type ProvidersResult struct {
	Providers []ProviderInfo `json:"providers"`
}

// Providers lists the providers in use, in configuration order, with their
// display names, icon keys and development marks: what a sign-in page needs
// to draw one button per provider (each linking to /oauth/<id>/start). A
// provider SkipBrokenProviders left out is not listed. The names declared
// with WithProviderSource follow WithProviders' providers, each listed only
// while its source has a provider; Providers asks the sources with
// context.Background(), ProvidersContext with the caller's context.
//
//ds:def id=plugin-providers-q4wm8xkn owner=@khanakia stability=stable
func (p *Plugin) Providers() []ProviderInfo { return p.ProvidersContext(context.Background()) }

// ProvidersContext is Providers with the context the sources are asked
// with (WithProviderSource); the providers route uses the request's.
func (p *Plugin) ProvidersContext(ctx context.Context) []ProviderInfo {
	live := p.live()
	for _, name := range p.sourceNames() {
		if prov := p.fromSource(ctx, name); prov != nil {
			live = append(live, prov)
		}
	}
	out := make([]ProviderInfo, 0, len(live))
	for _, prov := range live {
		info := ProviderInfo{ID: prov.Name(), Name: labelOf(prov)}
		if d, ok := prov.(Describer); ok {
			desc := d.Describe()
			info.Icon, info.Development = desc.Icon, desc.Development
		}
		out = append(out, info)
	}
	return out
}

// labelOf is a provider's display name, its Name when it has none.
func labelOf(prov Provider) string {
	if l, ok := prov.(Labeler); ok {
		return firstOf(l.Label(), prov.Name())
	}
	return prov.Name()
}

func (p *Plugin) doProviders(ctx context.Context, _ *auth.Call, _ struct{}) (ProvidersResult, error) {
	return ProvidersResult{Providers: p.ProvidersContext(ctx)}, nil
}
