package integration

import (
	"errors"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/oauth"
)

// A multi-tenant Microsoft provider (common, organizations, consumers) lets
// any Entra tenant sign in, and a tenant's own admin sets the address it
// returns: trusting that address (TrustedProviders) hands any account whose
// address is known to whoever creates a tenant (nOAuth). The preset's docs
// used to recommend it.

// TestTrustedProviders_RefusesMultiTenantMicrosoft: auth.New refuses
// TrustedProviders naming a multi-tenant Microsoft preset; a single tenant,
// or the multi-tenant preset without trust, starts; a provider source that
// gives a trusted multi-tenant preset gives nothing.
func TestTrustedProviders_RefusesMultiTenantMicrosoft(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		const tenant = "00000000-0000-0000-0000-000000000001"
		start := func(opts ...oauth.Option) error {
			a, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), oauth.New(opts...)))
			if err == nil {
				a.Close()
			}
			return err
		}
		for _, alias := range []string{"common", "organizations", "consumers", "Common"} {
			if err := start(oauth.WithProviders(oauth.Microsoft(alias, "id", "secret")), oauth.TrustedProviders("microsoft")); !errors.Is(err, oauth.ErrTrustedAnyTenant) {
				t.Errorf("TrustedProviders with tenant %q = %v, want ErrTrustedAnyTenant", alias, err)
			}
		}
		if err := start(oauth.WithProviders(oauth.Microsoft(tenant, "id", "secret")), oauth.TrustedProviders("microsoft")); err != nil {
			t.Fatalf("a single tenant, trusted: %v", err)
		}
		if err := start(oauth.WithProviders(oauth.Microsoft("common", "id", "secret"))); err != nil {
			t.Fatalf("multi-tenant, not trusted: %v", err)
		}

		src := &switchSource{set: map[string]oauth.Provider{}}
		op := oauth.New(oauth.WithProviderSource(src, "microsoft"), oauth.TrustedProviders("microsoft"))
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		src.put("microsoft", oauth.Microsoft("common", "id", "secret"))
		if got := providersList(t, a); got != `{"providers":[]}` {
			t.Fatalf("a source's trusted multi-tenant preset is listed: %s", got)
		}
		src.put("microsoft", oauth.Microsoft(tenant, "id", "secret"))
		if got := providersList(t, a); got == `{"providers":[]}` {
			t.Fatal("a source's single-tenant preset must be listed")
		}
	})
}
