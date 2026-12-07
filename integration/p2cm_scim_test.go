package integration

import (
	"context"
	"net/http"
	"testing"

	"github.com/ubgo/auth/plugin/scim"
)

// Email trust is per connection: a connection whose TrustEmailDomains is
// a.example stores a.example addresses verified and b.example ones not,
// another static connection (under the plugin-wide TrustEmails) is
// trusted, and a tenant's managed connection never is, so it cannot mint
// verified addresses in a domain it does not own. TrustEmail decides
// itself when set.
func TestSCIM_EmailTrustPerConnection(t *testing.T) {
	const tenantToken = "tenant-managed-token-0123456789abcdef"
	tenant := scim.VerifyBearerToken(func(_ context.Context, r scim.BearerRequest) (scim.Principal, error) {
		if r.Token != tenantToken {
			return scim.Principal{}, scim.ErrUnauthorized
		}
		return scim.Principal{ConnectionID: "tenant", CredentialID: "k", Scopes: scim.ScopeValues}, nil
	})
	eachEngine(t, func(t *testing.T, e *env) {
		w := newSCIMWorld(t, e, scim.TrustEmails(), tenant,
			scim.Connections(scim.Connection{ID: "scoped", TrustEmailDomains: []string{"a.example"}, Credentials: []scim.Credential{{ID: "full", Token: "scoped-token-0123456789abcdef0123"}}}))
		for _, c := range []struct {
			token, addr string
			verified    bool
		}{
			{"scoped-token-0123456789abcdef0123", "ann@a.example", true},
			{"scoped-token-0123456789abcdef0123", "bea@eng.a.example", true},
			{"scoped-token-0123456789abcdef0123", "cfo@b.example", false},
			{scimToken, "dan@acme.test", true},
			{tenantToken, "eve@acme.test", false},
		} {
			if code, out := w.do(t, http.MethodPost, "/Users", c.token, scimUser(c.addr, c.addr, "")); code != http.StatusCreated {
				t.Fatalf("provision %s: %d %v", c.addr, code, out)
			}
			id, ok := libraryUser(t, w.a, c.addr)
			if !ok || id.Verified() != c.verified {
				t.Fatalf("%s: found %v verified %v, want verified %v", c.addr, ok, id.Verified(), c.verified)
			}
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		w := newSCIMWorld(t, e, tenant, scim.TrustEmail(func(_ context.Context, conn, addr string) bool { return conn == "tenant" }))
		w.do(t, http.MethodPost, "/Users", tenantToken, scimUser("fay@acme.test", "fay@acme.test", ""))
		if id, ok := libraryUser(t, w.a, "fay@acme.test"); !ok || !id.Verified() {
			t.Fatalf("TrustEmail(tenant): %+v", id)
		}
	})
}
