package integration

import (
	"context"
	"errors"
	"testing"

	"github.com/ubgo/auth/plugin/oauthprovider"
)

// TestOAuthProvider_CreateClientIsOneWrite: a client and its default
// resource links are written in one transaction. Each database call of
// CreateClient is failed in turn: the failure reaches the caller and no
// client is left behind, not even one whose links failed after its own row
// was written. A requested resource that is not allowed is refused before
// anything is written.
func TestOAuthProvider_CreateClientIsOneWrite(t *testing.T) {
	const second = "https://api2.example.com/v1"
	opts := []oauthprovider.Option{
		oauthprovider.Scopes("openid", "profile", "email", "offline_access", "api:read"),
		oauthprovider.ProtectedResource(opResource, "api:read"), oauthprovider.ProtectedResource(second, "api:read"),
		oauthprovider.RegistrationDefaultResources(opResource, second),
	}
	spec := oauthprovider.ClientSpec{ClientMetadata: oauthprovider.ClientMetadata{Name: "Widgets", RedirectURIs: []string{opRedirect}}}
	faulted := 0
	for k := 1; k <= maxFaultSteps; k++ {
		e := newFaultEnv(t)
		o := newOPEnv(t, e.env, opts...)
		e.f.arm(k)
		_, err := o.op.CreateClient(context.Background(), spec)
		reached := e.f.disarm()
		left := must[[]oauthprovider.Client](t)(o.op.AllClients(context.Background()))
		if !reached {
			if err != nil || len(left) != 1 {
				t.Fatalf("run with no fault (step %d): %v, %d clients", k, err, len(left))
			}
			links := must[[]oauthprovider.ClientResourceLink](t)(o.op.ClientResourceLinks(context.Background(), left[0].ClientID))
			if len(links) != 2 {
				t.Fatalf("links = %+v, want both defaults", links)
			}
			if faulted < 3 {
				t.Fatalf("only %d database calls were faulted; the client and its two links are three writes", faulted)
			}
			break
		}
		faulted++
		if !errors.Is(err, errFault) {
			t.Errorf("fault at database call %d became %v", k, err)
		}
		if len(left) != 0 {
			t.Errorf("fault at database call %d left %d clients behind", k, len(left))
		}
	}

	eachEngine(t, func(t *testing.T, e *env) {
		o := newOPEnv(t, e, opts...)
		bad := spec
		bad.Resources = []string{"https://elsewhere.example.com/"}
		if _, err := o.op.CreateClient(context.Background(), bad); !errors.Is(err, oauthprovider.ErrInvalidTarget) {
			t.Fatalf("a resource that is not allowed: %v", err)
		}
		if left := must[[]oauthprovider.Client](t)(o.op.AllClients(context.Background())); len(left) != 0 {
			t.Fatalf("the refused registration left %d clients", len(left))
		}
	})
}
