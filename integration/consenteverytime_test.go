package integration

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"sync"
	"testing"

	"github.com/ubgo/auth/plugin/oauthprovider"
)

// consentShown runs authorize and reports whether it sent the browser to
// the consent page (false: a code went straight back to the client).
func consentShown(t *testing.T, o opEnv, in oauthprovider.AuthorizeRequest) (bool, error) {
	t.Helper()
	res, err := o.op.Authorize(request(o.a, o.token), in)
	if err != nil {
		return false, err
	}
	u := must[*url.URL](t)(url.Parse(res.RedirectTo))
	if u.Path == "/consent" {
		return true, nil
	}
	if u.Query().Get("code") == "" {
		t.Fatalf("authorize answered %s", res.RedirectTo)
	}
	return false, nil
}

// TestOAuthProvider_ConsentEveryTime: with ConsentEveryTime a person who
// approved a client is asked again at the next authorization, and the
// next, though the stored consent covers the request; each approval is
// still recorded, so the consent list shows the client and revoking it
// works. prompt=none answers consent_required. A SkipConsent client is
// never asked. Without the option the second authorization reuses the
// stored consent, as before.
//
//ds:def id=testoauthprovider-consenteverytime-6nb2wq8x owner=@khanakia stability=stable
func TestOAuthProvider_ConsentEveryTime(t *testing.T) {
	for _, on := range []bool{true, false} {
		eachEngine(t, func(t *testing.T, e *env) {
			var opts []oauthprovider.Option
			if on {
				opts = append(opts, oauthprovider.ConsentEveryTime())
			}
			o := newOPEnv(t, e, opts...)
			reg := o.client(t, oauthprovider.ClientSpec{})
			o.code(t, authzReq(reg.ClientID)) // the first approval, through the consent page
			for i := range 2 {
				shown := must[bool](t)(consentShown(t, o, authzReq(reg.ClientID)))
				if shown != on {
					t.Fatalf("authorization %d after the approval: consent page %v, want %v", i+2, shown, on)
				}
				if on {
					o.code(t, authzReq(reg.ClientID))
				}
			}
			list := must[oauthprovider.ConsentList](t)(o.op.Consents(request(o.a, o.token)))
			if len(list.Consents) != 1 || list.Consents[0].ClientID != reg.ClientID {
				t.Fatalf("consents recorded = %+v", list.Consents)
			}
			if !on {
				return
			}
			none := authzReq(reg.ClientID)
			none.Prompt = "none"
			if _, err := o.op.Authorize(request(o.a, o.token), none); !errors.Is(err, oauthprovider.ErrConsentRequired) {
				t.Fatalf("prompt=none: %v", err)
			}
			first := o.client(t, oauthprovider.ClientSpec{SkipConsent: true})
			if shown := must[bool](t)(consentShown(t, o, authzReq(first.ClientID))); shown {
				t.Fatal("a SkipConsent client was asked")
			}
			if err := o.op.RevokeConsent(request(o.a, o.token), reg.ClientID); err != nil {
				t.Fatalf("revoking the recorded consent: %v", err)
			}
		})
	}
}

// TestOAuthProvider_ConsentEveryTimeWhen: the rule asks every time for
// authorizations of the MCP server, while the same client keeps its
// remembered consent for the app's own API; it is never called for a
// SkipConsent client, and a rule that fails fails the authorization
// instead of skipping the consent page.
//
//ds:def id=testoauthprovider-consenteverytimewhen-2vr7kd4m owner=@khanakia stability=stable
func TestOAuthProvider_ConsentEveryTimeWhen(t *testing.T) {
	const mcp, own = "https://mcp.example.com/mcp", "https://api.example.com/own"
	eachEngine(t, func(t *testing.T, e *env) {
		var mu sync.Mutex
		var asked []string
		var fail error
		rule := func(_ context.Context, c oauthprovider.Client, resources []string) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, c.ClientID)
			return slices.Contains(resources, mcp), fail
		}
		o := newOPEnv(t, e, oauthprovider.Scopes("openid", "profile", "email", "offline_access", "mcp:tools", "api:read"), oauthprovider.ProtectedResource(mcp, "mcp:tools"),
			oauthprovider.ProtectedResource(own, "api:read"), oauthprovider.RegistrationDefaultResources(mcp, own), oauthprovider.ConsentEveryTimeWhen(rule))
		reg := o.client(t, oauthprovider.ClientSpec{})
		for _, c := range []struct {
			resource string
			again    bool
		}{{mcp, true}, {own, false}} {
			in := authzReq(reg.ClientID)
			in.Resource = c.resource
			o.code(t, in)
			if shown := must[bool](t)(consentShown(t, o, in)); shown != c.again {
				t.Fatalf("%s after an approval: consent page %v, want %v", c.resource, shown, c.again)
			}
		}
		first := o.client(t, oauthprovider.ClientSpec{SkipConsent: true})
		o.code(t, authzReq(first.ClientID))
		mu.Lock()
		if slices.Contains(asked, first.ClientID) {
			t.Error("the rule was asked about a SkipConsent client")
		}
		fail = errors.New("rule store down")
		mu.Unlock()
		in := authzReq(reg.ClientID)
		in.Resource = own
		if _, err := o.op.Authorize(request(o.a, o.token), in); err == nil {
			t.Fatal("a failing rule let the authorization through")
		}
	})
}
