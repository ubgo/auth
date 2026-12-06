package integration

import (
	"bytes"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/password"
)

// TestOAuthProvider_ConsentBoundToSession: the consent page's signed query
// carries a marker of the session it was shown to, and the consent answer
// is taken only from that session. A query captured from alice's browser
// cannot be approved by bob (which would issue a code for bob to a client
// he never chose), nor by another session of alice's; a query with the
// marker removed or swapped fails the signature; alice's own session gets
// the code.
func TestOAuthProvider_ConsentBoundToSession(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		o := newOPEnv(t, e)
		reg := o.client(t, oauthprovider.ClientSpec{ClientMetadata: oauthprovider.ClientMetadata{Name: "widgets"}})
		res := must[oauthprovider.AuthorizeResult](t)(o.op.Authorize(request(o.a, o.token), authzReq(reg.ClientID)))
		q := pageQuery(t, res, "/consent")
		if must[url.Values](t)(url.ParseQuery(q)).Get("ba_cs") == "" {
			t.Fatalf("the consent query carries no session marker: %s", q)
		}

		bob := must[password.SignInResult](t)(o.pw.SignUp(anon(o.a), password.SignUpRequest{Identifier: "bob@example.com", Password: secret, Name: "Bob"}))
		aliceAgain := must[password.SignInResult](t)(o.pw.SignIn(anon(o.a), password.SignInRequest{Identifier: aliceRaw, Password: secret}))
		for name, tok := range map[string]auth.Token{"bob": bob.Token, "another session of alice's": aliceAgain.Token} {
			if r, err := o.op.Consent(request(o.a, tok), oauthprovider.ConsentRequest{Query: q, Accept: true}); !errors.Is(err, oauthprovider.ErrInvalidSignature) {
				t.Fatalf("%s approving alice's captured query = %+v, %v", name, r, err)
			}
		}
		v := must[url.Values](t)(url.ParseQuery(q))
		v.Del("ba_cs")
		if _, err := o.op.Consent(request(o.a, o.token), oauthprovider.ConsentRequest{Query: v.Encode(), Accept: true}); !errors.Is(err, oauthprovider.ErrInvalidSignature) {
			t.Fatalf("marker removed: %v", err)
		}
		bobsPage := pageQuery(t, must[oauthprovider.AuthorizeResult](t)(o.op.Authorize(request(o.a, bob.Token), authzReq(reg.ClientID))), "/consent")
		v = must[url.Values](t)(url.ParseQuery(q))
		v.Set("ba_cs", must[url.Values](t)(url.ParseQuery(bobsPage)).Get("ba_cs"))
		if _, err := o.op.Consent(request(o.a, bob.Token), oauthprovider.ConsentRequest{Query: v.Encode(), Accept: true}); !errors.Is(err, oauthprovider.ErrInvalidSignature) {
			t.Fatalf("bob's marker on alice's query: %v", err)
		}

		r := must[oauthprovider.AuthorizeResult](t)(o.op.Consent(request(o.a, o.token), oauthprovider.ConsentRequest{Query: q, Accept: true}))
		if !strings.HasPrefix(r.RedirectTo, opRedirect) || must[*url.URL](t)(url.Parse(r.RedirectTo)).Query().Get("code") == "" {
			t.Fatalf("alice's own consent = %+v", r)
		}
	})
}

// TestOAuthProvider_ConsentPageWithoutSecretWarns: without auth.WithSecret
// the consent query cannot be signed or bound, and auth.New says so.
func TestOAuthProvider_ConsentPageWithoutSecretWarns(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		logs := &bytes.Buffer{}
		newOPEnvWith(t, e, []auth.Option{auth.WithLogger(slog.New(slog.NewTextHandler(logs, nil)))})
		if !strings.Contains(logs.String(), "ConsentPage without auth.WithSecret") {
			t.Fatalf("no warning: %s", logs.String())
		}
	})
}
