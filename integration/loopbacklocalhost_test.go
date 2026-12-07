package integration

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/ubgo/auth/plugin/oauthprovider"
)

// localhostCallback is a desktop tool's callback as it declares it: the
// host name localhost, no port.
const localhostCallback = "http://localhost/callback"

// TestOAuthProvider_LoopbackLocalhostAnyPort: a native client that
// registered http://localhost/callback, by dynamic registration, from Go
// or in a client ID metadata document, comes back on a port the operating
// system picked, and with LoopbackLocalhostAnyPort it gets a code there
// and trades it with that same redirect URI. Path, query, scheme, the
// host's spelling and user information must still match; a localhost
// registration never admits 127.0.0.1 or a host that starts with
// localhost; and a non-loopback host never matches on another port.
// Without the option the same request is refused, as before, while an IP
// literal keeps matching on any port.
//
//ds:def id=testoauthprovider-loopbacklocalhostanyport-8wq4nd3k owner=@khanakia stability=stable
func TestOAuthProvider_LoopbackLocalhostAnyPort(t *testing.T) {
	const onPort = "http://localhost:49152/callback"
	for _, on := range []bool{true, false} {
		eachEngine(t, func(t *testing.T, e *env) {
			ctx := context.Background()
			docs := map[string]string{}
			opts := []oauthprovider.Option{oauthprovider.MCP(), oauthprovider.ClientIDMetadataDocuments(oauthprovider.CIMDFetch(func(_ context.Context, u string) ([]byte, error) {
				d, ok := docs[u]
				if !ok {
					return nil, errors.New("not found")
				}
				return []byte(d), nil
			}))}
			if on {
				opts = append(opts, oauthprovider.LoopbackLocalhostAnyPort())
			}
			o := newOPEnv(t, e, opts...)
			native := func(uris ...string) oauthprovider.ClientMetadata {
				return oauthprovider.ClientMetadata{Name: "Desktop tool", RedirectURIs: uris, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: oauthprovider.ApplicationTypeNative}
			}
			authorize := func(clientID, redirect string) (string, error) {
				in := authzReq(clientID)
				in.RedirectURI = redirect
				res, err := o.op.Authorize(request(o.a, o.token), in)
				if err != nil {
					return "", err
				}
				u := must[*url.URL](t)(url.Parse(res.RedirectTo))
				if u.Path == "/consent" {
					res = must[oauthprovider.AuthorizeResult](t)(o.op.Consent(request(o.a, o.token), oauthprovider.ConsentRequest{Query: u.RawQuery, Accept: true}))
					u = must[*url.URL](t)(url.Parse(res.RedirectTo))
				}
				if got := u.Scheme + "://" + u.Host + u.Path; got != redirect {
					t.Fatalf("code sent to %s, want %s", got, redirect)
				}
				return u.Query().Get("code"), nil
			}

			dynamic := must[oauthprovider.Registration](t)(o.op.Register(anon(o.a), native(localhostCallback)))
			fromGo := must[oauthprovider.Registration](t)(o.op.CreateClient(ctx, oauthprovider.ClientSpec{ClientMetadata: native(localhostCallback)}))
			cimd := "https://tool.example/client.json"
			docs[cimd] = `{"client_id":"` + cimd + `","client_name":"Desktop tool","redirect_uris":["` + localhostCallback + `"],"token_endpoint_auth_method":"none"}`
			for name, id := range map[string]string{"dynamic registration": dynamic.ClientID, "CreateClient": fromGo.ClientID, "metadata document": cimd} {
				code, err := authorize(id, onPort)
				if !on {
					if !errors.Is(err, oauthprovider.ErrBadRedirectTarget) {
						t.Fatalf("%s, option off: %v, want the redirect refused", name, err)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				req := oauthprovider.TokenRequest{GrantType: "authorization_code", Code: code, RedirectURI: localhostCallback, CodeVerifier: opVerifier, ClientID: id}
				if _, err := o.op.Token(anon(o.a), req); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
					t.Fatalf("%s: the code traded with another redirect URI than authorize used: %v", name, err)
				}
				code = must[string](t)(authorize(id, onPort))
				req.Code, req.RedirectURI = code, onPort
				if tok, err := o.op.Token(anon(o.a), req); err != nil || tok.AccessToken == "" {
					t.Fatalf("%s: token = %+v %v", name, tok, err)
				}
			}

			// Never port-agnostic for anything but loopback, and never across hosts.
			ip := must[oauthprovider.Registration](t)(o.op.CreateClient(ctx, oauthprovider.ClientSpec{ClientMetadata: native("http://127.0.0.1/callback")}))
			web := o.client(t, oauthprovider.ClientSpec{})
			for _, c := range []struct{ client, uri string }{
				{dynamic.ClientID, "http://localhost:49152/other"},
				{dynamic.ClientID, "http://localhost:49152/callback?x=1"},
				{dynamic.ClientID, "http://localhost:49152/callback/"},
				{dynamic.ClientID, "http://LOCALHOST:49152/callback"},
				{dynamic.ClientID, "http://localhost.:49152/callback"},
				{dynamic.ClientID, "http://localhost.evil.example:49152/callback"},
				{dynamic.ClientID, "http://evil.example@localhost:49152/callback"},
				{dynamic.ClientID, "https://localhost:49152/callback"},
				{dynamic.ClientID, "http://127.0.0.1:49152/callback"},
				{dynamic.ClientID, "http://[::1]:49152/callback"},
				{ip.ClientID, "http://localhost:49152/callback"},
				{web.ClientID, "https://client.example:8443/cb"},
				{web.ClientID, "http://client.example:80/cb"},
			} {
				if _, err := authorize(c.client, c.uri); !errors.Is(err, oauthprovider.ErrBadRedirectTarget) {
					t.Errorf("%s: %v, want the redirect refused", c.uri, err)
				}
			}
			// The IP literal keeps its any-port match either way.
			if _, err := authorize(ip.ClientID, "http://127.0.0.1:49152/callback"); err != nil {
				t.Fatalf("IP literal on a port: %v", err)
			}
		})
	}
}
