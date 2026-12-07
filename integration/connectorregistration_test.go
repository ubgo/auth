package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth/plugin/oauthprovider"
)

// TestOAuthProvider_ConnectorRegistration: a connector registers itself over
// HTTP with no session, asking for a secret and carrying fields a consent
// page would show or the provider would fetch, plus members nobody defined.
// What is stored is a public client with PKCE, a cleaned name and none of
// those fields; a look-alike redirect host is refused and stores nothing;
// and the client cannot get a code without PKCE.
//
//ds:def id=testoauthprovider-connectorregistration-5vk2qm8w owner=@khanakia stability=stable
func TestOAuthProvider_ConnectorRegistration(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		policy, err := oauthprovider.ConnectorRegistrationPolicy(oauthprovider.ConnectorRegistration{
			RedirectHosts: []string{"client.example"}, AllowLoopback: true, ReservedNames: []string{"Widgets"},
		})
		if err != nil {
			t.Fatal(err)
		}
		// The registrations come from one address; lift the default limit of
		// five a minute so the last one is not refused for its rate.
		o := newOPEnv(t, e, oauthprovider.MCP(), oauthprovider.RegistrationPolicy(policy), oauthprovider.RateLimit(oauthprovider.EndpointRegister, 0, time.Minute))
		srv := httptest.NewServer(o.op.Handler())
		t.Cleanup(srv.Close)
		register := func(body string) (int, oauthprovider.Registration) {
			t.Helper()
			res := must[*http.Response](t)(http.Post(srv.URL+"/oauth2/register", "application/json", strings.NewReader(body)))
			defer res.Body.Close()
			var reg oauthprovider.Registration
			_ = json.NewDecoder(res.Body).Decode(&reg)
			return res.StatusCode, reg
		}
		status, reg := register(`{"client_name":"  Docs\u202e connector  ","redirect_uris":["` + opRedirect + `"],
			"token_endpoint_auth_method":"client_secret_basic","grant_types":["authorization_code","client_credentials"],
			"logo_uri":"https://evil.example/logo.png","client_uri":"https://evil.example/","tos_uri":"https://evil.example/tos","policy_uri":"https://evil.example/p",
			"contacts":["ops@evil.example"],"post_logout_redirect_uris":["https://client.example/out"],"backchannel_logout_uri":"https://evil.example/bc",
			"software_statement":"eyJ.x.y","dpop_bound_access_tokens":true,"is_admin":true,"homepage":"https://evil.example/"}`)
		if status != http.StatusCreated || reg.Secret != "" {
			t.Fatalf("registration = %d, secret %q", status, reg.Secret)
		}
		got := must[oauthprovider.Client](t)(o.op.Client(context.Background(), reg.ClientID))
		if got.Name != "Docs connector" || !got.Public || !got.RequirePKCE || got.AuthMethod != oauthprovider.AuthMethodNone || len(got.GrantTypes) == 0 || strings.Contains(strings.Join(got.GrantTypes, " "), oauthprovider.GrantClientCredentials) {
			t.Fatalf("stored client = %+v", got)
		}
		if got.LogoURI != "" || got.ClientURI != "" || got.TosURI != "" || got.PolicyURI != "" || len(got.Contacts) != 0 || len(got.PostLogoutRedirectURIs) != 0 ||
			got.BackchannelLogoutURI != "" || got.SoftwareStatement != "" || got.DPoPBoundAccessTokens || (len(got.Metadata) != 0 && string(got.Metadata) != "null") {
			t.Fatalf("fields stored that a connector does not need: %+v metadata=%s", got, got.Metadata)
		}

		before := must[[]oauthprovider.Client](t)(o.op.AllClients(context.Background()))
		for _, body := range []string{
			`{"client_name":"Tool","redirect_uris":["https://client.example.evil.example/cb"]}`,
			`{"client_name":"Tool","redirect_uris":["https://client.example@evil.example/cb"]}`,
			`{"client_name":"Tool","redirect_uris":["http://client.example/cb"]}`,
			`{"client_name":"Widgets connector","redirect_uris":["` + opRedirect + `"]}`,
		} {
			if status, _ := register(body); status != http.StatusBadRequest {
				t.Errorf("%s = %d, want 400", body, status)
			}
		}
		if after := must[[]oauthprovider.Client](t)(o.op.AllClients(context.Background())); len(after) != len(before) {
			t.Fatalf("a refused registration stored a client: %d, then %d", len(before), len(after))
		}

		// A loopback connector with no application_type is registered as
		// native, which the provider's own redirect rules need.
		status, native := register(`{"client_name":"Desktop tool","redirect_uris":["http://127.0.0.1:33418/callback"]}`)
		if status != http.StatusCreated || native.ApplicationType != oauthprovider.ApplicationTypeNative {
			t.Fatalf("loopback registration = %d %+v", status, native)
		}

		in := authzReq(reg.ClientID)
		in.CodeChallenge, in.CodeChallengeMethod = "", ""
		if _, err := o.op.Authorize(request(o.a, o.token), in); !errors.Is(err, oauthprovider.ErrInvalidRequest) {
			t.Fatalf("a connector authorizing without PKCE: %v", err)
		}
	})
}

// TestOAuthProvider_ConnectorRegistrationRunTimeNames: the app's own
// clients' names are reserved as they change. ReservedNamesFunc reads them
// at every registration through the library's Go API with the
// registration's context (its transaction), so a client the app creates
// after start-up is protected from the next registration on, in any
// spelling: case and punctuation, look-alike letters (FoldConfusables) and
// a name mixing scripts (RefuseMixedScripts). Connectors' own names are
// not reserved, so the same tool can register twice, and a refused
// registration stores nothing.
//
//ds:def id=testoauthprovider-connectorregistrationruntimenames-3fw8kd2q owner=@khanakia stability=stable
func TestOAuthProvider_ConnectorRegistrationRunTimeNames(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var op *oauthprovider.Plugin
		policy, err := oauthprovider.ConnectorRegistrationPolicy(oauthprovider.ConnectorRegistration{
			AllowLoopback: true, FoldConfusables: true, RefuseMixedScripts: true,
			ReservedNamesFunc: func(ctx context.Context) ([]string, error) {
				clients, err := op.AllClients(ctx)
				var names []string
				for _, c := range clients {
					if c.SkipConsent { // the app's own, first-party clients
						names = append(names, c.Name)
					}
				}
				return names, err
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		o := newOPEnv(t, e, oauthprovider.MCP(), oauthprovider.RegistrationPolicy(policy), oauthprovider.RateLimit(oauthprovider.EndpointRegister, 0, time.Minute))
		op = o.op
		srv := httptest.NewServer(o.op.Handler())
		t.Cleanup(srv.Close)
		register := func(name string) int {
			t.Helper()
			body := must[[]byte](t)(json.Marshal(map[string]any{"client_name": name, "redirect_uris": []string{"http://127.0.0.1:33418/callback"}}))
			res := must[*http.Response](t)(http.Post(srv.URL+"/oauth2/register", "application/json", strings.NewReader(string(body))))
			res.Body.Close()
			return res.StatusCode
		}
		if status := register("Widgets Portal helper"); status != http.StatusCreated {
			t.Fatalf("before the app has the client: %d", status)
		}
		o.client(t, oauthprovider.ClientSpec{SkipConsent: true, ClientMetadata: oauthprovider.ClientMetadata{Name: "Widgets Portal"}})
		before := len(must[[]oauthprovider.Client](t)(o.op.AllClients(context.Background())))
		for _, name := range []string{"Widgets Portal helper", "WIDGETS-PORTAL (official)", "\uFF37\uFF49\uFF44\uFF47\uFF45\uFF54\uFF53 Portal", "Widg\u0435ts P\u043Ertal", "W1dgets P0rtal"} {
			if status := register(name); status != http.StatusBadRequest {
				t.Errorf("%q = %d, want 400", name, status)
			}
		}
		if status := register("Desktop t\u043E\u043El"); status != http.StatusBadRequest {
			t.Errorf("a name mixing scripts = %d, want 400", status)
		}
		if after := len(must[[]oauthprovider.Client](t)(o.op.AllClients(context.Background()))); after != before {
			t.Fatalf("a refused registration stored a client: %d, then %d", before, after)
		}
		for range 2 {
			if status := register("Desktop tool"); status != http.StatusCreated {
				t.Fatalf("the same tool registering again = %d", status)
			}
		}
	})
}
