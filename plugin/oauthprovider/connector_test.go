package oauthprovider

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
)

// connectorTool is the AI tool's host and connectorCallback its exact web
// callback, in the tests' configuration.
const (
	connectorTool     = "tool.example"
	connectorCallback = "https://app.widgets.example/oauth/callback"
)

// connectorPolicy builds the policy the tests share, or fails the test.
func connectorPolicy(t *testing.T, cfg ConnectorRegistration) RegistrationPolicyFunc {
	t.Helper()
	fn, err := ConnectorRegistrationPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return fn
}

// runPolicy applies fn to m as an anonymous registration.
func runPolicy(fn RegistrationPolicyFunc, m ClientMetadata) (ClientMetadata, error) {
	err := fn(context.Background(), &auth.Call{}, &m)
	return m, err
}

// TestConnectorRegistration_RefusesABadConfiguration: a configuration that
// allows no redirect fails at construction, never reads as "allow all",
// and so does every entry its field does not take.
//
//ds:def id=testconnectorregistration-refusesabadconfiguration-6nq2xw8k owner=@khanakia stability=stable
func TestConnectorRegistration_RefusesABadConfiguration(t *testing.T) {
	for name, cfg := range map[string]ConnectorRegistration{
		"empty":                   {},
		"only a name rule":        {ReservedNames: []string{"Widgets"}, Scopes: []string{"mcp:tools"}},
		"http URI":                {RedirectURIs: []string{"http://tool.example/cb"}},
		"URI with fragment":       {RedirectURIs: []string{"https://tool.example/cb#x"}},
		"URI with user":           {RedirectURIs: []string{"https://u@tool.example/cb"}},
		"private-use URI":         {RedirectURIs: []string{"com.widgets.app:/cb"}},
		"https loopback URI":      {RedirectURIs: []string{"https://127.0.0.1/cb"}},
		"host with scheme":        {RedirectHosts: []string{"https://tool.example"}},
		"host with path":          {RedirectHosts: []string{"tool.example/cb"}},
		"uppercase host":          {RedirectHosts: []string{"Tool.example"}},
		"host with trailing dot":  {RedirectHosts: []string{"tool.example."}},
		"host with user":          {RedirectHosts: []string{"u@tool.example"}},
		"non-ASCII host":          {RedirectHosts: []string{"t\u043E\u043El.example"}},
		"empty host":              {RedirectHosts: []string{""}},
		"negative name cap":       {AllowLoopback: true, NameMaxRunes: -1},
		"name cap past provider":  {AllowLoopback: true, NameMaxRunes: maxNameRunes + 1},
		"reserved name of spaces": {AllowLoopback: true, ReservedNames: []string{" - "}},
		"two scopes in one":       {AllowLoopback: true, Scopes: []string{"a b"}},
	} {
		if _, err := ConnectorRegistrationPolicy(cfg); !errors.Is(err, ErrBadConnectorRegistration) {
			t.Errorf("%s: %v, want ErrBadConnectorRegistration", name, err)
		}
	}
	for name, cfg := range map[string]ConnectorRegistration{
		"loopback only": {AllowLoopback: true},
		"host only":     {RedirectHosts: []string{connectorTool, "tool.example:8443"}},
		"URI only":      {RedirectURIs: []string{connectorCallback, "http://127.0.0.1:33418/cb"}},
	} {
		if _, err := ConnectorRegistrationPolicy(cfg); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestConnectorRegistration_RedirectURIs: only an exact configured URI, https
// on a configured host, or loopback http when allowed get through; look-alike
// hosts, user information, a downgrade to http, another port, a trailing
// dot, other scripts, fragments and encoded tricks are refused, and one bad
// URI refuses the whole registration.
//
//ds:def id=testconnectorregistration-redirecturis-3kx8wq5n owner=@khanakia stability=stable
func TestConnectorRegistration_RedirectURIs(t *testing.T) {
	fn := connectorPolicy(t, ConnectorRegistration{RedirectHosts: []string{connectorTool}, RedirectURIs: []string{connectorCallback}, AllowLoopback: true})
	meta := func(uris ...string) ClientMetadata { return ClientMetadata{Name: "Tool", RedirectURIs: uris} }
	for _, ok := range []string{
		"https://tool.example/callback",
		"https://tool.example/a/b?x=1",
		"https://TOOL.Example/callback", // a host is compared without case, as DNS does
		connectorCallback,
		"http://127.0.0.1:33418/callback",
		"http://127.0.0.1/callback",
		"http://[::1]:5000/callback",
		"http://localhost:8080/callback",
	} {
		if _, err := runPolicy(fn, meta(ok)); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"https://tool.example.evil.test/callback",
		"https://eviltool.example/callback",
		"https://evil.test/tool.example/callback",
		"https://evil.test/?r=https://tool.example/",
		"https://tool.example@evil.test/callback",
		"https://evil.test@tool.example/callback",
		"https://tool.example:x@evil.test/callback",
		"https://tool.example%40evil.test/callback",
		"https://tool.example\\@evil.test/callback",
		"http://tool.example/callback",
		"https://tool.example./callback",
		"https://tool.example:443/callback",
		"https://tool.example:8443/callback",
		"https://t\u043E\u043El.example/callback", // Cyrillic o (U+043E)
		"https://xn--tl-6kca.example/callback",
		"https://tool.example/callback#frag",
		"https://tool.example/call back",
		" https://tool.example/callback",
		"https://tool.example/callback\n",
		"//tool.example/callback",
		"tool.example/callback",
		"com.widgets.app:/callback",
		"javascript:alert(1)",
		"https://127.0.0.1/callback",
		"http://127.0.0.2/callback",
		"http://LOCALHOST:8080/callback",
		"http://localhost.evil.test/callback",
		"http://127.0.0.1.evil.test/callback",
		"http://localhost:/callback",
		connectorCallback + "/extra",
		connectorCallback + "?x=1",
		strings.Replace(connectorCallback, "https", "http", 1),
	} {
		if _, err := runPolicy(fn, meta(bad)); !errors.Is(err, ErrInvalidRedirectURI) {
			t.Errorf("%q: %v, want ErrInvalidRedirectURI", bad, err)
		}
	}
	if _, err := runPolicy(fn, meta("https://tool.example/callback", "https://evil.test/callback")); !errors.Is(err, ErrInvalidRedirectURI) {
		t.Errorf("one bad URI among good ones: %v", err)
	}
	// Without AllowLoopback a loopback URI is refused like any other.
	https := connectorPolicy(t, ConnectorRegistration{RedirectHosts: []string{connectorTool}})
	if _, err := runPolicy(https, meta("http://127.0.0.1:33418/callback")); !errors.Is(err, ErrInvalidRedirectURI) {
		t.Errorf("loopback without AllowLoopback: %v", err)
	}
	// A loopback URI makes the client native, so the provider's own rules
	// accept it; an https-only one keeps the type it asked for.
	if m, _ := runPolicy(fn, meta("http://127.0.0.1:33418/callback")); m.ApplicationType != ApplicationTypeNative {
		t.Errorf("loopback client type = %q", m.ApplicationType)
	}
	if m, _ := runPolicy(fn, meta("https://tool.example/callback")); m.ApplicationType != "" {
		t.Errorf("https client type = %q", m.ApplicationType)
	}
}

// TestConnectorRegistration_Names: a name is cleaned of control, bidi and
// zero-width characters, its spaces collapsed and its length capped; an
// empty one, one containing a reserved name in any spelling, and one the
// app's check refuses are refused.
//
//ds:def id=testconnectorregistration-names-8vt4kq2m owner=@khanakia stability=stable
func TestConnectorRegistration_Names(t *testing.T) {
	fn := connectorPolicy(t, ConnectorRegistration{AllowLoopback: true, ReservedNames: []string{"Acme Docs"},
		NameAllowed: func(n string) bool { return !strings.Contains(n, "admin") }})
	name := func(fn RegistrationPolicyFunc, n string) (string, error) {
		m, err := runPolicy(fn, ClientMetadata{Name: n, RedirectURIs: []string{"http://127.0.0.1/cb"}})
		return m.Name, err
	}
	for in, want := range map[string]string{
		"  Tool  ":                         "Tool",
		"Tool\u202Egnp.exe":                "Toolgnp.exe", // right-to-left override
		"Tool\u2066\u2067\u2068x\u2069":    "Toolx",       // isolates
		"T\u200Bo\u200Co\u200Dl\uFEFF":     "Tool",        // zero-width
		"Tool\x00\x07\x1b[31m":             "Tool[31m",    // control characters
		"Tool\t\n\r\u00A0\u2028\u3000Desk": "Tool Desk",   // every kind of space is one
		"Tool\uE000\U000F0000":             "Tool",        // private use
		"Tool \uFFFD":                      "Tool",        // invalid bytes, decoded
		"Werkzeug f\u00FCr \u00C4rzte":     "Werkzeug f\u00FCr \u00C4rzte",
		strings.Repeat("ab ", 30):          strings.Repeat("ab ", 13) + "a", // capped at 40 runes
	} {
		got, err := name(fn, in)
		if err != nil || got != want {
			t.Errorf("%q = %q, %v; want %q", in, got, err, want)
		}
	}
	if got, _ := name(fn, strings.Repeat("\u00E9", 60)); got != strings.Repeat("\u00E9", DefaultConnectorNameRunes) {
		t.Errorf("cap counts runes, not bytes: %d runes", len([]rune(got)))
	}
	for _, bad := range []string{
		"", "   ", "\u202E\u200B", // nothing left
		"Acme Docs", "acme-docs", "ACME   DOCS (official)", "My Acme\u200BDocs", "a.c.m.e d.o.c.s", // reserved, in any spelling
		"Tool admin", // the app's check
	} {
		if _, err := name(fn, bad); !errors.Is(err, ErrInvalidClientMetadata) {
			t.Errorf("%q: %v, want ErrInvalidClientMetadata", bad, err)
		}
	}
	if got, err := name(fn, "Acme Doc"); err != nil || got != "Acme Doc" {
		t.Errorf("a name that is not reserved: %q %v", got, err)
	}
	lax := connectorPolicy(t, ConnectorRegistration{AllowLoopback: true, AllowEmptyName: true, NameMaxRunes: 4})
	if got, err := name(lax, "\u200B "); err != nil || got != "" {
		t.Errorf("AllowEmptyName: %q %v", got, err)
	}
	if got, _ := name(lax, "Toolbox"); got != "Tool" {
		t.Errorf("NameMaxRunes 4: %q", got)
	}
}

// TestConnectorRegistration_ForcesAPublicClientAndStripsFields: whatever
// the registration asked, the client is public (no secret, PKCE), gets the
// provider's default grants and response type, and keeps none of the
// fields a page would show or the provider would fetch; KeepDisplayURIs
// keeps the four display URLs only.
//
//ds:def id=testconnectorregistration-forcespublicclientandstripsfields-2wm9kx4t owner=@khanakia stability=stable
func TestConnectorRegistration_ForcesAPublicClientAndStripsFields(t *testing.T) {
	full := ClientMetadata{
		Name: "Tool", RedirectURIs: []string{"https://tool.example/cb"}, AuthMethod: AuthMethodBasic,
		GrantTypes: []string{GrantClientCredentials, GrantAuthorizationCode}, ResponseTypes: []string{"token"},
		ClientURI: "https://evil.test/", LogoURI: "https://evil.test/logo.png", TosURI: "https://evil.test/tos", PolicyURI: "https://evil.test/p",
		Contacts: []string{"ops@evil.test"}, PostLogoutRedirectURIs: []string{"https://evil.test/out"},
		JWKS: json.RawMessage(`{"keys":[]}`), JWKSURI: "https://evil.test/jwks", BackchannelLogoutURI: "https://evil.test/bc", BackchannelLogoutSessionRequired: true,
		SoftwareID: "tool", SoftwareVersion: "1.2", SoftwareStatement: "eyJ.x.y", DPoPBoundAccessTokens: true, Scope: "openid mcp:tools",
		Resources: []string{"https://docs.example/mcp"}, Extra: map[string]any{"homepage": "https://evil.test", "is_admin": true},
	}
	for _, method := range []string{AuthMethodBasic, AuthMethodPost, AuthMethodPrivateKeyJWT, AuthMethodNone, "", "tls_client_auth"} {
		in := full
		in.AuthMethod = method
		m, err := runPolicy(connectorPolicy(t, ConnectorRegistration{RedirectHosts: []string{connectorTool}}), in)
		if err != nil {
			t.Fatal(err)
		}
		if m.AuthMethod != AuthMethodNone || m.GrantTypes != nil || m.ResponseTypes != nil {
			t.Errorf("%q: auth %q, grants %v, response types %v; want a public client with the defaults", method, m.AuthMethod, m.GrantTypes, m.ResponseTypes)
		}
		stripped := m.ClientURI == "" && m.LogoURI == "" && m.TosURI == "" && m.PolicyURI == "" && m.Contacts == nil && m.PostLogoutRedirectURIs == nil &&
			m.JWKS == nil && m.JWKSURI == "" && m.BackchannelLogoutURI == "" && !m.BackchannelLogoutSessionRequired && m.SoftwareStatement == "" &&
			!m.DPoPBoundAccessTokens && m.Extra == nil
		if !stripped {
			t.Errorf("%q: fields kept: %+v", method, m)
		}
		if m.SoftwareID != "tool" || m.SoftwareVersion != "1.2" || m.Scope != "openid mcp:tools" || !slices.Equal(m.Resources, full.Resources) {
			t.Errorf("%q: fields a connector needs were changed: %+v", method, m)
		}
	}
	m, err := runPolicy(connectorPolicy(t, ConnectorRegistration{RedirectHosts: []string{connectorTool}, KeepDisplayURIs: true}), full)
	if err != nil || m.ClientURI != full.ClientURI || m.LogoURI != full.LogoURI || m.TosURI != full.TosURI || m.PolicyURI != full.PolicyURI || m.Contacts != nil || m.Extra != nil {
		t.Errorf("KeepDisplayURIs: %+v %v", m, err)
	}
}

// TestConnectorRegistration_ScopesAndThen: the scope cap narrows, fills in
// and refuses; Then sees the cleaned metadata, its error refuses, and it is
// not asked about a registration the rules already refused. Changing the
// configuration's lists after construction changes nothing.
//
//ds:def id=testconnectorregistration-scopesandthen-7pr3vx6q owner=@khanakia stability=stable
func TestConnectorRegistration_ScopesAndThen(t *testing.T) {
	var seen []ClientMetadata
	refuse := errors.New("the app's own refusal")
	cfg := ConnectorRegistration{RedirectHosts: []string{connectorTool}, Scopes: []string{"openid", "offline_access", "mcp:tools"},
		Then: func(_ context.Context, _ *auth.Call, m *ClientMetadata) error {
			seen = append(seen, *m)
			if m.Name == "Refused" {
				return refuse
			}
			m.SoftwareID = "set by Then"
			return nil
		}}
	fn := connectorPolicy(t, cfg)
	cfg.RedirectHosts[0], cfg.Scopes[0] = "evil.test", "admin"
	scope := func(s string) (string, error) {
		m, err := runPolicy(fn, ClientMetadata{Name: "Tool", RedirectURIs: []string{"https://tool.example/cb"}, Scope: s})
		return m.Scope, err
	}
	for in, want := range map[string]string{
		"":                       "openid offline_access mcp:tools",
		"mcp:tools":              "mcp:tools",
		"openid admin mcp:tools": "openid mcp:tools",
	} {
		if got, err := scope(in); err != nil || got != want {
			t.Errorf("scope %q = %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := scope("admin billing:write"); !errors.Is(err, ErrInvalidScope) {
		t.Errorf("every scope outside the cap: %v", err)
	}
	if _, err := runPolicy(fn, ClientMetadata{Name: "Tool", RedirectURIs: []string{"https://evil.test/cb"}}); !errors.Is(err, ErrInvalidRedirectURI) {
		t.Errorf("a host added to the configuration after construction: %v", err)
	}
	seen = nil
	m, err := runPolicy(fn, ClientMetadata{Name: " T\u200Bool ", RedirectURIs: []string{"https://tool.example/cb"}, AuthMethod: AuthMethodBasic, LogoURI: "https://evil.test/l"})
	if err != nil || m.SoftwareID != "set by Then" || len(seen) != 1 || seen[0].Name != "Tool" || seen[0].AuthMethod != AuthMethodNone || seen[0].LogoURI != "" {
		t.Fatalf("Then saw %+v, result %+v %v", seen, m, err)
	}
	if _, err := runPolicy(fn, ClientMetadata{Name: "Refused", RedirectURIs: []string{"https://tool.example/cb"}}); !errors.Is(err, refuse) {
		t.Errorf("Then's refusal: %v", err)
	}
	seen = nil
	if _, err := runPolicy(fn, ClientMetadata{Name: "Tool", RedirectURIs: []string{"https://evil.test/cb"}}); err == nil || len(seen) != 0 {
		t.Errorf("Then was asked about a refused registration: %v %d", err, len(seen))
	}
	if m, _ := runPolicy(connectorPolicy(t, ConnectorRegistration{AllowLoopback: true}), ClientMetadata{Name: "Tool", RedirectURIs: []string{"http://127.0.0.1/cb"}, Scope: "anything"}); m.Scope != "anything" {
		t.Errorf("no cap changed the scope: %q", m.Scope)
	}
}

// TestCIMDAllowOrigins: only documents on a listed origin are admitted,
// compared on scheme and host as written; an empty or malformed list fails
// auth.New; and a document already stored is refused once its origin is
// not listed.
//
//ds:def id=testcimdalloworigins-8qn5wk3z owner=@khanakia stability=stable
func TestCIMDAllowOrigins(t *testing.T) {
	c := &cimdConfig{}
	CIMDAllowOrigins("https://tool.example", "https://docs.widgets.example:8443")(c)
	if err := c.optErrs.OptionErr(); err != nil {
		t.Fatal(err)
	}
	for _, ok := range []string{"https://tool.example/client.json", "https://TOOL.example/c/m.json", "https://docs.widgets.example:8443/client.json"} {
		if !c.cimdOriginAllowed(ok) {
			t.Errorf("%s refused", ok)
		}
	}
	for _, bad := range []string{
		"https://tool.example.evil.test/client.json", "https://evil.test/tool.example/client.json", "https://tool.example@evil.test/client.json",
		"https://evil.test@tool.example/client.json", "http://tool.example/client.json", "https://tool.example./client.json",
		"https://tool.example:443/client.json", "https://docs.widgets.example/client.json", "https://t\u043E\u043El.example/client.json", "not a url",
	} {
		if c.cimdOriginAllowed(bad) {
			t.Errorf("%s admitted", bad)
		}
	}
	if !(&cimdConfig{}).cimdOriginAllowed("https://anything.example/c.json") {
		t.Error("without CIMDAllowOrigins every origin is admitted, as before")
	}
	for _, origins := range [][]string{nil, {"tool.example"}, {"https://tool.example/"}, {"https://Tool.example"}, {"http://tool.example"}, {"https://u@tool.example"}} {
		bad := &cimdConfig{}
		CIMDAllowOrigins(origins...)(bad)
		if !errors.Is(bad.optErrs.OptionErr(), ErrBadConnectorRegistration) {
			t.Errorf("%q: %v", origins, bad.optErrs.OptionErr())
		}
	}
	if err := build(t, func(j *jwt.Plugin) []auth.Plugin {
		return []auth.Plugin{j, New(j, Issuer(testIssuer), LoginPage("/login"), ClientIDMetadataDocuments(CIMDAllowOrigins()))}
	}); !errors.Is(err, ErrBadConnectorRegistration) {
		t.Errorf("auth.New with no origin: %v", err)
	}
	// A stored, still fresh document of an origin no longer listed.
	fresh := time.Now().Add(time.Hour)
	p := &Plugin{cimd: c}
	if _, err := p.cimdClient(context.Background(), "https://old-tool.example/client.json", &clientRow{cimdExpires: &fresh}); !errors.Is(err, ErrClientNotFound) {
		t.Errorf("a stored document of an unlisted origin: %v", err)
	}
}
