package integration

import (
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/sso"
	"github.com/ubgo/auth/plugin/sso/ssotest"
)

// c2Plain is a c2World whose plugin has exactly opts: none of the
// pre-change defaults c2Build turns on.
func c2Plain(t *testing.T, e *env, opts ...sso.Option) *c2World {
	t.Helper()
	w := &c2World{oidc: ssotest.NewOIDC(t), saml: ssotest.NewSAMLIdP(t, "https://idp.example.com/acme"), e: e}
	w.p = sso.New(append([]sso.Option{sso.WithTrustedOrigins(w.oidc.URL)}, opts...)...)
	w.a = e.newAuth(t, []auth.Option{auth.WithSecret(r31Secret)}, e.emailPlugin(), w.p)
	w.uid, w.admin = identUser(t, w.a, "admin@corp.test")
	return w
}

// An SP-initiated SAML sign-in is bound to the browser that started it:
// the IdP response and RelayState the attacker's browser obtained, posted
// from another browser (login CSRF), are refused with state_invalid and
// sign nobody in; the starting browser finishes the sign-in.
func TestSSO_SAMLBoundToTheStartingBrowser(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := r31Setup(t, e)
		idp := ssotest.NewSAMLIdP(t, "https://idp.example.com/acme")
		w.registerSAML(t, idp, "acme-saml", nil)
		// The binding rides a cross-site cookie: SameSite=None, Secure,
		// HttpOnly, so it comes back on the IdP's cross-site POST.
		start := w.web.post(t, "/auth/sso/sign-in", map[string]any{"providerId": "acme-saml", "callbackURL": "/home"})
		start.Body.Close()
		bound := false
		for _, c := range start.Cookies() {
			if strings.HasSuffix(c.Name, "auth_sso_saml") {
				bound = c.SameSite == http.SameSiteNoneMode && c.Secure && c.HttpOnly && c.Value != ""
			}
		}
		if !bound {
			t.Fatalf("no cross-site binding cookie on the sign-in answer: %v", start.Header.Values("Set-Cookie"))
		}
		reqID, relay := w.samlStart(t, "acme-saml") // the attacker's browser (w.web)
		resp := idp.Response(idp.Valid(r31ACS, r31SP, reqID, "mallory@"+r31Domain))
		jar, _ := cookiejar.New(nil)
		victim := &http.Client{Jar: &secureJar{jar}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		form := url.Values{"SAMLResponse": {resp}, "RelayState": {relay}}
		req, _ := http.NewRequest(http.MethodPost, w.web.srv.URL+"/auth/sso/saml2/sp/acs", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://attacker.example")
		res, err := victim.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range res.Cookies() {
			if strings.Contains(c.Name, "auth_session") && c.Value != "" {
				t.Fatalf("the victim's browser got a session: %d %q", res.StatusCode, res.Header.Get("Location"))
			}
		}
		if code := r31ErrCode(res); res.StatusCode != http.StatusBadRequest || code != sso.ErrStateInvalid.Code {
			t.Fatalf("victim post: %d %q, want 400 %s", res.StatusCode, code, sso.ErrStateInvalid.Code)
		}
		me, _ := http.NewRequest(http.MethodGet, w.web.srv.URL+"/app/me", nil)
		mr, err := victim.Do(me)
		if err != nil {
			t.Fatal(err)
		}
		mr.Body.Close()
		if mr.StatusCode == http.StatusOK {
			t.Fatal("the victim's browser is signed in as the attacker")
		}
		// The starting browser finishes the same sign-in (the refused post
		// rolled back, so the relay is still unspent).
		if res := w.acs(t, resp, relay); res.StatusCode != http.StatusFound || strings.Contains(res.Header.Get("Location"), "error") {
			t.Fatalf("the starting browser: %d %q", res.StatusCode, res.Header.Get("Location"))
		}
		if st, _ := w.me(t); st != http.StatusOK {
			t.Fatalf("starting browser /app/me: %d", st)
		}
	})
}

// Self-service registration is off by default; with it on, a registration
// may not turn on IdP-initiated sign-in (an operator's choice) and a SAML
// IdP's SLO URL is held to the SSO URL's rule; email-domain routing never
// picks a registered provider whose domain is unverified, unless
// RouteUnverifiedDomains.
func TestSSO_SelfServiceRegistrationClosedAndChecked(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := c2Plain(t, e)
		if _, err := w.p.RegisterProvider(w.as(), w.oidcRequest(c2OIDC)); !errors.Is(err, sso.ErrRegistrationOff) {
			t.Fatalf("default registration: %v, want ErrRegistrationOff", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		w := c2Plain(t, e, sso.ProvidersLimit(10))
		in := w.samlRequest(t, c2SAML)
		in.SAMLConfig.AllowIdPInitiated = true
		if _, err := w.p.RegisterProvider(w.as(), in); !errors.Is(err, sso.ErrBadProvider) {
			t.Fatalf("self-service allowIdpInitiated: %v, want ErrBadProvider", err)
		}
		for _, slo := range []string{"http://evil.example/slo", "https://10.0.0.5/slo", "https://169.254.169.254/slo"} {
			in := w.samlRequest(t, c2SAML)
			in.SAMLConfig.IdPMetadata.SingleLogoutService = []sso.Endpoint{{Binding: sso.BindingRedirect, Location: slo}}
			if _, err := w.p.RegisterProvider(w.as(), in); err == nil {
				t.Fatalf("SLO URL %s accepted", slo)
			}
		}
		w.register(t, w.oidcRequest(c2OIDC))
		if _, err := w.p.ProviderForDomain(w.as(), r31Domain); !errors.Is(err, sso.ErrProviderNotFound) {
			t.Fatalf("routing to an unverified registered provider: %v", err)
		}
		if _, err := w.p.SignIn(c2Ctx(w.a, "", ""), sso.SignInRequest{Email: "bob@" + r31Domain, CallbackURL: "/home"}); !errors.Is(err, sso.ErrProviderNotFound) {
			t.Fatalf("email sign-in routed to an unverified provider: %v", err)
		}
		if _, err := w.p.SignIn(c2Ctx(w.a, "", ""), sso.SignInRequest{ProviderID: c2OIDC, CallbackURL: "/home"}); err != nil {
			t.Fatalf("sign-in by provider id: %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		w := c2Plain(t, e, sso.ProvidersLimit(10), sso.RouteUnverifiedDomains(), sso.AllowSelfServiceIdPInitiated())
		w.register(t, w.oidcRequest(c2OIDC))
		if pr, err := w.p.ProviderForDomain(w.as(), r31Domain); err != nil || pr.ProviderID != c2OIDC {
			t.Fatalf("RouteUnverifiedDomains: %+v %v", pr, err)
		}
		in := w.samlRequest(t, c2SAML)
		in.SAMLConfig.AllowIdPInitiated = true
		w.register(t, in)
	})
}
