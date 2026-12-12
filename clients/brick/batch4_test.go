package authbrick

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/deviceauth"
	"github.com/ubgo/auth/plugin/emailchallenge"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/siwe"
	"github.com/ubgo/auth/plugin/siwe/siwetest"
	"github.com/ubgo/auth/plugin/sso"
	"github.com/ubgo/auth/plugin/sso/ssotest"
)

const (
	pageSSO          = "/sso-sign-in"
	pageSIWE         = "/siwe"
	pageDevice       = "/device"
	pageConsent      = "/oauth/consent"
	pageConsentPick  = "/oauth/consent-choose"
	pageChallenge    = "/email-sign-in"
	pageChallengeOK  = "/email-challenge"
	consentClient    = "Acme Notes"
	consentRedirect  = "https://notes.example/cb"
	consentVerifier  = "verifier-0123456789-0123456789-0123456789-0123"
	deviceClientName = "acme-tv"
)

func init() {
	pages[pageSSO] = "<!doctype html><html><body><SSOSignIn />{{ assets }}</body></html>"
	pages[pageSIWE] = "<!doctype html><html><body><SIWESignIn />{{ assets }}</body></html>"
	pages[pageDevice] = "<!doctype html><html><body><DeviceVerify />{{ assets }}</body></html>"
	pages[pageConsent] = "<!doctype html><html><body><OAuthConsent />{{ assets }}</body></html>"
	pages[pageConsentPick] = "<!doctype html><html><body><OAuthConsent choose />{{ assets }}</body></html>"
	pages[pageChallenge] = "<!doctype html><html><body><EmailChallengeSignIn />{{ assets }}</body></html>"
	pages[pageChallengeOK] = "<!doctype html><html><body><EmailChallengeApprove />{{ assets }}</body></html>"
}

// awayTarget is the other site a form post redirected the browser to:
// brick's redirect effect, answered 303 without JavaScript.
func awayTarget(t *testing.T, p page) string {
	t.Helper()
	loc := p.header.Get("Location")
	if p.status != http.StatusSeeOther || !strings.HasPrefix(loc, "http") || strings.Contains(p.body, "data-ab-continue") {
		t.Fatalf("no redirect to another site: %d to %q\n%s", p.status, loc, p.body)
	}
	return loc
}

// getURL opens an absolute address on this site in the browser.
func (s *site) getURL(raw string) page {
	s.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, raw, nil)
	return s.do(req)
}

// otherBrowser is the same site seen from a second browser: its own
// cookie jar, nothing shared with the first.
func (s *site) otherBrowser() *site {
	jar, _ := cookiejar.New(nil)
	c := *s.srv.Client() // a copy: srv.Client() is one shared client
	b := &c
	b.Jar = jar
	b.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	o := *s
	o.b = b
	return &o
}

// SSOSignIn: the email's domain finds the provider, the continue step
// sends the browser to the identity provider, and the provider's answer
// signs the person in on the plugin's callback, landing on AfterSignIn.
// A return address posted with the form is ignored: where the sign-in
// lands is the app's AfterSignIn, never a field (an open redirect).
func TestSSOSignIn_OIDC(t *testing.T) {
	s, idp := ssoSite(t)
	if p := s.get(pageSSO); strings.Contains(p.body, "data-ab-continue") {
		t.Fatalf("a continue step before any sign-in:\n%s", p.body)
	}
	wantRefused(t, s.submit(pageSSO, "start", map[string]string{"email": "ada@unknown.test"}), "an email no provider serves")
	authURL := awayTarget(t, s.submit(pageSSO, "start", map[string]string{"email": "ada@acme.test", "callbackURL": "https://evil.example/landing"}))
	if !strings.HasPrefix(authURL, idp.URL+"/authorize") && !strings.HasPrefix(authURL, idp.URL) {
		t.Fatalf("continue goes to %s, want the provider %s", authURL, idp.URL)
	}
	answer := idp.Authorize(t, authURL)
	u, _ := url.Parse(authURL)
	cb, _ := url.Parse(u.Query().Get("redirect_uri"))
	cb.RawQuery = answer.Encode()
	p := s.getURL(cb.String())
	if p.status != http.StatusFound && p.status != http.StatusSeeOther {
		t.Fatalf("callback: %d\n%s", p.status, p.body)
	}
	if loc := p.header.Get("Location"); strings.Contains(loc, "evil.example") || !(loc == "/" || strings.HasSuffix(loc, s.srv.URL+"/") || loc == s.srv.URL+"/") {
		t.Fatalf("the sign-in landed on %q, want AfterSignIn", loc)
	}
	if !s.signedIn() {
		t.Fatal("not signed in after the provider's answer")
	}
}

// ssoSite is a site with the sso plugin and one OIDC provider, a stand-in
// identity provider registered for the domain acme.test.
func ssoSite(t *testing.T) (*site, *ssotest.OIDC) {
	t.Helper()
	idp := ssotest.NewOIDC(t)
	s := newSiteWith(t, siteConfig{plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		return []auth.Plugin{sso.New(sso.WithTrustedOrigins(idp.URL), sso.RouteUnverifiedDomains(), sso.ProvidersLimit(5))}
	}})
	admin := s.user(alice, alicePass)
	sp, _ := auth.PluginOf[*sso.Plugin](s.env.Auth)
	sess := s.env.SignIn(admin.ID)
	ctx := s.env.Auth.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Client: auth.Client{IP: "203.0.113.7", Origin: s.srv.URL}, Credential: auth.CredentialCookie, Token: sess.Token})
	if _, err := sp.RegisterProvider(ctx, sso.RegisterRequest{ProviderID: "acme-oidc", Issuer: idp.Issuer(), Domain: "acme.test",
		OIDCConfig: &sso.OIDCConfig{ClientID: idp.ClientID, ClientSecret: idp.ClientSecret}}); err != nil {
		t.Fatal(err)
	}
	return s, idp
}

// SIWESignIn: begin answers the ERC-4361 message for this site (its
// domain and URI written on the server, whatever the browser half
// sends), the wallet signs it, finish signs in; the same signed message
// again is refused (the nonce is spent), and a signature by another
// wallet is refused.
func TestSIWESignIn_Wallet(t *testing.T) {
	s := newSiteWith(t, siteConfig{plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		return []auth.Plugin{siwe.New()}
	}})
	key, other := siwetest.MustKey(siwetest.HardhatKey0), siwetest.MustKey(siwetest.SecondKey)
	handle, token := s.instance(pageSIWE, "siwe-sign-in")
	begin := func(k *siwetest.Key) string {
		t.Helper()
		_, env := s.send(handle, token, "begin", []any{map[string]any{"address": strings.ToLower(k.Address()), "chainId": 1, "domain": "evil.example", "uri": "https://evil.example/"}})
		reply, _ := env["reply"].(map[string]any)
		msg, _ := reply["message"].(string)
		if reply["ok"] != true || msg == "" {
			t.Fatalf("begin: %v", env)
		}
		m, err := siwe.ParseMessage(msg)
		if err != nil {
			t.Fatal(err)
		}
		if host := strings.TrimPrefix(s.srv.URL, "https://"); m.Domain != host || m.URI != s.srv.URL || m.Address != k.Address() {
			t.Fatalf("message for domain %q uri %q address %q, want %q %q %q", m.Domain, m.URI, m.Address, host, s.srv.URL, k.Address())
		}
		return msg
	}
	finish := func(msg, sig string) map[string]any {
		t.Helper()
		_, env := s.send(handle, token, "finish", []any{map[string]any{"message": msg, "signature": sig}})
		reply, _ := env["reply"].(map[string]any)
		return reply
	}
	msg := begin(key)
	if r := finish(msg, other.Sign(msg)); r["ok"] == true || s.signedIn() {
		t.Fatalf("another wallet's signature: %v", r)
	}
	msg = begin(key)
	sig := key.Sign(msg)
	if r := finish(msg, sig); r["ok"] != true || !s.signedIn() {
		t.Fatalf("sign-in: %v", r)
	}
	s.signOut()
	if r := finish(msg, sig); r["ok"] == true || s.signedIn() {
		t.Fatalf("a replayed message: %v", r)
	}
}

// deviceSite has the device authorization grant.
func deviceSite(t *testing.T) *site {
	return newSiteWith(t, siteConfig{plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		return []auth.Plugin{deviceauth.New()}
	}})
}

// DeviceVerify: a code typed (or in the link) shows the client and its
// scopes to the signed-in person, who approves it; a decision that is
// neither approve nor deny is refused; a code one person claimed cannot
// be approved by another (the plugin's binding, through the component).
func TestDeviceVerify_Approve(t *testing.T) {
	s := deviceSite(t)
	dv, _ := auth.PluginOf[*deviceauth.Plugin](s.env.Auth)
	code, err := dv.Code(context.Background(), deviceauth.CodeRequest{ClientID: deviceClientName, Scope: "openid profile"})
	if err != nil {
		t.Fatal(err)
	}
	if p := s.get(pageDevice); !strings.Contains(p.body, `data-slot="device-sign-in"`) || !strings.Contains(p.body, `data-slot="device-code-form"`) {
		t.Fatalf("signed out: no sign-in hint or code form\n%s", p.body)
	}
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	at := pageDevice + "?user_code=" + url.QueryEscape(code.UserCode)
	p := s.get(at)
	if !strings.Contains(p.body, `data-slot="device-request"`) || !strings.Contains(p.body, deviceClientName) || !strings.Contains(p.body, "profile") {
		t.Fatalf("no request shown:\n%s", p.body)
	}
	wantRefused(t, s.post(at, formFor(t, p.body, "decide"), map[string]string{"decision": "yes"}), "an unknown decision")
	bob := s.otherBrowser()
	s.person("Bob Stone", "bob@example.com", alicePass)
	bob.signIn("bob@example.com", alicePass)
	if bp := bob.get(at); strings.Contains(bp.body, `data-slot="device-request"`) {
		t.Fatalf("bob sees alice's claimed code:\n%s", bp.body)
	}
	handle, token := bob.instance(at, "device-verify")
	if out, env := bob.send(handle, token, "decide", []any{map[string]any{"code": code.UserCode, "decision": "approved"}}); !strings.Contains(out.body, "This code is not valid.") {
		t.Fatalf("bob approving alice's code was not refused visibly: %d %v\n%s", out.status, env, out.body)
	}
	if v, _ := dv.Verify(context.Background(), code.UserCode); v.Status != deviceauth.StatusPending {
		t.Fatalf("bob's forged approval changed the code to %s", v.Status)
	}
	done := s.post(at, formFor(t, s.get(at).body, "decide"), map[string]string{"decision": "approved"})
	if done.status != http.StatusOK || !strings.Contains(done.body, `data-slot="device-decided"`) {
		t.Fatalf("approve: %d\n%s", done.status, done.body)
	}
	if v, err := dv.Verify(context.Background(), code.UserCode); err == nil && v.Status != deviceauth.StatusApproved {
		t.Fatalf("status %s, want approved", v.Status)
	}
}

// consentSite has an OAuth provider whose consent page is OAuthConsent,
// with one registered client.
func consentSite(t *testing.T) (*site, oauthprovider.Registration) {
	t.Helper()
	return consentSiteFor(t, oauthprovider.ClientMetadata{Name: consentClient, RedirectURIs: []string{consentRedirect}})
}

// consentSiteFor is consentSite with the client registered as meta.
func consentSiteFor(t *testing.T, meta oauthprovider.ClientMetadata) (*site, oauthprovider.Registration) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	var op *oauthprovider.Plugin
	s := newSiteWith(t, siteConfig{plugins: func(_ *authtest.Env, base string, _ *http.Client) []auth.Plugin {
		jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(base), jwt.SignOnly())
		op = oauthprovider.New(jw, oauthprovider.Issuer(base), oauthprovider.LoginPage(defaultSignIn), oauthprovider.ConsentPage(pageConsent))
		return []auth.Plugin{jw, op}
	}, mount: func(mux *http.ServeMux, _ string) {
		mux.Handle(oauthprovider.DefaultBasePath+"/", op.Handler())
	}})
	reg, err := op.CreateClient(context.Background(), oauthprovider.ClientSpec{ClientMetadata: meta})
	if err != nil {
		t.Fatal(err)
	}
	return s, reg
}

// consentQuery runs the authorize request in the signed-in browser and
// returns the consent page's signed query.
func (s *site) consentQuery(clientID string) string {
	s.t.Helper()
	return s.consentQueryTo(clientID, consentRedirect)
}

// consentQueryTo is consentQuery for a client whose redirect URI is
// redirect.
func (s *site) consentQueryTo(clientID, redirect string) string {
	s.t.Helper()
	sum := sha256.Sum256([]byte(consentVerifier))
	q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect}, "scope": {"openid profile email"},
		"state": {"st"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	p := s.get(oauthprovider.DefaultBasePath + "/authorize?" + q.Encode())
	loc, _ := url.Parse(p.header.Get("Location"))
	if loc == nil || loc.Path != pageConsent {
		s.t.Fatalf("authorize: %d to %q\n%s", p.status, p.header.Get("Location"), p.body)
	}
	return loc.RawQuery
}

// OAuthConsent: the page names the client and its scopes; Allow sends
// the browser back to the client's redirect URI with a code; Deny sends
// access_denied; a query changed after signing (a scope added) is
// refused; with choose, only the ticked scopes are granted.
func TestOAuthConsent_AllowDenyChoose(t *testing.T) {
	s, reg := consentSite(t)
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	q := s.consentQuery(reg.ClientID)
	p := s.get(pageConsent + "?" + q)
	for _, want := range []string{consentClient, "See your email address", `data-slot="consent-form"`} {
		if !strings.Contains(p.body, want) {
			t.Fatalf("consent page lacks %q:\n%s", want, p.body)
		}
	}
	deny := s.post(pageConsent+"?"+q, formFor(t, p.body[strings.Index(p.body, `data-slot="consent-deny"`)-200:], "answer"), nil)
	if to := awayTarget(t, deny); !strings.HasPrefix(to, consentRedirect) || !strings.Contains(to, "error=access_denied") {
		t.Fatalf("deny goes to %s", to)
	}
	q = s.consentQuery(reg.ClientID)
	p = s.get(pageConsent + "?" + q)
	tampered := strings.Replace(q, "scope=openid", "scope=admin+openid", 1)
	wantRefused(t, s.post(pageConsent+"?"+q, formFor(t, p.body, "answer"), map[string]string{"query": tampered}), "a changed query")
	allow := s.post(pageConsent+"?"+q, formFor(t, p.body, "answer"), nil)
	if to := awayTarget(t, allow); !strings.HasPrefix(to, consentRedirect+"?") || !strings.Contains(to, "code=") || !strings.Contains(to, "state=st") {
		t.Fatalf("allow goes to %s", to)
	}

	s2, reg2 := consentSite(t)
	aliceUser := s2.user(alice, alicePass)
	s2.signIn(alice, alicePass)
	q = s2.consentQuery(reg2.ClientID)
	p = s2.get(pageConsentPick + "?" + q)
	if !strings.Contains(p.body, `name="scope_002"`) {
		t.Fatalf("no scope boxes:\n%s", p.body)
	}
	to := awayTarget(t, s2.post(pageConsentPick+"?"+q, formFor(t, p.body, "answer"), map[string]string{"scope_000": "openid", "scope_002": "email"}))
	if !strings.Contains(to, "code=") {
		t.Fatalf("choose goes to %s", to)
	}
	op, _ := auth.PluginOf[*oauthprovider.Plugin](s2.env.Auth)
	sess := s2.env.SignIn(aliceUser.ID)
	list, err := op.Consents(s2.env.Auth.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Client: auth.Client{Origin: s2.srv.URL}, Credential: auth.CredentialCookie, Token: sess.Token}))
	if err != nil || len(list.Consents) != 1 || strings.Join(list.Consents[0].Scopes, " ") != "openid email" {
		t.Fatalf("granted %+v %v, want openid email", list, err)
	}
}

// OAuthConsent for a native client: Allow and Deny send the browser to the
// app's own redirect URI (com.example.app:/cb, RFC 8252) through brick's
// redirect, a 303 without JavaScript, with no continue link drawn. Before
// this, the page drew a link that rendered as #ZgotmplZ, so the code never
// reached the app.
func TestOAuthConsent_NativeClient(t *testing.T) {
	const native = "com.example.notes:/oauth2/cb"
	s, reg := consentSiteFor(t, oauthprovider.ClientMetadata{Name: consentClient, ApplicationType: oauthprovider.ApplicationTypeNative,
		AuthMethod: oauthprovider.AuthMethodNone, RedirectURIs: []string{native}})
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	q := s.consentQueryTo(reg.ClientID, native)
	p := s.get(pageConsent + "?" + q)
	deny := s.post(pageConsent+"?"+q, formFor(t, p.body[strings.Index(p.body, `data-slot="consent-deny"`)-200:], "answer"), nil)
	if loc := deny.header.Get("Location"); deny.status != http.StatusSeeOther || !strings.HasPrefix(loc, native+"?") || !strings.Contains(loc, "error=access_denied") {
		t.Fatalf("deny: %d to %q", deny.status, loc)
	}
	q = s.consentQueryTo(reg.ClientID, native)
	p = s.get(pageConsent + "?" + q)
	allow := s.post(pageConsent+"?"+q, formFor(t, p.body, "answer"), nil)
	if loc := allow.header.Get("Location"); allow.status != http.StatusSeeOther || !strings.HasPrefix(loc, native+"?") || !strings.Contains(loc, "code=") || !strings.Contains(loc, "state=st") || strings.Contains(allow.body, "ZgotmplZ") {
		t.Fatalf("allow: %d to %q\n%s", allow.status, loc, allow.body)
	}
}

// challengeSite has passwordless sign-in by email challenge.
func challengeSite(t *testing.T) *site {
	return newSiteWith(t, siteConfig{plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		return []auth.Plugin{emailchallenge.New()}
	}})
}

// matchRe finds the number the asking page shows.
var matchRe = regexp.MustCompile(`data-slot="email-challenge-match">(\d+)<`)

// EmailChallenge: the asking browser starts a challenge and shows the
// number; the link opened in another browser only shows who asked (a
// GET, so a mail scanner approves nothing); approving there needs the
// number, and a wrong number cancels; the asking browser then continues
// and is signed in. The code from the mail signs in too.
func TestEmailChallenge_CrossDevice(t *testing.T) {
	s := challengeSite(t)
	s.user(alice, alicePass)
	started := s.submit(pageChallenge, "start", map[string]string{"identifier": alice})
	m := matchRe.FindStringSubmatch(started.body)
	if started.status != http.StatusOK || m == nil {
		t.Fatalf("no challenge step: %d\n%s", started.status, started.body)
	}
	link := s.env.Mail.LastLink(alice)
	if link == nil {
		t.Fatal("no link mailed")
	}
	at := pageChallengeOK + "?" + link.RawQuery
	phone := s.otherBrowser()
	seen := phone.get(at)
	if !strings.Contains(seen.body, `data-slot="email-challenge-context"`) || strings.Contains(seen.body, `data-slot="email-challenge-approved"`) {
		t.Fatalf("the link shows no context:\n%s", seen.body)
	}
	waiting := s.post(pageChallenge, formFor(t, started.body, "finish"), nil)
	if !strings.Contains(waiting.body, `data-slot="email-challenge-waiting"`) || s.signedIn() {
		t.Fatalf("opening the link elsewhere approved it: %d\n%s", waiting.status, waiting.body)
	}
	ok := phone.post(at, formFor(t, seen.body, "approve"), map[string]string{"match": m[1]})
	if ok.status != http.StatusOK || !strings.Contains(ok.body, `data-slot="email-challenge-approved"`) {
		t.Fatalf("approve: %d\n%s", ok.status, ok.body)
	}
	wantRedirect(t, "continue after approval", s.post(pageChallenge, formFor(t, waiting.body, "finish"), nil), "/")
	if !s.signedIn() || phone.signedIn() {
		t.Fatalf("asking browser signed in %v, approving browser %v", s.signedIn(), phone.signedIn())
	}

	// A wrong number cancels the challenge.
	s.signOut()
	started = s.submit(pageChallenge, "start", map[string]string{"identifier": alice})
	at = pageChallengeOK + "?" + s.env.Mail.LastLink(alice).RawQuery
	seen = phone.get(at)
	if bad := phone.post(at, formFor(t, seen.body, "approve"), map[string]string{"match": "00"}); !strings.Contains(bad.body, `data-slot="email-challenge-cancelled"`) {
		t.Fatalf("a wrong number: %d\n%s", bad.status, bad.body)
	}

	// The code from the mail signs in the asking browser.
	started = s.submit(pageChallenge, "start", map[string]string{"identifier": alice})
	code := s.env.Mail.LastCode(alice)
	wantRedirect(t, "sign-in with the code", s.post(pageChallenge, formFor(t, started.body, "finish"), map[string]string{"otp": code}), "/")
}
