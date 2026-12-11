package authbrick

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	kitauth "github.com/ubgo/brick/kit/auth"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/lastlogin"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauth/oauthdev"
	"github.com/ubgo/auth/plugin/passkey"
	"github.com/ubgo/auth/plugin/twofactor"
)

// softKey is a software WebAuthn authenticator (one P-256 key, "none"
// attestation, user present and verified): it builds the bytes a browser
// hands the server, so the components run real ceremonies.
type softKey struct {
	key    *ecdsa.PrivateKey
	credID []byte
	count  uint32
	rpID   string
	origin string
}

func newSoftKey(t *testing.T, origin string) *softKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	u, _ := url.Parse(origin)
	return &softKey{key: key, credID: id, rpID: u.Hostname(), origin: origin}
}

var b64u = base64.RawURLEncoding

func (k *softKey) authData(attested bool) []byte {
	rp := sha256.Sum256([]byte(k.rpID))
	flags := byte(0x01 | 0x04)
	if attested {
		flags |= 0x40
	}
	out := append([]byte{}, rp[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, k.count)
	if attested {
		out = append(out, make([]byte, 16)...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(k.credID)))
		out = append(out, k.credID...)
		cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: k.key.X.FillBytes(make([]byte, 32)), -3: k.key.Y.FillBytes(make([]byte, 32))})
		out = append(out, cose...)
	}
	return out
}

// challenge reads the options the begin action replied with, as JSON text,
// the way the browser half does.
func challenge(t *testing.T, options string) string {
	t.Helper()
	var o struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(options), &o); err != nil || o.PublicKey.Challenge == "" {
		t.Fatalf("options %s: %v", options, err)
	}
	return o.PublicKey.Challenge
}

func (k *softKey) clientData(typ, ch string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": ch, "origin": k.origin, "crossOrigin": false})
	return b
}

// register answers navigator.credentials.create, as JSON text.
func (k *softKey) register(t *testing.T, options string) string {
	t.Helper()
	cd := k.clientData("webauthn.create", challenge(t, options))
	att, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(true)})
	out, _ := json.Marshal(map[string]any{
		"id": b64u.EncodeToString(k.credID), "rawId": b64u.EncodeToString(k.credID), "type": "public-key",
		"response":               map[string]any{"clientDataJSON": b64u.EncodeToString(cd), "attestationObject": b64u.EncodeToString(att), "transports": []string{"usb"}},
		"clientExtensionResults": map[string]any{},
	})
	return string(out)
}

// assert answers navigator.credentials.get for userID, as JSON text.
func (k *softKey) assert(t *testing.T, options, userID string) string {
	t.Helper()
	k.count++
	cd := k.clientData("webauthn.get", challenge(t, options))
	ad := k.authData(false)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64u.EncodeToString(k.credID), "rawId": b64u.EncodeToString(k.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64u.EncodeToString(cd), "authenticatorData": b64u.EncodeToString(ad),
			"signature": b64u.EncodeToString(sig), "userHandle": b64u.EncodeToString([]byte(userID)),
		},
		"clientExtensionResults": map[string]any{},
	})
	return string(out)
}

// instanceRe finds a stateful component's root: its handle and token.
var instanceRe = regexp.MustCompile(`<[a-z]+ [^>]*data-brick-state="([^"]+)" data-brick-token="([0-9a-f]+)"[^>]*>`)

// instance is the handle and token of the stateful component whose root
// carries data-slot=slot on the page at path.
func (s *site) instance(path, slot string) (handle, token string) {
	s.t.Helper()
	body := s.get(path).body
	for _, m := range instanceRe.FindAllStringSubmatch(body, -1) {
		if strings.Contains(m[0], `data-slot="`+slot+`"`) {
			return html.UnescapeString(m[1]), m[2]
		}
	}
	s.t.Fatalf("no stateful %q on %s:\n%s", slot, path, body)
	return "", ""
}

// ceremonyOn runs a WebAuthn button's begin action as the browser half
// does (renderless, with a reply) and returns the reply.
func (s *site) ceremonyOn(path, slot, begin string) (handle, token string, reply map[string]any) {
	s.t.Helper()
	handle, token = s.instance(path, slot)
	p, env := s.send(handle, token, begin, nil)
	reply, _ = env["reply"].(map[string]any)
	if p.status != http.StatusOK || reply == nil || reply["ok"] != true {
		s.t.Fatalf("%s %s: %d %v\n%s", slot, begin, p.status, env, p.body)
	}
	return handle, token, reply
}

// keysSite has the passkey plugin and security keys as second factors.
func keysSite(t *testing.T, tfOpts ...twofactor.Option) *site {
	pk := passkey.New(passkey.DisplayName("Acme"))
	return newSiteWith(t, siteConfig{
		plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin { return []auth.Plugin{pk} },
		twoFactor: func(*authtest.Env) auth.Plugin {
			return twofactor.New(append([]twofactor.Option{twofactor.WithSecurityKeys(pk.SecurityKeys())}, tfOpts...)...)
		},
	})
}

// Passkeys through the components, on the real pipeline: PasskeyList
// registers one (begin replies the options, finish takes the browser's
// credential and a name), refuses a credential that is not JSON, renames
// it with a plain form, and
// PasskeySignInButton signs in with it, landing on AfterSignIn.
func TestPasskeys_RegisterRenameSignIn(t *testing.T) {
	s := keysSite(t)
	u := s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	dev := newSoftKey(t, s.srv.URL)

	h, tok, begun := s.ceremonyOn(defaultAccount, "passkey-list", "begin")
	if _, env := s.send(h, tok, "finish", []any{map[string]any{"ceremony": begun["ceremony"], "credential": "not json", "name": "x"}}); !strings.Contains(htmlOf(env), `role="alert"`) {
		t.Fatalf("a credential that is not JSON was not refused:\n%s", htmlOf(env))
	}
	h, tok, begun = s.ceremonyOn(defaultAccount, "passkey-list", "begin")
	p, env := s.send(h, tok, "finish", []any{map[string]any{"ceremony": begun["ceremony"], "credential": dev.register(t, begun["options"].(string)), "name": "Laptop"}})
	if p.status != http.StatusOK || !strings.Contains(htmlOf(env), `<span class="ab-key__name">Laptop</span>`) {
		t.Fatalf("register: %d\n%s", p.status, p.body)
	}

	// Rename without JavaScript.
	acct := s.get(defaultAccount)
	if r := s.post(defaultAccount, formFor(t, acct.body, "rename"), map[string]string{"id": regexp.MustCompile(`name="id" value="([^"]+)"`).FindStringSubmatch(acct.body)[1], "name": "Work laptop"}); r.status != http.StatusSeeOther && r.status != http.StatusOK {
		t.Fatalf("rename: %d\n%s", r.status, r.body)
	}
	if !strings.Contains(s.get(defaultAccount).body, `<span class="ab-key__name">Work laptop</span>`) {
		t.Fatal("the passkey was not renamed")
	}

	// Sign out, then in with the passkey.
	s.signOut()
	if s.signedIn() {
		t.Fatal("still signed in")
	}
	h, tok, begun = s.ceremonyOn(defaultSignIn, "passkey-sign-in", "begin")
	p, env = s.send(h, tok, "finish", []any{map[string]any{"ceremony": begun["ceremony"], "credential": dev.assert(t, begun["options"].(string), u.ID)}})
	if p.status != http.StatusOK || !strings.Contains(p.body, `"redirect"`) || !s.signedIn() {
		t.Fatalf("passkey sign-in: %d %v\n%s", p.status, env, p.body)
	}
}

// htmlOf is the re-rendered component an action envelope carries.
func htmlOf(env map[string]any) string {
	s, _ := env["html"].(string)
	return s
}

// signOut posts the sign-out button's form.
func (s *site) signOut() {
	s.t.Helper()
	s.submit("/", "out", nil)
}

func mustURL(raw string) *url.URL {
	u, _ := url.Parse(raw)
	return u
}

// SecurityKeys: the first key turns two-step sign-in on and shows the
// recovery codes once; while it is on, removing a key needs a current code,
// and a recovery code is one.
func TestSecurityKeys_AddAndRemove(t *testing.T) {
	s := keysSite(t)
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	key := newSoftKey(t, s.srv.URL)

	h, tok, begun := s.ceremonyOn(defaultAccount, "security-keys", "begin")
	p, env := s.send(h, tok, "finish", []any{map[string]any{"ceremony": begun["ceremony"], "credential": key.register(t, begun["options"].(string)), "name": "Blue key"}})
	got := htmlOf(env)
	if p.status != http.StatusOK || !strings.Contains(got, `<span class="ab-key__name">Blue key</span>`) || !strings.Contains(got, `data-slot="backup-codes"`) {
		t.Fatalf("add the first key: %d\n%s", p.status, got)
	}
	recovery := regexp.MustCompile(`<span class="bk-backup__n">1</span><span>([^<]+)</span>`).FindStringSubmatch(got)
	if recovery == nil {
		t.Fatalf("no recovery code shown:\n%s", p.body)
	}
	if reload := s.get(defaultAccount); strings.Contains(reload.body, recovery[1]) {
		t.Fatal("the recovery codes are still on the page after a reload")
	}
	acct := s.get(defaultAccount)
	id := regexp.MustCompile(`brick:key="([^"]+)"`).FindStringSubmatch(acct.body[strings.Index(acct.body, `data-slot="security-key"`)-40:])
	if id == nil {
		t.Fatalf("no key row:\n%s", acct.body)
	}
	if bad := s.post(defaultAccount, formFor(t, acct.body, "remove"), map[string]string{"code": "000000"}); bad.status != http.StatusUnprocessableEntity {
		t.Fatalf("removing with a wrong code: %d", bad.status)
	}
	acct = s.get(defaultAccount)
	if ok := s.post(defaultAccount, formFor(t, acct.body, "remove"), map[string]string{"code": recovery[1]}); ok.status != http.StatusSeeOther {
		t.Fatalf("remove with a recovery code: %d\n%s", ok.status, ok.body)
	}
	if strings.Contains(s.get(defaultAccount).body, `ab-key__name">Blue key<`) {
		t.Fatal("the key is still listed")
	}
}

// A user twofactor.RequireEnrolment names signs in to a session that must
// set up a second factor first: the sign-in lands on TaskSetupMFA, which
// sets one up with the operations the task allows, and then offers
// Continue.
func TestTaskSetupMFA(t *testing.T) {
	everyone := func(context.Context, *auth.Auth, string) (bool, error) { return true, nil }
	s := keysSite(t, twofactor.RequireEnrolment(everyone))
	s.user(alice, alicePass)
	p := s.submit(defaultSignIn, "login", map[string]string{"identifier": alice, "password": alicePass})
	if p.status != http.StatusSeeOther || p.header.Get("Location") != defaultSetupMFA {
		t.Fatalf("sign-in with the task pending: %d %q", p.status, p.header.Get("Location"))
	}
	page := s.get(defaultSetupMFA)
	if page.status != http.StatusOK || strings.Contains(page.body, `href="/"`) && strings.Contains(page.body, ">Continue<") {
		t.Fatalf("setup page: %d\n%s", page.status, page.body)
	}
	started := s.submit(defaultSetupMFA, "start", nil)
	m := secretRe.FindStringSubmatch(started.body)
	if m == nil {
		t.Fatalf("no setup key:\n%s", started.body)
	}
	done := s.post(defaultSetupMFA, formFor(t, started.body, "confirm"), map[string]string{"code": kitauth.TotpCode(m[1]+m[2], time.Now())})
	if done.status != http.StatusOK || !strings.Contains(done.body, `data-slot="backup-codes"`) {
		t.Fatalf("confirm: %d\n%s", done.status, done.body)
	}
	if !strings.Contains(s.get(defaultSetupMFA).body, ">Continue<") {
		t.Fatal("no Continue once a factor is on")
	}
}

// oauthSite has the oauth plugin with the development stand-in provider,
// served by the test server itself, and lastlogin keeping its cookie.
func oauthSite(t *testing.T) *site {
	var iss *oauthdev.Issuer
	return newSiteWith(t, siteConfig{
		plugins: func(_ *authtest.Env, base string, hc *http.Client) []auth.Plugin {
			var err error
			iss, err = oauthdev.New(base, oauthdev.Development(true), oauthdev.AuthPrefix("/auth"))
			if err != nil {
				t.Fatal(err)
			}
			return []auth.Plugin{oauth.New(oauth.WithProviders(iss.Provider()), oauth.WithHTTPClient(hc)), lastlogin.New(lastlogin.WithCookie("", 0), lastlogin.WithResolver(lastlogin.ProviderResolver))}
		},
		mount: func(mux *http.ServeMux, _ string) { mux.Handle(iss.Path()+"/", iss) },
	}, func(o *Options) { o.APIPrefix = "/auth" })
}

// flow follows an OAuth link: the start route, the stand-in's consent
// (approved as persona), and the callback; it returns where it landed.
func (s *site) flow(href, persona string) string {
	s.t.Helper()
	next := s.srv.URL + html.UnescapeString(href)
	for range 6 {
		req, _ := http.NewRequest(http.MethodGet, next, nil)
		p := s.do(req)
		loc := p.header.Get("Location")
		if p.status == http.StatusOK && strings.Contains(p.body, `data-persona="`+persona+`"`) {
			u, _ := url.Parse(next)
			q := url.Values{"persona": {persona}}
			for _, m := range regexp.MustCompile(`name="(redirect_uri|state)" value="([^"]*)"`).FindAllStringSubmatch(p.body, -1) {
				q.Set(m[1], html.UnescapeString(m[2]))
			}
			loc = u.ResolveReference(&url.URL{Path: "approve", RawQuery: q.Encode()}).String()
		} else if p.status != http.StatusFound && p.status != http.StatusSeeOther {
			s.t.Fatalf("GET %s: %d\n%s", next, p.status, p.body)
		}
		u, _ := url.Parse(next)
		target := u.ResolveReference(mustURL(loc))
		if target.Host == u.Host && !strings.HasPrefix(target.Path, "/auth/") && !strings.HasPrefix(target.Path, "/dev/") {
			return target.RequestURI()
		}
		next = target.String()
	}
	s.t.Fatal("the flow did not land")
	return ""
}

var providerHrefRe = regexp.MustCompile(`<a [^>]*href="([^"]+)"[^>]*data-provider="dev"|<a [^>]*data-provider="dev"[^>]*href="([^"]+)"`)

// SocialButtons: a link per provider to its start route under APIPrefix,
// which signs in without JavaScript and lands on AfterSignIn; then
// AccountConnections lists the linked account with Disconnect; unlinking
// turns the row into a Connect link (the start route in link mode) that
// links it again, and a refusal is shown.
func TestSocialButtons_AndAccountConnections(t *testing.T) {
	s := oauthSite(t)
	in := s.get(defaultSignIn)
	m := providerHrefRe.FindStringSubmatch(in.body)
	if m == nil {
		t.Fatalf("no provider button:\n%s", in.body)
	}
	href := m[1] + m[2]
	if !strings.HasPrefix(href, "/auth/oauth/dev/start?") || !strings.Contains(in.body, "Continue with "+oauthdev.DisplayName) {
		t.Fatalf("provider button %q:\n%s", href, in.body)
	}
	if got := s.flow(href, "alice"); got != "/" || !s.signedIn() {
		t.Fatalf("landed on %q, signed in %v", got, s.signedIn())
	}

	acct := s.get(defaultAccount)
	if !strings.Contains(acct.body, `data-slot="account-connections"`) || !strings.Contains(acct.body, "alice@example.com") || !strings.Contains(acct.body, "Disconnect") {
		t.Fatalf("no linked account row:\n%s", acct.body)
	}
	id := regexp.MustCompile(`disconnect\(&#34;([^&]+)&#34;\)`).FindStringSubmatch(acct.body)
	if id == nil {
		t.Fatalf("no disconnect action:\n%s", acct.body)
	}
	h, tok := s.instance(defaultAccount, "account-connections")
	// An account id that is not the user's is refused, and the message
	// shows although no row matches it.
	if _, env := s.send(h, tok, "disconnect", []any{"acc_not_mine"}); !strings.Contains(htmlOf(env), `role="alert"`) {
		t.Fatalf("an unknown account was not refused visibly:\n%s", htmlOf(env))
	}
	// The account can still sign in by a magic link to its address, so the
	// plugin lets it go; the provider comes back as a Connect link in link
	// mode, which links it again through the provider.
	h, tok = s.instance(defaultAccount, "account-connections")
	_, env := s.send(h, tok, "disconnect", []any{id[1]})
	link := regexp.MustCompile(`href="(/auth/oauth/dev/start\?[^"]*link=true[^"]*)"`).FindStringSubmatch(htmlOf(env))
	if link == nil || strings.Contains(htmlOf(env), "Disconnect<") {
		t.Fatalf("not unlinked, or no Connect link:\n%s", htmlOf(env))
	}
	if got := s.flow(link[1], "alice"); got != defaultAccount {
		t.Fatalf("linking landed on %q", got)
	}
	if !strings.Contains(s.get(defaultAccount).body, "alice@example.com") {
		t.Fatal("not linked again")
	}
}

// The password form carries "Last used" once lastlogin's cookie says the
// browser signed in with a password.
func TestSignIn_LastUsedBadge(t *testing.T) {
	s := oauthSite(t)
	s.user(alice, alicePass)
	if strings.Contains(s.get(defaultSignIn).body, "ab-last-used") {
		t.Fatal("a badge before any sign-in")
	}
	s.signIn(alice, alicePass)
	s.signOut()
	body := s.get(defaultSignIn).body
	i := strings.Index(body, "ab-last-used")
	if i < 0 || strings.LastIndex(body[:i], "<form") < strings.LastIndex(body[:i], "</form>") {
		t.Fatalf("no Last used badge in the password form:\n%s", body)
	}
	// After the provider, the badge moves to its button, and only there.
	if got := s.flow(providerHref(t, body), "alice"); got != "/" {
		t.Fatalf("the provider sign-in landed on %q", got)
	}
	s.signOut()
	body = s.get(defaultSignIn).body
	if strings.Count(body, "ab-last-used") != 1 || !regexp.MustCompile(`data-provider="dev"[^>]*>[\s\S]*?</a>\s*<span[^>]*ab-last-used`).MatchString(body) {
		t.Fatalf("the badge is not on the provider button alone:\n%s", body)
	}
}

// providerHref is the start link of the development provider's button.
func providerHref(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`href="([^"]*/oauth/dev/start[^"]*)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no provider button:\n%s", body)
	}
	return html.UnescapeString(m[1])
}
