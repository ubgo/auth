package authbrick

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	_ "modernc.org/sqlite"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/magiclink"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/twofactor"
	"github.com/ubgo/brick"
	kitstarlark "github.com/ubgo/brick/contrib/kit-starlark"
	scriptstarlark "github.com/ubgo/brick/contrib/script-starlark"
	"github.com/ubgo/brick/live"
	bricksite "github.com/ubgo/brick/site"
	"github.com/ubgo/brick/state"
)

// The pages of the test site: one page per component, each at the path the
// client's defaults name, as an app would mount them.
var pages = map[string]string{
	defaultSignIn:        "<!doctype html><html><body><SignInForm />{{ assets }}</body></html>",
	defaultSignUp:        "<!doctype html><html><body><SignUpForm />{{ assets }}</body></html>",
	defaultForgot:        "<!doctype html><html><body><ForgotPasswordForm />{{ assets }}</body></html>",
	defaultReset:         "<!doctype html><html><body><ResetPasswordForm />{{ assets }}</body></html>",
	defaultVerifyEmail:   "<!doctype html><html><body><VerifyEmail />{{ assets }}</body></html>",
	defaultMagicLink:     "<!doctype html><html><body><MagicLinkCallback />{{ assets }}</body></html>",
	defaultMagicSend:     "<!doctype html><html><body><MagicLinkForm />{{ assets }}</body></html>",
	defaultTwoFactor:     "<!doctype html><html><body><TwoFactorChallenge />{{ assets }}</body></html>",
	defaultAccount:       "<!doctype html><html><body><UserButton /><AccountSettings />{{ assets }}</body></html>",
	defaultConfirmChange: "<!doctype html><html><body><ConfirmEmailChange />{{ assets }}</body></html>",
	defaultSetupMFA:      "<!doctype html><html><body><TaskSetupMFA />{{ assets }}</body></html>",
	defaultOrganization:  "<!doctype html><html><body><OrganizationSwitcher /><OrganizationSettings />{{ assets }}</body></html>",
	defaultCreateOrg:     "<!doctype html><html><body><CreateOrganizationForm />{{ assets }}</body></html>",
	defaultInvitations:   "<!doctype html><html><body><UserInvitations />{{ assets }}</body></html>",
	defaultAdminUsers:    "<!doctype html><html><body><ImpersonationBanner /><AdminUsersTable />{{ assets }}</body></html>",
	defaultAdminUser:     "<!doctype html><html><body><ImpersonationBanner /><AdminUserDetail />{{ assets }}</body></html>",
	"/activity":          "<!doctype html><html><body><AuditLog />{{ assets }}</body></html>",
	"/admin/audit":       "<!doctype html><html><body><AuditLog scope=\"all\" />{{ assets }}</body></html>",
	"/":                  "<!doctype html><html><body><ImpersonationBanner /><UserButton /><p>home</p>{{ assets }}</body></html>",
	"/invite-codes":      "<!doctype html><html><body><InviteCodes />{{ assets }}</body></html>",
}

// testSecret is a dummy 32-byte test key (the two-step plugin seals
// secrets with it); it protects nothing.
const testSecret = "test-only-secret-0123456789abcdef"

// site is one running test app: the auth env, the client, the engine, a
// TLS server (the session cookies are __Host-, so Secure) and a browser.
type site struct {
	t      *testing.T
	env    *authtest.Env
	client *Client
	eng    *brick.Engine
	srv    *httptest.Server
	b      *http.Client
	store  *recordingStore
}

// recordingStore keeps every component state the engine saved, so a test
// can prove a secret never went into state.
type recordingStore struct {
	state.Store
	mu    sync.Mutex
	saved []string
}

func (r *recordingStore) Put(ctx context.Context, inst *state.Instance) (string, error) {
	b, _ := json.Marshal(inst)
	r.mu.Lock()
	r.saved = append(r.saved, string(b))
	r.mu.Unlock()
	return r.Store.Put(ctx, inst)
}

// holds reports whether any saved state contains text.
func (r *recordingStore) holds(text string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.saved {
		if strings.Contains(s, text) {
			return true
		}
	}
	return false
}

// newSite starts the test app with email, password, magic link and two-step
// on SQLite, through the real pipeline.
func newSite(t *testing.T, opts ...func(*Options)) *site {
	t.Helper()
	return newSiteWith(t, siteConfig{}, opts...)
}

// siteConfig adds to the test site: more plugins (built once the server's
// address is known) and more handlers on its mux (a stand-in provider).
type siteConfig struct {
	plugins func(e *authtest.Env, base string, hc *http.Client) []auth.Plugin
	// twoFactor replaces the default twofactor.New() (security keys, a
	// required enrolment).
	twoFactor func(e *authtest.Env) auth.Plugin
	mount     func(mux *http.ServeMux, base string)
	// siteLayer serves the pages through brick's site layer (ApplySite,
	// folder URLs such as /sign-in/, every page rendered per request)
	// instead of one Handle route per page.
	siteLayer bool
}

func newSiteWith(t *testing.T, cfg siteConfig, opts ...func(*Options)) *site {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	env := authtest.New(t, authtest.WithBaseURL(srv.URL), authtest.WithOptions(auth.WithSecret([]byte(testSecret))), authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
		var tf auth.Plugin = twofactor.New()
		if cfg.twoFactor != nil {
			tf = cfg.twoFactor(e)
		}
		ps := []auth.Plugin{
			email.New(email.Login(), email.Recover(), email.WithMailer(e.Mail)),
			password.New(password.Argon2(password.Argon2Params{Memory: 64, Time: 1, Threads: 1})),
			magiclink.New(),
			tf,
		}
		if cfg.plugins != nil {
			// The plugins reach the TLS test server (a stand-in provider)
			// with a client that trusts its certificate.
			ps = append(ps, cfg.plugins(e, srv.URL, &http.Client{Transport: srv.Client().Transport})...)
		}
		return ps
	}))
	var o Options
	for _, f := range opts {
		f(&o)
	}
	c := New(env.Auth, o)
	sc, err := scriptstarlark.New(c.WithGlobals(kitstarlark.WithKit(scriptstarlark.Options{}, kitstarlark.Options{})))
	if err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{}
	for path, body := range pages {
		fsys[pageFile(path)] = &fstest.MapFile{Data: []byte(body)}
	}
	store := &recordingStore{Store: state.NewMemoryStore(0, 0)}
	if cfg.siteLayer {
		return startSiteLayer(t, srv, env, c, sc, store, cfg)
	}
	bo := brick.Options{FS: fsys, Mode: brick.Dev, Scripting: sc, State: state.Options{Store: store}}
	c.Apply(&bo)
	eng, err := brick.New(bo)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/auth/", authhttp.Handler(env.Auth, authhttp.Prefix("/auth")))
	mux.Handle(brick.DefaultAssetBase+brick.ActionEndpoint, c.Handler(eng.ActionHandler()))
	if cfg.mount != nil {
		cfg.mount(mux, srv.URL)
	}
	for path := range pages {
		pattern := path
		if path == "/" {
			pattern = "/{$}"
		}
		mux.Handle(pattern, c.Handle(eng, pageFile(path)))
	}
	srv.Config.Handler = mux
	jar, _ := cookiejar.New(nil)
	b := srv.Client()
	b.Jar = jar
	b.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &site{t: t, env: env, client: c, eng: eng, srv: srv, b: b, store: store}
}

// startSiteLayer serves pages as brick's site layer does: content files at
// folder URLs, the site's own action endpoint, the client's ApplySite.
func startSiteLayer(t *testing.T, srv *httptest.Server, env *authtest.Env, c *Client, sc brick.Scripting, store *recordingStore, cfg siteConfig) *site {
	t.Helper()
	fsys := fstest.MapFS{}
	for path, body := range pages {
		fsys[pageFile(path)] = &fstest.MapFile{Data: []byte("---\nbrick: {per_request: true}\n---\n" + body)}
	}
	so := bricksite.Options{FS: fsys, Engine: brick.Options{Scripting: sc, State: state.Options{Store: store}}}
	c.ApplySite(&so)
	st, err := bricksite.New(context.Background(), so)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/auth/", authhttp.Handler(env.Auth, authhttp.Prefix("/auth")))
	if cfg.mount != nil {
		cfg.mount(mux, srv.URL)
	}
	mux.Handle("/", c.Handler(st.Handler()))
	srv.Config.Handler = mux
	jar, _ := cookiejar.New(nil)
	b := srv.Client()
	b.Jar = jar
	b.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &site{t: t, env: env, client: c, eng: st.Engine(), srv: srv, b: b, store: store}
}

func pageFile(path string) string {
	if path == "/" {
		return "content/index.brick"
	}
	return "content" + path + ".brick"
}

// page is one response, its body read.
type page struct {
	status int
	body   string
	header http.Header
}

func (s *site) do(req *http.Request) page {
	s.t.Helper()
	res, err := s.b.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return page{status: res.StatusCode, body: string(b), header: res.Header}
}

// get opens a page.
func (s *site) get(path string) page {
	s.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, s.srv.URL+path, nil)
	return s.do(req)
}

// form is one rendered brick:submit form: its post fields (the instance
// fields brick added for the no-JavaScript path) and its action.
type form struct {
	action string
	fields url.Values
}

var (
	formRe   = regexp.MustCompile(`(?s)<form[^>]*brick:submit(?:\.[a-z]+)*="([a-z_]+)"[^>]*>(.*?)</form>`)
	hiddenRe = regexp.MustCompile(`<input type="hidden" name="([a-z:]+)" value="([^"]*)">`)
)

// formFor finds the brick:submit form that calls action in body.
func formFor(t *testing.T, body, action string) form {
	t.Helper()
	for _, m := range formRe.FindAllStringSubmatch(body, -1) {
		if m[1] != action {
			continue
		}
		f := form{action: action, fields: url.Values{}}
		for _, h := range hiddenRe.FindAllStringSubmatch(m[2], -1) {
			f.fields.Set(h[1], html.UnescapeString(h[2]))
		}
		return f
	}
	t.Fatalf("no brick:submit=%q form in:\n%s", action, body)
	return form{}
}

// post submits a form without JavaScript: a plain POST to the page with the
// instance fields and the user's fields, from this site's origin.
func (s *site) post(path string, f form, fields map[string]string) page {
	s.t.Helper()
	v := url.Values{}
	for k, vs := range f.fields {
		v[k] = vs
	}
	for k, x := range fields {
		v.Set(k, x)
	}
	req, _ := http.NewRequest(http.MethodPost, s.srv.URL+path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", s.srv.URL)
	return s.do(req)
}

// submit opens path and submits its action form with fields, no JavaScript.
func (s *site) submit(path, action string, fields map[string]string) page {
	s.t.Helper()
	p := s.get(path)
	if p.status != http.StatusOK {
		s.t.Fatalf("GET %s: %d\n%s", path, p.status, p.body)
	}
	return s.post(path, formFor(s.t, p.body, action), fields)
}

// call sends action with args as the runtime does, finding the component
// instance by the form for anchor (any brick:submit action it renders).
func (s *site) call(path, anchor, action string, args ...any) (page, map[string]any) {
	s.t.Helper()
	f := formFor(s.t, s.get(path).body, anchor)
	return s.send(f.fields.Get("brick:state"), f.fields.Get("brick:token"), action, args)
}

func (s *site) send(handle, token, action string, args []any) (page, map[string]any) {
	s.t.Helper()
	body, _ := json.Marshal(map[string]any{"handle": handle, "token": token, "action": action, "args": args})
	req, _ := http.NewRequest(http.MethodPost, s.srv.URL+brick.DefaultAssetBase+brick.ActionEndpoint, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", live.EffectsContentType)
	req.Header.Set("Brick-Action", "1")
	req.Header.Set("Origin", s.srv.URL)
	out := s.do(req)
	var env map[string]any
	_ = json.Unmarshal([]byte(out.body), &env)
	return out, env
}

// action sends a brick action as the runtime does (JSON, Brick-Action
// header), with the form fields as its argument, and returns the envelope.
func (s *site) action(path, action string, fields map[string]any) (page, map[string]any) {
	s.t.Helper()
	p := s.get(path)
	f := formFor(s.t, p.body, action)
	handle, token := f.fields.Get("brick:state"), f.fields.Get("brick:token")
	body, _ := json.Marshal(map[string]any{"handle": handle, "token": token, "action": action, "args": []any{fields}})
	req, _ := http.NewRequest(http.MethodPost, s.srv.URL+brick.DefaultAssetBase+brick.ActionEndpoint, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", live.EffectsContentType)
	req.Header.Set("Brick-Action", "1")
	req.Header.Set("Origin", s.srv.URL)
	out := s.do(req)
	var env map[string]any
	_ = json.Unmarshal([]byte(out.body), &env)
	return out, env
}

// signedIn reports whether the browser holds a session the core accepts.
func (s *site) signedIn() bool {
	s.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, s.srv.URL+"/auth/session", nil)
	return s.do(req).status == http.StatusOK
}

// user creates alice with a verified email and a password.
func (s *site) user(addr, pass string) auth.User {
	s.t.Helper()
	u := s.env.CreateUser("Alice Doe", authtest.Identity{Kind: email.KindEmail, Value: addr})
	pw, _ := auth.PluginOf[*password.Plugin](s.env.Auth)
	if err := pw.SetPassword(context.Background(), u.ID, password.Secret(pass)); err != nil {
		s.t.Fatal(err)
	}
	return u
}
