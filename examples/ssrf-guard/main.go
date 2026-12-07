// Command ssrf-guard lets a signed-in user set their picture from a URL they
// type, and fetches that URL through the library's SSRF guard: the same
// address check every fetcher of the library uses (webhooks, back-channel
// logout, client keys and metadata documents, agent keys, SSO metadata).
// A URL that points at the app's own network (127.0.0.1, 10.0.0.5, the
// cloud metadata address 169.254.169.254, or a name that resolves to one)
// is refused at the connect, after DNS, so a name that changes its answer
// between a check and the fetch is refused too.
//
//	go run ./ssrf-guard
//
// Mail is printed to the log instead of sent.
package main

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "ssrf-guard.db"
	// authPrefix is where the library's routes are mounted.
	authPrefix = "/auth"
	// readHeaderTimeout bounds how long a client may take to send headers.
	readHeaderTimeout = 5 * time.Second
	// fetchTimeout bounds one fetch of a user's URL, connect to last byte.
	fetchTimeout = 5 * time.Second
	// maxPictureBytes is the most a fetch reads; a bigger answer is refused.
	maxPictureBytes = 1 << 20
	// envAllowPrivate names the variable that turns the guard off for local
	// development, where the picture is served from this machine.
	envAllowPrivate = "ALLOW_PRIVATE_FETCH"
)

var (
	// port is the port the app listens on: 8081, or $PORT when it is set, so
	// two examples can run side by side.
	port = cmp.Or(os.Getenv("PORT"), "8081")
	// addr is where the server listens: this machine only, for development.
	addr = "localhost:" + port
	// baseURL is the app's public URL. Its origin is the only one allowed to
	// send cookie-authenticated POSTs, and links in mail point at it.
	baseURL = "http://localhost:" + port
)

// Errors of a fetch the guard and the limits refuse; a refusal by address is
// auth.ErrNonPublicAddress.
var (
	errRedirect = errors.New("ssrf-guard: the URL redirects; give the final address")
	errTooLarge = fmt.Errorf("ssrf-guard: the answer is over %d bytes", maxPictureBytes)
	errScheme   = errors.New("ssrf-guard: only http and https URLs are fetched")
)

// sqlitePragmas are the settings every SQLite connection needs: WAL so
// readers do not block the writer, and a busy timeout instead of an
// immediate "database is locked".
const sqlitePragmas = "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"

// sqliteDSN builds the SQLite URI for a database file, escaping the path so a
// "#" or "?" in it cannot start the URI's fragment or query.
func sqliteDSN(path string) string {
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + sqlitePragmas
}

func main() {
	db, err := sql.Open("sqlite", sqliteDSN(dbFile))
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	a, err := auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithPlugins(plugins(logMailer{})...),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	if _, err := a.Migrate(context.Background()); err != nil {
		log.Fatal(err)
	}

	client := newPublicClient()
	if os.Getenv(envAllowPrivate) != "" {
		log.Printf("%s is set: fetching from private addresses too; never in production", envAllowPrivate)
		client = newDevClient()
	}
	log.Printf("listening on %s", baseURL)
	srv := &http.Server{Addr: addr, Handler: newHandler(a, client), ReadHeaderTimeout: readHeaderTimeout}
	log.Fatal(srv.ListenAndServe())
}

// plugins is the sign-in the picture route sits behind.
func plugins(m email.Mailer) []auth.Plugin {
	return []auth.Plugin{email.New(email.Login(), email.Recover(), email.WithMailer(m)), password.New()}
}

// newPublicClient is the client for every URL a user chose. The dialer's
// Control hook is auth.DialPublicOnly: it sees the address about to be
// connected, after DNS, and refuses every non-public one. No proxy from the
// environment (the proxy would be the address dialled), no redirect (each
// hop would need the same check, and a redirect is how a public URL points
// at a private one), and a timeout.
//
//ds:def id=ssrfguard-newpublicclient-6kw3nq8d owner=@khanakia stability=stable
func newPublicClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = (&net.Dialer{Timeout: fetchTimeout, Control: auth.DialPublicOnly}).DialContext
	return &http.Client{
		Transport:     tr,
		Timeout:       fetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
	}
}

// newDevClient is newPublicClient without the address check, for local
// development only, the way webhook.AllowPrivateNetworks and
// oauthprovider.AllowPrivateBackchannel are: redirects and the timeout
// still hold.
func newDevClient() *http.Client {
	return &http.Client{
		Timeout:       fetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
	}
}

// fetchPicture reads at most maxPictureBytes from rawURL with client.
//
//ds:def id=ssrfguard-fetchpicture-3vq8wk5n owner=@khanakia stability=stable
func fetchPicture(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errScheme
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ssrf-guard: the URL answered %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxPictureBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxPictureBytes {
		return nil, errTooLarge
	}
	return body, nil
}

// newHandler mounts the library's routes and the app's own picture route.
func newHandler(a *auth.Auth, client *http.Client) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(authPrefix+"/", authhttp.Handler(a, authhttp.Prefix(authPrefix)))
	mux.Handle("POST /picture-from-url", authhttp.Middleware(a)(authhttp.RequireUser(pictureHandler(client))))
	return mux
}

// pictureRequest is what the picture route takes.
type pictureRequest struct {
	URL string `json:"url"`
}

// pictureResponse is what it answers: how much it read. A real app would
// check the image type and store it.
type pictureResponse struct {
	Bytes int `json:"bytes"`
}

// pictureHandler fetches the URL the signed-in user typed. A refused
// address answers 400 with the same message as any other failed fetch, so
// the route does not tell a caller which internal addresses exist.
//
//ds:def id=ssrfguard-picturehandler-8wm2kq4v owner=@khanakia stability=stable
func pictureHandler(client *http.Client) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in pictureRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		body, err := fetchPicture(r.Context(), client, in.URL)
		if err != nil {
			log.Printf("picture fetch refused: %v", err) // the reason stays in the server's log
			http.Error(w, "that picture could not be fetched", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(pictureResponse{Bytes: len(body)}) // a client that hung up cannot be told
	})
}

// logMailer prints mail instead of sending it.
type logMailer struct{}

// Send logs the message, including the link, so you can open it by hand.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q\n%s", m.To, m.Subject, m.Text)
	return nil
}
