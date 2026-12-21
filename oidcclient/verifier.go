package oidcclient

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
)

// VerifierConfig is what an IDTokenVerifier needs and has no safe default:
// which login server, and which clients' ID tokens it accepts.
type VerifierConfig struct {
	// Issuer is the login server's issuer URL, as for Config.Issuer: the
	// discovery document and every token's iss must name it.
	Issuer string
	// Audiences are the client ids whose ID tokens are accepted: a token
	// must be issued to one of them (aud, and azp when present or when there
	// are several audiences). At least one; each non-empty.
	Audiences []string
}

// IDTokenVerifier checks an OpenID Connect ID token that someone else
// signed in with, for a resource server: a backend API that an app's
// server calls on behalf of the signed-in person, passing the person's ID
// token as "Authorization: Bearer <id token>". It runs no sign-in flow,
// keeps no session and needs no client secret: it reads the login server's
// discovery document and key set, nothing else.
//
// Verify applies the same floors as the Client's sign-in, from the same
// code: the signature against the key set (an unknown kid refetches the set
// at most once a minute), the algorithm allow-list, iss, aud and azp naming
// one of VerifierConfig.Audiences, iat, nbf and exp with the clock skew as
// leeway, and sub. It also refuses a token that is explicitly typed as
// something else (typ at+jwt, logout+jwt or any other "+jwt") and a logout
// token (one with events).
//
// It does not check a nonce: only the app that started the sign-in knows
// it, so a resource server has none. What bounds a replayed or leaked ID
// token is its exp, so keep the login server's ID token lifetime short and
// send the tokens only over TLS or a private network. An ID token says who
// signed in to the app named in aud; it grants no scopes. A resource server
// that needs delegated permissions wants access tokens instead.
//
// Of the Options, WithHTTPClient, WithDiscovery, WithClock, WithClockSkew
// and WithLogger apply; the others configure sessions and have no effect
// here. It is safe for concurrent use.
type IDTokenVerifier struct {
	provider *Provider
}

// NewIDTokenVerifier checks cfg and the options and returns a verifier. It
// makes no network call: the discovery document is fetched on the first
// Verify. Every mistake it can find is returned together, wrapping
// ErrInvalidConfig or ErrNilOption.
func NewIDTokenVerifier(cfg VerifierConfig, opts ...Option) (*IDTokenVerifier, error) {
	s := settings{now: time.Now, skew: DefaultClockSkew}
	for _, o := range opts {
		o(&s)
	}
	if err := checkOrigin("Issuer", cfg.Issuer, true); err != nil {
		s.errs = errors.Join(s.errs, err)
	}
	if len(cfg.Audiences) == 0 || slices.Contains(cfg.Audiences, "") {
		s.refuse("VerifierConfig.Audiences must name at least one client id, none empty")
	}
	if s.discovery != nil {
		if err := s.discovery.validate(cfg.Issuer); err != nil {
			s.errs = errors.Join(s.errs, err)
		}
	}
	if s.errs != nil {
		return nil, s.errs
	}
	if s.httpClient == nil {
		s.httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	noRedirects := *s.httpClient
	noRedirects.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	s.httpClient = &noRedirects
	if s.logger == nil {
		s.logger = slog.Default()
	}
	c := &Client{cfg: Config{Issuer: cfg.Issuer}, set: s}
	p := &Provider{c: c, audiences: slices.Clone(cfg.Audiences), verifierOnly: true}
	if s.discovery != nil {
		m := *s.discovery
		p.meta = &m
	}
	return &IDTokenVerifier{provider: p}, nil
}

// VerifiedIDToken is an ID token that passed every check of
// IDTokenVerifier.Verify. Only Verify builds one.
type VerifiedIDToken struct {
	// Identity is who signed in: Issuer and Subject name the person at the
	// login server (key your rows by them, never by Email), Email and
	// EmailVerified as the token says, ProviderSessionID its sid, and Claims
	// every member of the token.
	Identity
	// AuthorizedParty is the client the token was issued to: azp when the
	// token has one, else its single audience. Always one of
	// VerifierConfig.Audiences, so an API that serves several apps can tell
	// which one is calling.
	AuthorizedParty string
	// Audience is the token's aud, as a list.
	Audience []string
	// IssuedAt and ExpiresAt are the token's iat and exp.
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// Verify checks rawIDToken and returns what it names. A token that must not
// be trusted is ErrTokenInvalid (answer 401); a login server whose
// discovery document or key set cannot be read is ErrProviderUnavailable
// (answer 503); a discovery document that breaks a floor is
// ErrInvalidConfig.
func (v *IDTokenVerifier) Verify(ctx context.Context, rawIDToken string) (VerifiedIDToken, error) {
	if rawIDToken == "" {
		return VerifiedIDToken{}, invalid("empty token")
	}
	t, err := v.provider.verifyIDToken(ctx, rawIDToken, idTokenCheck{})
	if err != nil {
		return VerifiedIDToken{}, err
	}
	return VerifiedIDToken{
		Identity: t.identity, AuthorizedParty: t.party, Audience: slices.Clone([]string(t.audience)),
		IssuedAt: t.issuedAt, ExpiresAt: t.expiresAt,
	}, nil
}

// Metadata returns the login server's discovery document, as
// Provider.Metadata does: fetched on first use, and again at most once a
// minute after a failure.
func (v *IDTokenVerifier) Metadata(ctx context.Context) (ProviderMetadata, error) {
	return v.provider.Metadata(ctx)
}

// RFC 6750 names the middleware writes.
const (
	headerWWWAuthenticate  = "WWW-Authenticate"
	bearerChallenge        = "Bearer"
	bearerInvalidChallenge = `Bearer error="invalid_token"`
	errorInvalidToken      = "invalid_token"
	errorUnavailable       = "temporarily_unavailable"
)

// Require lets a request through only with "Authorization: Bearer <ID
// token>" that Verify accepts; VerifiedIDTokenFrom returns it inside next.
// A missing header is 401 with "WWW-Authenticate: Bearer"; a token that
// does not verify (or more than one Authorization header) is 401 with
// error="invalid_token"; a login server whose keys cannot be read is 503;
// a discovery document that breaks a floor is 500. Each answer is a small
// JSON body, never cached, and never names the reason, which goes to the
// logger at debug level.
func (v *IDTokenVerifier) Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values(headerAuthorization)
		if len(values) == 0 {
			bearerRefusal(w, http.StatusUnauthorized, bearerChallenge, errorInvalidToken)
			return
		}
		raw, ok := bearerToken(values)
		if !ok {
			bearerRefusal(w, http.StatusUnauthorized, bearerInvalidChallenge, errorInvalidToken)
			return
		}
		t, err := v.Verify(r.Context(), raw)
		switch {
		case err == nil:
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), idTokenKey{}, t)))
		case errors.Is(err, ErrTokenInvalid):
			v.provider.c.set.logger.Debug("oidcclient: bearer ID token refused", "error", err)
			bearerRefusal(w, http.StatusUnauthorized, bearerInvalidChallenge, errorInvalidToken)
		case errors.Is(err, ErrProviderUnavailable):
			v.provider.c.set.logger.Warn("oidcclient: login server unavailable; bearer ID token not checked", "error", err)
			bearerRefusal(w, http.StatusServiceUnavailable, "", errorUnavailable)
		default:
			v.provider.c.set.logger.Error("oidcclient: bearer ID token could not be checked", "error", err)
			bearerRefusal(w, http.StatusInternalServerError, "", string(RefusalFailed))
		}
	})
}

// bearerToken reads the one Authorization header as "Bearer <token>": the
// scheme case-insensitively, one space, a token without spaces (RFC 6750
// section 2.1). Several headers are refused, so no proxy can add a second.
func bearerToken(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, bearerChallenge) || token == "" || strings.ContainsAny(token, " \t") {
		return "", false
	}
	return token, true
}

// bearerRefusal writes one refusal of Require.
func bearerRefusal(w http.ResponseWriter, status int, challenge, code string) {
	noStore(w)
	if challenge != "" {
		w.Header().Set(headerWWWAuthenticate, challenge)
	}
	w.Header().Set(headerContentType, mediaTypeJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(bearerBody{Error: code}) // a client that hung up cannot be told
}

// bearerBody is the JSON Require answers a refusal with.
type bearerBody struct {
	Error string `json:"error"`
}

// idTokenKey is the context key VerifiedIDTokenFrom reads; unexported, so
// only Require can set it.
type idTokenKey struct{}

// VerifiedIDTokenFrom returns the token IDTokenVerifier.Require let through
// for this request's context, and false otherwise.
func VerifiedIDTokenFrom(ctx context.Context) (VerifiedIDToken, bool) {
	t, ok := ctx.Value(idTokenKey{}).(VerifiedIDToken)
	return t, ok
}
