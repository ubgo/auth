package auth_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ubgo/auth"
)

const untrustedOrigin = "https://evil.example"

// issuedSession reports whether the request's effects hand the client a
// session token.
func issuedSession(ctx context.Context) bool {
	for _, ef := range auth.RequestEffects(ctx) {
		if ef.Kind == auth.EffectIssueSession {
			return true
		}
	}
	return false
}

// TestSignInOrigin_RefusesLoginCSRF pins the default login-CSRF defence: a
// cookie-less mutation that would hand a session cookie to a browser is
// refused when the request names an origin that is not trusted, including
// the opaque "null" origin a hostile page can make its own POST send, and
// nothing reaches the response. The cases that must keep working pass: the
// app's own origin, no Origin at all (a native app, curl), bearer delivery,
// and a mutation from that origin that signs nobody in.
func TestSignInOrigin_RefusesLoginCSRF(t *testing.T) {
	tests := []struct {
		name    string
		op      auth.EndpointID
		req     auth.Request
		want    error
		session bool
	}{
		{name: "untrusted origin", op: opIssue, req: auth.Request{Client: auth.Client{Origin: untrustedOrigin}}, want: auth.ErrOriginNotTrusted},
		{name: "opaque origin", op: opIssue, req: auth.Request{Client: auth.Client{Origin: auth.OpaqueOrigin}}, want: auth.ErrOriginNotTrusted},
		{name: "untrusted origin asking for a cookie by name", op: opIssue, req: auth.Request{Delivery: auth.DeliveryCookie, Client: auth.Client{Origin: untrustedOrigin}}, want: auth.ErrOriginNotTrusted},
		{name: "the app's own origin", op: opIssue, req: auth.Request{Client: auth.Client{Origin: trustedOrigin}}, session: true},
		{name: "no origin", op: opIssue, req: auth.Request{}, session: true},
		{name: "bearer delivery", op: opIssue, req: auth.Request{Delivery: auth.DeliveryBearer, Client: auth.Client{Origin: untrustedOrigin}}, session: true},
		{name: "a mutation that signs nobody in", op: opEcho, req: auth.Request{Client: auth.Client{Origin: untrustedOrigin}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestPlugin()
			a := wire(t, p)
			op, _ := a.Operation(tc.op)
			tc.req.Transport = auth.TransportHTTP
			ctx := a.WithRequest(context.Background(), tc.req)
			if _, err := op.Invoke(ctx, func(any) error { return nil }); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if got := issuedSession(ctx); got != tc.session {
				t.Fatalf("session issued = %v, want %v (effects %+v)", got, tc.session, auth.RequestEffects(ctx))
			}
		})
	}
}

// TestSignInOrigin_WithoutCSRFCheck: the escape hatch that turns the cookie
// check off turns this one off too, so one switch keeps meaning "no origin
// checks".
func TestSignInOrigin_WithoutCSRFCheck(t *testing.T) {
	p := newTestPlugin()
	a, err := auth.New(auth.WithBaseURL(trustedOrigin), auth.WithPlugins(p), auth.WithoutCSRFCheck())
	if err != nil {
		t.Fatal(err)
	}
	ctx := a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Client: auth.Client{Origin: untrustedOrigin}})
	if _, err := p.issue.Call(ctx, struct{}{}); err != nil || !issuedSession(ctx) {
		t.Fatalf("err = %v, session %v; want the session under WithoutCSRFCheck", err, issuedSession(ctx))
	}
}

// TestWithOriginChecked_OnlyTheGoCall pins the app's way to vouch for an
// origin it checked itself: its form handler calls an operation in Go with
// the request's context, and the browser sent the opaque origin (the page is
// under Referrer-Policy no-referrer). Unmarked, the call is refused; marked,
// it runs. A transport's Invoke ignores the mark, so a middleware that set it
// on every request would not open the library's own routes.
func TestWithOriginChecked_OnlyTheGoCall(t *testing.T) {
	for _, cred := range []auth.Credential{auth.CredentialNone, auth.CredentialCookie} {
		t.Run(string(cred), func(t *testing.T) {
			p := newTestPlugin()
			a := wire(t, p)
			req := auth.Request{Transport: auth.TransportHTTP, Credential: cred, Client: auth.Client{Origin: auth.OpaqueOrigin}}
			if cred == auth.CredentialCookie {
				req.Token = "t"
			}
			// The cookie case reaches the session lookup once the origin
			// check passes, which this database-less instance answers with
			// ErrNoDatabase: proof the origin check let it through.
			passed := func(err error) bool {
				return err == nil || errors.Is(err, auth.ErrNoDatabase)
			}

			ctx := a.WithRequest(context.Background(), req)
			if _, err := p.issue.Call(ctx, struct{}{}); !errors.Is(err, auth.ErrOriginNotTrusted) {
				t.Fatalf("unmarked Go call: %v, want ErrOriginNotTrusted", err)
			}

			ctx = auth.WithOriginChecked(a.WithRequest(context.Background(), req))
			if _, err := p.issue.Call(ctx, struct{}{}); !passed(err) {
				t.Fatalf("marked Go call: %v, want it past the origin checks", err)
			}

			ctx = auth.WithOriginChecked(a.WithRequest(context.Background(), req))
			op, _ := a.Operation(opIssue)
			if _, err := op.Invoke(ctx, func(any) error { return nil }); !errors.Is(err, auth.ErrOriginNotTrusted) {
				t.Fatalf("marked transport call: %v, want ErrOriginNotTrusted (Invoke must ignore the mark)", err)
			}
			if issuedSession(ctx) {
				t.Fatal("a refused transport call issued a session")
			}
		})
	}
}

// TestTrustsOrigin_NeverTheOpaqueOrigin: the opaque "null" origin names no
// site, so not even a WithTrustedOriginFunc that accepts everything trusts
// it, and a sign-in from it is refused; the function still answers for a
// real origin.
func TestTrustsOrigin_NeverTheOpaqueOrigin(t *testing.T) {
	a, err := auth.New(auth.WithBaseURL(trustedOrigin), auth.WithPlugins(newTestPlugin()),
		auth.WithTrustedOriginFunc(func(string) bool { return true }))
	if err != nil {
		t.Fatal(err)
	}
	if a.TrustsOrigin(auth.OpaqueOrigin) {
		t.Fatal("TrustsOrigin(OpaqueOrigin) = true under a function that accepts everything")
	}
	if !a.TrustsOrigin(untrustedOrigin) {
		t.Fatal("the function no longer answers for a real origin")
	}
	op, _ := a.Operation(opIssue)
	ctx := a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Client: auth.Client{Origin: auth.OpaqueOrigin}})
	if _, err := op.Invoke(ctx, func(any) error { return nil }); !errors.Is(err, auth.ErrOriginNotTrusted) {
		t.Fatalf("sign-in from the opaque origin = %v, want ErrOriginNotTrusted", err)
	}
}
