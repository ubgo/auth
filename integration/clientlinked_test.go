package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
)

// TestClientLinked_SeesLinksToResourcesWithoutARow: an older release of the
// app declared its MCP servers in code (ProtectedResource) and linked every
// client it registered to them. The new release has no row for those
// servers yet and does not declare them: ClientResourceLinks lists such a
// link with an empty Resource, and ClientLinked still tells, per
// identifier, which client is linked to which server, and refuses every
// other pair (another identifier, another client, a near-miss spelling).
//
//ds:def id=testclientlinked-norow-3kv9wq7m owner=@khanakia stability=stable
func TestClientLinked_SeesLinksToResourcesWithoutARow(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		old := newAccessEnv(t, e) // declares acmeDocs and acmeBilling, links registrations to both
		reg := old.register(t)
		ctx := context.Background()

		_, key, _ := ed25519.GenerateKey(rand.Reader)
		jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(testBaseURL), jwt.SignOnly())
		op := oauthprovider.New(jw, oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login"))
		e.newAuth(t, []auth.Option{auth.WithSecret([]byte(strings.Repeat("s", auth.MinSecretSize)))}, e.emailPlugin(), e.passwordPlugin(), jw, op)
		// A client the new release made: linked to nothing.
		other := opEnv{op: op}.client(t, oauthprovider.ClientSpec{})

		links := must[[]oauthprovider.ClientResourceLink](t)(op.ClientResourceLinks(ctx, reg.ClientID))
		if len(links) != 2 {
			t.Fatalf("links of the registered client: %+v, want 2", links)
		}
		for _, l := range links {
			if l.Resource != "" {
				t.Fatalf("a link to an undeclared resource without a row named %q", l.Resource)
			}
		}
		for _, c := range []struct {
			client, identifier string
			want               bool
		}{
			{reg.ClientID, acmeDocs, true},
			{reg.ClientID, acmeBilling, true},
			{reg.ClientID, "https://other.acme.example/mcp", false},
			{reg.ClientID, acmeDocs + "/", false},
			{reg.ClientID, strings.ToUpper(acmeDocs), false},
			{other.ClientID, acmeDocs, false},
			{"oac_no_such_client", acmeDocs, false},
		} {
			if got := must[bool](t)(op.ClientLinked(ctx, c.client, c.identifier)); got != c.want {
				t.Errorf("ClientLinked(%s, %s) = %t, want %t", c.client, c.identifier, got, c.want)
			}
		}
		// The provider that declares them reads the same answer, and its
		// list names each resource.
		if !must[bool](t)(old.op.ClientLinked(ctx, reg.ClientID, acmeDocs)) {
			t.Fatal("the declaring provider: not linked")
		}
		named := must[[]oauthprovider.ClientResourceLink](t)(old.op.ClientResourceLinks(ctx, reg.ClientID))
		if len(named) != 2 || named[0].Resource == "" || named[1].Resource == "" {
			t.Fatalf("the declaring provider's list: %+v", named)
		}
		// After an unlink, it is gone for both.
		if err := op.UnlinkClient(ctx, acmeDocs, reg.ClientID); err != nil {
			t.Fatal(err)
		}
		if must[bool](t)(op.ClientLinked(ctx, reg.ClientID, acmeDocs)) {
			t.Fatal("still linked after UnlinkClient")
		}
	})
}
