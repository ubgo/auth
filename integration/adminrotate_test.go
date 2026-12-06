package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth/authcli"
	"github.com/ubgo/auth/plugin/oauthprovider"
)

// RotateClientSecret, the operator's rotation: any stored confidential
// client, with no session and no ownership; the new secret is returned once
// and works at once, the old one stops at once, a refresh token issued
// before the rotation keeps working with the new secret, the secret's expiry
// is kept, and every client without a secret is refused, as are a trusted
// and an unknown client.
//
//ds:def id=testoauthprovider-rotateclientsecret-q8vn3cwe owner=@khanakia stability=stable
func TestOAuthProvider_RotateClientSecret(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		trusted := oauthprovider.TrustedClient{ClientID: "oac_trusted_cli", ClientSpec: oauthprovider.ClientSpec{SkipConsent: true,
			ClientMetadata: oauthprovider.ClientMetadata{Name: "CLI", RedirectURIs: []string{opRedirect}, AuthMethod: oauthprovider.AuthMethodNone}}}
		// OwnerClients: the test also makes owned clients and checks the
		// owner's rotation, and those routes are closed without it.
		o := newOPEnv(t, e, oauthprovider.TrustedClients(trusted), oauthprovider.OwnerClients(),
			oauthprovider.Scopes("openid", "profile", "email", "offline_access", "api:read"))
		ctx := context.Background() // no session: the operator's own code

		exp := e.clock.Now().Add(240 * time.Hour).UTC().Truncate(time.Second)
		reg := o.client(t, oauthprovider.ClientSpec{SkipConsent: true, SecretExpiresAt: &exp})
		tok := must[oauthprovider.TokenResponse](t)(o.op.Token(anon(o.a), exchange(reg, o.code(t, authzReq(reg.ClientID)), opVerifier)))
		if tok.RefreshToken == "" {
			t.Fatal("no refresh token to carry over the rotation")
		}

		rot := must[oauthprovider.Registration](t)(o.op.RotateClientSecret(ctx, reg.ClientID))
		if !strings.HasPrefix(rot.Secret, oauthprovider.PrefixClientSecret) || rot.Secret == reg.Secret || rot.ClientID != reg.ClientID {
			t.Fatalf("rotation = %+v", rot)
		}
		refresh := func(secret string) error {
			_, err := o.op.Token(anon(o.a), oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: tok.RefreshToken,
				ClientID: reg.ClientID, ClientSecret: secret, ClientAuthMethod: oauthprovider.AuthMethodBasic})
			return err
		}
		if err := refresh(rot.Secret); err != nil {
			t.Fatalf("the refresh token issued before the rotation, with the new secret: %v", err)
		}
		if err := refresh(reg.Secret); !errors.Is(err, oauthprovider.ErrInvalidClient) {
			t.Fatalf("old secret after rotation: %v", err)
		}
		after := must[oauthprovider.Client](t)(o.op.Client(ctx, reg.ClientID))
		if after.SecretExpiresAt == nil || !after.SecretExpiresAt.Equal(exp) || after.Name != reg.Name || !after.SkipConsent {
			t.Fatalf("after rotation = %+v", after)
		}

		// A client a user owns is rotated by the operator too, with no session.
		owned := must[oauthprovider.Registration](t)(o.op.CreateOwnedClient(request(o.a, o.token), oauthprovider.ClientMetadata{Name: "Owned", RedirectURIs: []string{opRedirect}}))
		if r := must[oauthprovider.Registration](t)(o.op.RotateClientSecret(ctx, owned.ClientID)); r.Secret == "" || r.OwnerID != o.user.ID {
			t.Fatalf("owned rotation = %+v", r)
		}

		// No secret to replace: public, private_key_jwt.
		public := o.client(t, oauthprovider.ClientSpec{ClientMetadata: oauthprovider.ClientMetadata{AuthMethod: oauthprovider.AuthMethodNone}})
		keyed, _ := o.edClient(t)
		for name, id := range map[string]string{"public": public.ClientID, "private_key_jwt": keyed.ClientID} {
			if _, err := o.op.RotateClientSecret(ctx, id); !errors.Is(err, oauthprovider.ErrInvalidClientMetadata) {
				t.Fatalf("%s client: %v", name, err)
			}
		}
		// The owner's rotation refuses a private_key_jwt client the same way.
		keyedOwned := must[oauthprovider.Registration](t)(o.op.CreateOwnedClient(request(o.a, o.token), oauthprovider.ClientMetadata{Name: "Keyed",
			GrantTypes: []string{"client_credentials"}, AuthMethod: oauthprovider.AuthMethodPrivateKeyJWT, JWKS: must[oauthprovider.Client](t)(o.op.Client(ctx, keyed.ClientID)).JWKS}))
		if _, err := o.op.RotateSecret(request(o.a, o.token), keyedOwned.ClientID); !errors.Is(err, oauthprovider.ErrInvalidClientMetadata) {
			t.Fatalf("owner's rotation of a private_key_jwt client: %v", err)
		}
		if _, err := o.op.RotateClientSecret(ctx, trusted.ClientID); !errors.Is(err, oauthprovider.ErrForbidden) {
			t.Fatalf("trusted client: %v", err)
		}
		if _, err := o.op.RotateClientSecret(ctx, "oac_missing"); !errors.Is(err, oauthprovider.ErrClientNotFound) {
			t.Fatalf("unknown client: %v", err)
		}
	})
}

// PatchClient's ApplicationType: the redirect URIs the client ends up with
// are checked against the new type, as at registration. A web client gains
// an http://localhost redirect URI only by becoming native in the same
// patch; a native client keeps it until a patch removes it, and only then
// may become web; an unknown type is refused; the other fields are kept.
//
//ds:def id=testoauthprovider-patchapplicationtype-h2kd7msx owner=@khanakia stability=stable
func TestOAuthProvider_PatchApplicationType(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		o := newOPEnv(t, e)
		ctx := context.Background()
		reg := o.client(t, oauthprovider.ClientSpec{SkipConsent: true, ClientMetadata: oauthprovider.ClientMetadata{Name: "Widgets", ClientURI: "https://client.example"}})
		local := "http://localhost:8080/callback"
		both := []string{opRedirect, local}
		native, web, odd := oauthprovider.ApplicationTypeNative, oauthprovider.ApplicationTypeWeb, "desktop"

		if _, err := o.op.PatchClient(ctx, reg.ClientID, oauthprovider.ClientPatch{RedirectURIs: &both}); !errors.Is(err, oauthprovider.ErrInvalidRedirectURI) {
			t.Fatalf("http redirect on a web client: %v", err)
		}
		c := must[oauthprovider.Client](t)(o.op.PatchClient(ctx, reg.ClientID, oauthprovider.ClientPatch{RedirectURIs: &both, ApplicationType: &native}))
		if c.ApplicationType != native || strings.Join(c.RedirectURIs, " ") != strings.Join(both, " ") || c.Name != "Widgets" || c.ClientURI != "https://client.example" || !c.SkipConsent {
			t.Fatalf("became native = %+v", c)
		}
		if _, err := o.op.PatchClient(ctx, reg.ClientID, oauthprovider.ClientPatch{ApplicationType: &web}); !errors.Is(err, oauthprovider.ErrInvalidRedirectURI) {
			t.Fatalf("web while an http redirect is kept: %v", err)
		}
		if _, err := o.op.PatchClient(ctx, reg.ClientID, oauthprovider.ClientPatch{ApplicationType: &odd}); !errors.Is(err, oauthprovider.ErrInvalidClientMetadata) {
			t.Fatalf("unknown type: %v", err)
		}
		only := []string{opRedirect}
		c = must[oauthprovider.Client](t)(o.op.PatchClient(ctx, reg.ClientID, oauthprovider.ClientPatch{RedirectURIs: &only, ApplicationType: &web}))
		if c.ApplicationType != web || len(c.RedirectURIs) != 1 {
			t.Fatalf("back to web = %+v", c)
		}
		// A web client authorizes at its https redirect as before.
		o.code(t, authzReq(reg.ClientID))
	})
}

// PatchClient's BackchannelLogoutURI sets, replaces and removes the
// back-channel logout URL alone, checked as at registration, and keeps
// every other field.
//
//ds:def id=testoauthprovider-patchbackchannel-w6pz3knd owner=@khanakia stability=stable
func TestOAuthProvider_PatchBackchannelLogoutURI(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		o := newOPEnv(t, e)
		ctx := context.Background()
		reg := o.client(t, oauthprovider.ClientSpec{SkipConsent: true, EnableEndSession: true,
			ClientMetadata: oauthprovider.ClientMetadata{Name: "Widgets", PostLogoutRedirectURIs: []string{"https://client.example/out"}}})
		before := must[oauthprovider.Client](t)(o.op.Client(ctx, reg.ClientID))
		uri := "https://client.example/backchannel"
		after := must[oauthprovider.Client](t)(o.op.PatchClient(ctx, reg.ClientID, oauthprovider.ClientPatch{BackchannelLogoutURI: &uri}))
		if after.BackchannelLogoutURI != uri {
			t.Fatalf("back-channel URI = %q", after.BackchannelLogoutURI)
		}
		after.BackchannelLogoutURI, after.UpdatedAt = before.BackchannelLogoutURI, before.UpdatedAt
		if a, b := must[[]byte](t)(json.Marshal(after)), must[[]byte](t)(json.Marshal(before)); string(a) != string(b) {
			t.Fatalf("other fields changed:\n%s\n%s", a, b)
		}
		for _, bad := range []string{"http://client.example/bc", "https://client.example/bc#frag", "not a url"} {
			if _, err := o.op.PatchClient(ctx, reg.ClientID, oauthprovider.ClientPatch{BackchannelLogoutURI: &bad}); err == nil {
				t.Fatalf("stored back-channel URI %q", bad)
			}
		}
		none := ""
		if c := must[oauthprovider.Client](t)(o.op.PatchClient(ctx, reg.ClientID, oauthprovider.ClientPatch{BackchannelLogoutURI: &none})); c.BackchannelLogoutURI != "" || !c.EndSession {
			t.Fatalf("cleared = %+v", c)
		}
	})
}

// `auth oauth-client rotate-secret` prints the new secret once or writes it
// to a new 0600 file, refuses a public client and an existing file (and
// leaves no file behind on a refusal); `create` and `update` take
// --application-type.
//
//ds:def id=testoauthclientcli-rotateapptype-p5nc8yvt owner=@khanakia stability=stable
func TestOAuthClientCLI_RotateSecretAndAppType(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		o := newOPEnv(t, e)
		ctx := context.Background()
		cli := func(args ...string) (int, string, string) {
			var out, errb bytes.Buffer
			code := authcli.MainWithStdin(ctx, o.a, append([]string{oauthprovider.CmdOAuthClient}, args...), strings.NewReader(""), &out, &errb)
			return code, out.String(), errb.String()
		}
		reg := o.client(t, oauthprovider.ClientSpec{ClientMetadata: oauthprovider.ClientMetadata{Name: "Wiki"}})

		code, out, errOut := cli(oauthprovider.SubClientRotateSecret, "Wiki", "--json")
		var rot oauthprovider.Registration
		if code != authcli.ExitOK || json.Unmarshal([]byte(out), &rot) != nil || rot.Secret == "" || rot.Secret == reg.Secret || rot.ClientID != reg.ClientID {
			t.Fatalf("rotate --json: %d %q %q", code, out, errOut)
		}
		code, out, _ = cli(oauthprovider.SubClientRotateSecret, reg.ClientID)
		if code != authcli.ExitOK || strings.Count(out, oauthprovider.PrefixClientSecret) != 1 || !strings.Contains(out, "shown once") || strings.Contains(out, rot.Secret) {
			t.Fatalf("rotate: %d %q", code, out)
		}

		dir := t.TempDir()
		path := filepath.Join(dir, "wiki.secret")
		code, out, errOut = cli(oauthprovider.SubClientRotateSecret, "Wiki", "--secret-file", path)
		if code != authcli.ExitOK || strings.Contains(out, oauthprovider.PrefixClientSecret) || !strings.Contains(errOut, path) {
			t.Fatalf("rotate --secret-file: %d %q %q", code, out, errOut)
		}
		data := must[[]byte](t)(os.ReadFile(path))
		if fi := must[os.FileInfo](t)(os.Stat(path)); !strings.HasPrefix(string(data), oauthprovider.PrefixClientSecret) || fi.Mode().Perm() != 0o600 {
			t.Fatalf("secret file = %q mode %v", data, fi.Mode())
		}
		secret := strings.TrimSpace(string(data))
		cc := oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: "ubor_x", ClientID: reg.ClientID, ClientSecret: secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}
		if _, err := o.op.Token(anon(o.a), cc); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("the secret in the file does not authenticate: %v", err)
		}
		// An existing file is never overwritten, and nothing is rotated.
		if code, _, _ := cli(oauthprovider.SubClientRotateSecret, "Wiki", "--secret-file", path); code != authcli.ExitFailed {
			t.Fatalf("existing file: %d", code)
		}
		if _, err := o.op.Token(anon(o.a), cc); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("a refused rotation changed the secret: %v", err)
		}
		// A public client: refused, and the new file is removed again.
		pub := o.client(t, oauthprovider.ClientSpec{ClientMetadata: oauthprovider.ClientMetadata{Name: "Spa", AuthMethod: oauthprovider.AuthMethodNone}})
		other := filepath.Join(dir, "spa.secret")
		if code, _, errOut := cli(oauthprovider.SubClientRotateSecret, pub.ClientID, "--secret-file", other); code != authcli.ExitFailed || !strings.Contains(errOut, "rotate-secret") {
			t.Fatalf("public client: %d %q", code, errOut)
		}
		if _, err := os.Stat(other); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a refused rotation left its file: %v", err)
		}
		if code, _, _ := cli(oauthprovider.SubClientRotateSecret); code != authcli.ExitUsage {
			t.Fatalf("no client: %d", code)
		}
		if code, _, errOut := cli(oauthprovider.SubClientRotateSecret, "nope"); code != authcli.ExitFailed || !strings.Contains(errOut, "oauthprovider.not_found") {
			t.Fatalf("unknown client: %d %q", code, errOut)
		}

		// --application-type on update and create.
		local := "http://localhost:3000/callback"
		if code, _, errOut := cli("update", "Wiki", "--redirect-uri", opRedirect, "--redirect-uri", local); code != authcli.ExitFailed || !strings.Contains(errOut, "invalid_redirect_uri") {
			t.Fatalf("http redirect on a web client: %d %q", code, errOut)
		}
		code, out, errOut = cli("update", "Wiki", "--redirect-uri", opRedirect, "--redirect-uri", local, "--application-type", "native")
		if code != authcli.ExitOK || !strings.Contains(out, "native") {
			t.Fatalf("update --application-type native: %d %q %q", code, out, errOut)
		}
		if c := must[oauthprovider.Client](t)(o.op.Client(ctx, reg.ClientID)); c.ApplicationType != oauthprovider.ApplicationTypeNative || len(c.RedirectURIs) != 2 {
			t.Fatalf("after update = %+v", c)
		}
		code, out, errOut = cli("create", "--name", "Dev", "--redirect-uri", local, "--application-type", "native", "--json")
		var dev oauthprovider.Registration
		if code != authcli.ExitOK || json.Unmarshal([]byte(out), &dev) != nil || dev.ApplicationType != oauthprovider.ApplicationTypeNative {
			t.Fatalf("create --application-type native: %d %q %q", code, out, errOut)
		}
		if code, out, _ := cli("show", "Spa"); code != authcli.ExitOK || !strings.Contains(out, "application_type") || !strings.Contains(out, "web") {
			t.Fatalf("show lacks the application type: %d %q", code, out)
		}
	})
}
