package main

import (
	"context"
	"slices"

	"github.com/ubgo/auth/plugin/oauthprovider"
)

// clientByName finds a registered app by the name the access lists use.
// AllClients lists every stored client whoever owns it, which is what an
// operator's own tooling wants and what a route a user reaches must never
// expose. Names are unique because the command line's create refuses a
// taken one; ErrClientNotFound answers a name nobody has.
//
//ds:def id=ssoserver-clientbyname-k4w9qx2m owner=@khanakia stability=stable
func clientByName(ctx context.Context, op *oauthprovider.Plugin, name string) (oauthprovider.Client, error) {
	all, err := op.AllClients(ctx)
	if err != nil {
		return oauthprovider.Client{}, err
	}
	for _, c := range all {
		if c.Name == name {
			return c, nil
		}
	}
	return oauthprovider.Client{}, oauthprovider.ErrClientNotFound
}

// enableSignOut lets an app sign the user out through the provider's
// end-session endpoint and come back to uri. PatchClient changes only the
// two fields named here: the redirect URIs, the consent setting and every
// field the provider adds later stay as stored, and the patched client is
// checked as strictly as a new registration, so a uri that could not be
// registered is refused here too.
//
//ds:def id=ssoserver-enablesignout-7n3vb8wd owner=@khanakia stability=stable
func enableSignOut(ctx context.Context, op *oauthprovider.Plugin, name, uri string) (oauthprovider.Client, error) {
	c, err := clientByName(ctx, op, name)
	if err != nil {
		return oauthprovider.Client{}, err
	}
	uris := append(slices.Clone(c.PostLogoutRedirectURIs), uri)
	on := true
	return op.PatchClient(ctx, c.ClientID, oauthprovider.ClientPatch{PostLogoutRedirectURIs: &uris, EnableEndSession: &on})
}

// rotateSecret gives an app a new client secret, for when the old one may
// have leaked or a person who knew it left. RotateClientSecret is the
// operator's rotation: any stored client, no session and no registration
// access token. The old secret stops at once, so the app must get the new
// one before its next refresh: a refresh sent with the old secret revokes
// that refresh token's family and its user signs in again.
//
//ds:def id=ssoserver-rotatesecret-6bq2nwxe owner=@khanakia stability=stable
func rotateSecret(ctx context.Context, op *oauthprovider.Plugin, name string) (string, error) {
	c, err := clientByName(ctx, op, name)
	if err != nil {
		return "", err
	}
	reg, err := op.RotateClientSecret(ctx, c.ClientID)
	if err != nil {
		return "", err
	}
	return reg.Secret, nil
}

// allowLocalDevelopment adds an http://localhost redirect URI to an app, so
// a developer can run it on their own machine against the real login
// server. A web client accepts only https redirect URIs on public hosts, so
// the same patch makes it a native client; the provider checks the new list
// against the new type, exactly as at registration.
//
//ds:def id=ssoserver-allowlocaldevelopment-t3hv9xqa owner=@khanakia stability=stable
func allowLocalDevelopment(ctx context.Context, op *oauthprovider.Plugin, name, uri string) (oauthprovider.Client, error) {
	c, err := clientByName(ctx, op, name)
	if err != nil {
		return oauthprovider.Client{}, err
	}
	uris := append(slices.Clone(c.RedirectURIs), uri)
	native := oauthprovider.ApplicationTypeNative
	return op.PatchClient(ctx, c.ClientID, oauthprovider.ClientPatch{RedirectURIs: &uris, ApplicationType: &native})
}
