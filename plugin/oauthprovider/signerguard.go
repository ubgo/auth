package oauthprovider

import (
	"errors"
	"fmt"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
)

// ErrSignerServesTokens is auth.New refusing a jwt plugin that signs the
// provider's ID tokens while it still serves its own routes: its token
// (and template) route hands any signed-in user a JWT under the ID-token
// key, with the provider's issuer and no audience the app chose, which a
// relying party that checks only the signature and issuer accepts as if the
// provider had issued it. Build the jwt plugin with jwt.SignOnly() (the
// provider publishes the keys at its own jwks endpoint), or pass
// AllowSignerRoutes when those routes are wanted.
//
//ds:def id=errsignerservestokens-9836k8kj owner=@khanakia stability=stable
var ErrSignerServesTokens = errors.New("oauthprovider: the jwt plugin that signs ID tokens also serves its token routes to every signed-in user; build it with jwt.SignOnly(), or pass oauthprovider.AllowSignerRoutes() to keep them")

// AllowSignerRoutes lets the jwt plugin that signs the provider's ID
// tokens keep serving its own routes (POST <mount>/jwt/token and the
// template route), so any signed-in user can mint a JWT under the ID-token
// key. Off by default: auth.New answers ErrSignerServesTokens. Only for an
// app whose relying parties all check the audience, and that wants
// first-party JWTs from the same key; a separate jwt key is the safer way.
//
//ds:def id=allowsignerroutes-j684c89m owner=@khanakia stability=stable
func AllowSignerRoutes() Option { return func(p *Plugin) { p.allowSignerRoutes = true } }

// checkSignerRoutes is Init's refusal of a *jwt.Plugin signer that serves
// a route minting tokens: anything it lists but its public key set.
func (p *Plugin) checkSignerRoutes() error {
	jp, ok := p.signer.(*jwt.Plugin)
	if !ok || jp == nil || p.allowSignerRoutes {
		return nil
	}
	var minting []auth.EndpointID
	for _, op := range jp.Operations() {
		if id := op.Info().ID; id != jwt.EndpointJWKS {
			minting = append(minting, id)
		}
	}
	if len(minting) > 0 {
		return fmt.Errorf("%w (served: %v)", ErrSignerServesTokens, minting)
	}
	return nil
}
