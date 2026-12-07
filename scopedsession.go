package auth

import (
	"context"
	"errors"

	"github.com/ubgo/sqlb"
)

// WithScopedSessions binds a session to the tenants its user belongs to, for
// a deployment that serves several tenants on one origin under
// ScopedByTenant identifier kinds (a path per tenant, one cookie for the
// origin). Without it a session is a session everywhere: alice, signed in at
// /t/acme/, is signed in at /t/globex/ as her acme user, and an app that reads
// "signed-in user plus the tenant in the path" as membership lets her into
// globex.
//
// With it, a request whose context names a tenant (WithScope) sees the
// session only when its user has an identity in that tenant, which is where
// a ScopedByTenant sign-up puts every user: in any other tenant the request
// is signed out (CurrentUser reports nobody, SignedIn operations answer
// auth.signed_out), and the session itself, its cookie included, is left
// alone for the tenant it belongs to. A request with no tenant in its
// context is not judged. An API key is judged the same way, by its user. It
// costs one indexed query per request that names a tenant and resolves a
// session.
//
// A user with no identity in the tenant is signed out there, so one with no
// identity at all (an anonymous guest, a wallet or passkey account without
// an address) or only identities of kinds that are not ScopedByTenant is
// signed out in every tenant. Set the tenant before the session is resolved:
// operations judge it again, but CurrentUser never queries.
//
//ds:def id=opt-withscopedsessions-6kq3wz8n owner=@khanakia stability=stable
func WithScopedSessions() Option { return func(s *settings) { s.scopedSessions = true } }

// checkScope applies WithScopedSessions to the resolved session: one whose
// user has no identity in the request's tenant is hidden from the request.
// The token is not marked rejected, so a transport does not clear a cookie
// that is valid in the user's own tenant.
func (st *requestState) checkScope(ctx context.Context, a *Auth) error {
	if !a.scopedSessions || st.session == nil {
		return nil
	}
	tenant, ok := ScopeFrom(ctx)
	if !ok {
		return nil
	}
	key := tenant + "|" + st.session.UserID
	if st.scopeFor != key {
		in, err := a.userInScope(ctx, st.session.UserID, tenant)
		if err != nil {
			return err
		}
		st.scopeFor, st.inScope = key, in
	}
	if !st.inScope {
		st.session, st.user, st.scopes = nil, nil, nil
	}
	return nil
}

// userInScope reports whether userID has an identity in tenant.
func (a *Auth) userInScope(ctx context.Context, userID, tenant string) (bool, error) {
	var id string
	q := a.Select().Columns(sqlb.Bind(IdentityID, &id)).From(TableIdentity).
		Where(sqlb.Eq(IdentityUserID, userID), sqlb.Eq(IdentityScopeID, &tenant)).Limit(1)
	switch err := a.One(ctx, q); {
	case err == nil:
		return true, nil
	case errors.Is(err, sqlb.ErrNoRows):
		return false, nil
	default:
		return false, err
	}
}
