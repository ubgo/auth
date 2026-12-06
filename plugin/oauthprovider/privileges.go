package oauthprovider

import (
	"context"
	"crypto/subtle"
	"net/http"

	"github.com/ubgo/auth"
)

// Client actions ClientPrivileges is asked about.
const (
	ActionCreate = "create"
	ActionRead   = "read"
	ActionUpdate = "update"
	ActionDelete = "delete"
	ActionList   = "list"
	ActionRotate = "rotate"
	// ActionConfigureCCScopes sets a client's client_credentials ceiling
	// through the owner operations. Without a ClientPrivileges function it
	// is always refused: the ceiling grants machine access, so the app must
	// say who may give it.
	ActionConfigureCCScopes = "configure-client-credentials-scopes"
)

// ErrForbidden is an owner operation ClientPrivileges refused.
var ErrForbidden = auth.NewError("oauthprovider.forbidden", http.StatusForbidden, "You may not do this with this client.")

// ErrOwnerClientsOff answers the six owner client operations (create-client,
// clients, client, update-client, rotate-secret, delete-client) while they are
// closed: neither OwnerClients nor ClientPrivileges was given. It is a 404
// with the same text as a switched-off operation, so a closed deployment
// looks like one that never served them; its code tells a developer which
// option opens them.
//
//ds:def id=errownerclientsoff-7mgfz63k owner=@khanakia stability=stable
var ErrOwnerClientsOff = auth.NewError("oauthprovider.owner_clients_off", http.StatusNotFound, "Not found.")

// OwnerClients opens the owner client operations to every signed-in user, for
// the clients that user (or ClientReference's reference) owns: create (with a
// fresh sign-in, within the per-owner cap), list, read, update, rotate the
// secret and delete. Without it, and without ClientPrivileges, they answer
// ErrOwnerClientsOff, because a client a person makes can carry any name and
// link, and an app that lists or names its clients would show it as its own.
// ClientPrivileges opens them too, with its function deciding each action.
//
//ds:def id=ownerclients-5xxegav7 owner=@khanakia stability=stable
func OwnerClients() Option {
	return func(p *Plugin) { p.ownerClients = true }
}

// ClientPrivilegesFunc decides whether the signed-in user may perform an
// action on a client (nil for create and list); false is ErrForbidden.
//
// For create, update, rotate and delete (Mutations) it runs inside the
// operation's transaction, so read and write the database through
// auth.Conn(ctx), or the library's Go API with this ctx, never through a
// *sql.DB of the app's own: that takes a second pool connection while this
// one is held, and enough concurrent requests doing it exhaust the pool and
// deadlock it (docs/concepts/transactions.md, "Hooks run inside the
// transaction").
type ClientPrivilegesFunc func(ctx context.Context, action string, c *auth.Call, client *Client) bool

// ClientPrivileges installs a ClientPrivilegesFunc over the owner
// operations (create, get, list, update, rotate, delete) and opens them,
// as OwnerClients does, with fn deciding each action; it reads through
// auth.Conn(ctx) (see ClientPrivilegesFunc).
func ClientPrivileges(fn ClientPrivilegesFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.ClientPrivileges", fn) {
			return
		}
		p.privileges = fn
	}
}

// ClientReference makes clients belong to a reference (an organization, a
// team) instead of the user: fn returns the signed-in user's current reference
// (such as the active organization), a created client takes it as ReferenceID
// with no owning user, and the owner operations see the clients of that
// reference. "" falls back to the user.
func ClientReference(fn func(ctx context.Context, c *auth.Call) string) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.ClientReference", fn) {
			return
		}
		p.clientReference = fn
	}
}

// ownerOpen is the gate every owner client operation passes first: open
// under OwnerClients or ClientPrivileges, ErrOwnerClientsOff otherwise.
func (p *Plugin) ownerOpen() error {
	if p.ownerClients || p.privileges != nil {
		return nil
	}
	return ErrOwnerClientsOff
}

// allowed asks ClientPrivileges, allowing everything without one.
func (p *Plugin) allowed(ctx context.Context, action string, c *auth.Call, client *Client) error {
	if p.privileges == nil || p.privileges(ctx, action, c, client) {
		return nil
	}
	return ErrForbidden
}

// allowCCScopes is the ActionConfigureCCScopes check: refused without a
// ClientPrivileges function.
func (p *Plugin) allowCCScopes(ctx context.Context, c *auth.Call, client *Client) error {
	if p.privileges == nil {
		return ErrForbidden
	}
	return p.allowed(ctx, ActionConfigureCCScopes, c, client)
}

// reference is the caller's client reference, or "".
func (p *Plugin) reference(ctx context.Context, c *auth.Call) string {
	if p.clientReference == nil {
		return ""
	}
	return p.clientReference(ctx, c)
}

// ownerFilter selects the caller's clients: by reference when one applies,
// by user otherwise. Both are pointers, so an empty id matches no client.
func (p *Plugin) ownerFilter(ctx context.Context, c *auth.Call) ClientFilter {
	if ref := p.reference(ctx, c); ref != "" {
		return ClientFilter{ReferenceID: &ref}
	}
	id := c.User.ID
	return ClientFilter{OwnerID: &id}
}

// owns reports whether a client is the caller's, compared in constant time.
func (p *Plugin) owns(ctx context.Context, c *auth.Call, r clientRow) bool {
	if ref := p.reference(ctx, c); ref != "" {
		return r.refID != nil && subtle.ConstantTimeCompare([]byte(*r.refID), []byte(ref)) == 1
	}
	return r.owner != nil && subtle.ConstantTimeCompare([]byte(*r.owner), []byte(c.User.ID)) == 1
}
