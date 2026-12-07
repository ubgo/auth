package integration

import (
	"errors"
	"testing"

	"github.com/ubgo/auth/plugin/access"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/organization"
)

// has-permission refuses a connector other than AND or OR as a bad request
// (organization and admin), and an admin without organization:delete is
// never told it holds it through an unknown connector.
func TestHasPermission_UnknownConnectorRefused(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := r30Setup(t, e)
		req := organization.PermissionRequest{OrgID: w.o.ID, Connector: "XOR",
			Permissions: access.Permissions{organization.ResourceOrganization: {organization.ActionDelete}, organization.ResourceTeam: {organization.ActionCreate}}}
		ok, err := w.org.HasPermission(w.as(w.bob), req)
		if ok || !errors.Is(err, organization.ErrBadConnector) {
			t.Fatalf("organization has-permission with XOR: %v %v", ok, err)
		}
		if ok, err := w.org.Can(w.ownerCtx(), w.o.ID, w.bob.User.ID, req.Permissions.Request(), "XOR"); ok || err != nil {
			t.Fatalf("Can with XOR: %v %v", ok, err)
		}
		req.Connector = access.Or
		if ok, err := w.org.HasPermission(w.as(w.bob), req); !ok || err != nil {
			t.Fatalf("OR: %v %v", ok, err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw, ad := e.emailPlugin(), e.passwordPlugin(), admin.New()
		a := e.newAuth(t, nil, em, pw, ad)
		u := signUpVerified(t, e, a, pw, em)
		_, err := ad.HasPermission(request(a, u.Token), admin.PermissionRequest{Connector: "XOR", Permissions: admin.Permissions{admin.ResourceUser: {admin.ActionBan}}})
		if !errors.Is(err, admin.ErrBadConnector) {
			t.Fatalf("admin has-permission with XOR: %v", err)
		}
	})
}
