package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/oauthprovider"
)

// ownerRoute is one owner client operation as an HTTP request.
type ownerRoute struct {
	method, path string
	body         func(clientID string) any
}

// ownerRoutes are the six owner client operations, each built against one
// client id.
var ownerRoutes = map[auth.EndpointID]ownerRoute{
	oauthprovider.EndpointCreateClient: {http.MethodPost, "/create-client", func(string) any {
		return map[string]any{"client_name": "Widgets", "redirect_uris": []string{opRedirect}}
	}},
	oauthprovider.EndpointListClients: {http.MethodGet, "/clients", nil},
	oauthprovider.EndpointGetClient:   {http.MethodGet, "/client?client_id=", nil},
	oauthprovider.EndpointUpdateClient: {http.MethodPost, "/update-client", func(id string) any {
		return map[string]any{"client_id": id, "metadata": map[string]any{"client_name": "Widgets 2", "redirect_uris": []string{opRedirect}}}
	}},
	oauthprovider.EndpointRotateSecret: {http.MethodPost, "/rotate-secret", func(id string) any { return map[string]any{"client_id": id} }},
	oauthprovider.EndpointDeleteClient: {http.MethodPost, "/delete-client", func(id string) any { return map[string]any{"client_id": id} }},
}

// ownerRouteCodes sends each owner route as the signed-in user over HTTP,
// against a client that user owns, and returns each status with the error
// code of a refusal.
func ownerRouteCodes(t *testing.T, o opEnv, clientID string) map[auth.EndpointID][2]string {
	t.Helper()
	h := authhttp.Handler(o.a, authhttp.Prefix("/auth"))
	out := map[auth.EndpointID][2]string{}
	// Delete last, so the other routes still find the client.
	for _, id := range []auth.EndpointID{oauthprovider.EndpointCreateClient, oauthprovider.EndpointListClients, oauthprovider.EndpointGetClient,
		oauthprovider.EndpointUpdateClient, oauthprovider.EndpointRotateSecret, oauthprovider.EndpointDeleteClient} {
		rt := ownerRoutes[id]
		path := "/auth/" + oauthprovider.PluginName + rt.path
		var body string
		if strings.HasSuffix(path, "=") {
			path += url.QueryEscape(clientID)
		}
		if rt.body != nil {
			body = string(must[[]byte](t)(json.Marshal(rt.body(clientID))))
		}
		r := httptest.NewRequest(rt.method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", testBaseURL)
		r.Header.Set("Authorization", "Bearer "+o.token.Reveal())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var e struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &e)
		out[id] = [2]string{http.StatusText(rec.Code), e.Error.Code}
	}
	return out
}

// TestOAuthProvider_OwnerClientsClosedByDefault: with neither OwnerClients
// nor ClientPrivileges, every owner client operation answers 404
// oauthprovider.owner_clients_off to a signed-in user, over HTTP and from Go,
// and nothing is created, changed or deleted; with either option each works.
func TestOAuthProvider_OwnerClientsClosedByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		o := newOPEnv(t, e)
		// A client the user owns, made by the operator, so the closed
		// routes have something to find.
		mine := o.client(t, oauthprovider.ClientSpec{OwnerID: o.user.ID})
		for id, got := range ownerRouteCodes(t, o, mine.ClientID) {
			if got != [2]string{http.StatusText(http.StatusNotFound), "oauthprovider.owner_clients_off"} {
				t.Errorf("closed by default: %s answers %v", id, got)
			}
		}
		ctx := request(o.a, o.token)
		meta := oauthprovider.ClientMetadata{Name: "Widgets", RedirectURIs: []string{opRedirect}}
		for name, call := range map[string]func() error{
			"CreateOwnedClient": func() error { _, err := o.op.CreateOwnedClient(ctx, meta); return err },
			"Clients":           func() error { _, err := o.op.Clients(ctx); return err },
			"OwnedClient":       func() error { _, err := o.op.OwnedClient(ctx, mine.ClientID); return err },
			"UpdateOwnedClient": func() error {
				_, err := o.op.UpdateOwnedClient(ctx, oauthprovider.UpdateClientRequest{ClientID: mine.ClientID, Metadata: meta})
				return err
			},
			"RotateSecret":      func() error { _, err := o.op.RotateSecret(ctx, mine.ClientID); return err },
			"DeleteOwnedClient": func() error { return o.op.DeleteOwnedClient(ctx, mine.ClientID) },
		} {
			if err := call(); !errors.Is(err, oauthprovider.ErrOwnerClientsOff) {
				t.Errorf("closed by default: %s = %v", name, err)
			}
		}
		all := must[[]oauthprovider.Client](t)(o.op.AllClients(context.Background()))
		if len(all) != 1 || all[0].ClientID != mine.ClientID || all[0].Name != "Client" {
			t.Fatalf("a closed route changed the clients: %+v", all)
		}
		// The operator's own methods and the consent page's read stay open.
		if _, err := o.op.PublicClientInfo(ctx, mine.ClientID); err != nil {
			t.Fatalf("public client info: %v", err)
		}
	})
	for name, opt := range map[string]oauthprovider.Option{
		"OwnerClients": oauthprovider.OwnerClients(),
		"ClientPrivileges": oauthprovider.ClientPrivileges(func(context.Context, string, *auth.Call, *oauthprovider.Client) bool {
			return true
		}),
	} {
		t.Run(name, func(t *testing.T) {
			eachEngine(t, func(t *testing.T, e *env) {
				o := newOPEnv(t, e, opt)
				mine := o.client(t, oauthprovider.ClientSpec{OwnerID: o.user.ID})
				for id, got := range ownerRouteCodes(t, o, mine.ClientID) {
					if got[0] != http.StatusText(http.StatusOK) {
						t.Errorf("%s: %s answers %v", name, id, got)
					}
				}
				// Create made one, delete removed the operator's: one left,
				// the user's own.
				left := must[[]oauthprovider.Client](t)(o.op.AllClients(context.Background()))
				if len(left) != 1 || left[0].Name != "Widgets" || left[0].OwnerID != o.user.ID {
					t.Fatalf("%s: clients after the routes = %+v", name, left)
				}
			})
		})
	}
}
