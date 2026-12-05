package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/organization"
)

// TestOrg_ConfirmDeleteWithName: under ConfirmDeleteWithName, delete is
// refused with organization.confirm_name (400) unless confirmName is the
// organization's name exactly, over HTTP and from Go; a refused delete
// removes nothing; a caller without the delete permission still gets the
// general refusal, so the name check reveals nothing to them; DeleteFor
// needs no name.
func TestOrg_ConfirmDeleteWithName(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := orgSetup(t, e, organization.ConfirmDeleteWithName())
		ctx := request(w.a, w.owner.Token)
		h := authhttp.Handler(w.a, authhttp.Prefix("/auth"))
		hdr := http.Header{"Cookie": {authhttp.CookieName + "=" + w.owner.Token.Reveal()}, "Origin": {testBaseURL}}
		post := func(hdr http.Header, body string) (int, string) {
			rec := c1Do(h, http.MethodPost, "/auth/organization/delete", "application/json", body, hdr)
			var b struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &b)
			return rec.Code, b.Error.Code
		}

		// No name, the wrong case, a trailing space, a leading space.
		for _, body := range []string{
			`{"orgId":"` + w.o.ID + `"}`,
			`{"orgId":"` + w.o.ID + `","confirmName":""}`,
			`{"orgId":"` + w.o.ID + `","confirmName":"acme"}`,
			`{"orgId":"` + w.o.ID + `","confirmName":"Acme "}`,
			`{"orgId":"` + w.o.ID + `","confirmName":" Acme"}`,
		} {
			if code, errCode := post(hdr, body); code != http.StatusBadRequest || errCode != organization.ErrConfirmName.Code {
				t.Fatalf("%s: %d %s", body, code, errCode)
			}
		}
		// From Go: Delete sends no name, DeleteConfirmed a wrong one.
		if err := w.org.Delete(ctx, w.o.ID); !errors.Is(err, organization.ErrConfirmName) {
			t.Fatalf("Delete with no name: %v", err)
		}
		if _, err := w.org.DeleteConfirmed(ctx, w.o.ID, "ACME"); !errors.Is(err, organization.ErrConfirmName) {
			t.Fatalf("DeleteConfirmed with the wrong case: %v", err)
		}
		if got := must[organization.Org](t)(w.org.GetFor(context.Background(), w.o.ID)); got.Name != "Acme" {
			t.Fatalf("a refused delete changed the organization: %+v", got)
		}

		// A member without organization:delete gets the general refusal,
		// with the right name or without one.
		bob := w.orgUser(t, e, "bob@example.com")
		w.orgJoin(t, bob, "bob@example.com", organization.RoleAdmin)
		bobHdr := http.Header{"Cookie": {authhttp.CookieName + "=" + bob.Token.Reveal()}, "Origin": {testBaseURL}}
		for _, body := range []string{`{"orgId":"` + w.o.ID + `"}`, `{"orgId":"` + w.o.ID + `","confirmName":"Acme"}`} {
			if code, errCode := post(bobHdr, body); code != http.StatusForbidden || errCode != organization.ErrForbidden.Code {
				t.Fatalf("admin %s: %d %s", body, code, errCode)
			}
		}

		// The exact name deletes it, over HTTP and from Go.
		if code, errCode := post(hdr, `{"orgId":"`+w.o.ID+`","confirmName":"Acme"}`); code != http.StatusOK {
			t.Fatalf("exact name: %d %s", code, errCode)
		}
		if _, err := w.org.GetFor(context.Background(), w.o.ID); err == nil {
			t.Fatal("the organization still exists after a confirmed delete")
		}
		other := must[organization.Org](t)(w.org.Create(ctx, organization.CreateRequest{Name: "Widgets Co", Slug: "widgets"}))
		if res, err := w.org.DeleteConfirmed(ctx, other.ID, "Widgets Co"); err != nil || !res.OK {
			t.Fatalf("DeleteConfirmed with the exact name: %+v %v", res, err)
		}

		// DeleteFor, the operator's delete with no caller, needs no name.
		third := must[organization.Org](t)(w.org.Create(ctx, organization.CreateRequest{Name: "Gadgets", Slug: "gadgets"}))
		if err := w.org.DeleteFor(context.Background(), third.ID); err != nil {
			t.Fatalf("DeleteFor under ConfirmDeleteWithName: %v", err)
		}
	})
}

// TestOrg_DeleteNeedsNoNameByDefault: without the option, delete reads no
// confirmName and deletes as before, over HTTP and from Go.
func TestOrg_DeleteNeedsNoNameByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := orgSetup(t, e)
		ctx := request(w.a, w.owner.Token)
		h := authhttp.Handler(w.a, authhttp.Prefix("/auth"))
		hdr := http.Header{"Cookie": {authhttp.CookieName + "=" + w.owner.Token.Reveal()}, "Origin": {testBaseURL}}
		if rec := c1Do(h, http.MethodPost, "/auth/organization/delete", "application/json", `{"orgId":"`+w.o.ID+`"}`, hdr); rec.Code != http.StatusOK {
			t.Fatalf("delete with no name, option off: %d %s", rec.Code, rec.Body.String())
		}
		other := must[organization.Org](t)(w.org.Create(ctx, organization.CreateRequest{Name: "Widgets Co", Slug: "widgets"}))
		if err := w.org.Delete(ctx, other.ID); err != nil {
			t.Fatalf("Delete, option off: %v", err)
		}
	})
}
