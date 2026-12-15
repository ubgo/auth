package integration

import (
	"context"
	"fmt"
	"testing"

	"github.com/ubgo/auth"
)

// TestUsers_ManyAtOnce: Auth.Users reads every user a list names, keyed by
// id, past one statement's share of ids (UsersReadAtOnce); unknown, empty
// and repeated ids are ignored; each user reads as Auth.User reads it; no
// id reads nothing.
func TestUsers_ManyAtOnce(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
		ctx := context.Background()
		n := auth.UsersReadAtOnce + 3
		ids := make([]string, 0, n)
		for i := range n {
			u := must[auth.User](t)(a.CreateUser(ctx, auth.NewUser{Name: fmt.Sprintf("Widget user %d", i)}))
			ids = append(ids, u.ID)
		}
		got := must[map[string]auth.User](t)(a.Users(ctx, append(ids, "", "usr_nobody", ids[0], ids[n-1])...))
		if len(got) != n {
			t.Fatalf("Users read %d of %d users", len(got), n)
		}
		for _, id := range []string{ids[0], ids[auth.UsersReadAtOnce], ids[n-1]} {
			one := must[auth.User](t)(a.User(ctx, id))
			if got[id] != one {
				t.Errorf("%s: Users %+v, User %+v", id, got[id], one)
			}
		}
		if none := must[map[string]auth.User](t)(a.Users(ctx)); len(none) != 0 {
			t.Errorf("no ids: %v", none)
		}
	})
}
