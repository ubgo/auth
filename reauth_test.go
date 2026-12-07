package auth

import (
	"context"
	"testing"
	"time"
)

// FreshAt is the last re-authentication when there is one, else the
// creation. A re-authentication is always recorded after the creation, so for
// an ordinary session that is the later of the two. A time before the
// creation is a freshness carried from another session (a hand-off,
// SessionOptions.FreshAt) and is kept: the new session must not be fresher
// than its source. A clock step that records one fails safe, asking for a
// re-authentication early.
func TestSession_FreshAtIsTheLastProof(t *testing.T) {
	created := time.Date(2026, 10, 12, 12, 0, 0, 0, time.UTC)
	later, earlier := created.Add(time.Hour), created.Add(-time.Hour)
	for name, tc := range map[string]struct {
		reauth *time.Time
		want   time.Time
	}{
		"never re-authenticated":          {nil, created},
		"re-authenticated later":          {&later, later},
		"carried from an earlier session": {&earlier, earlier},
	} {
		if got := (Session{CreatedAt: created, ReauthenticatedAt: tc.reauth}).FreshAt(); !got.Equal(tc.want) {
			t.Errorf("%s: FreshAt = %v, want %v", name, got, tc.want)
		}
	}
}

// UserRateKey counts per signed-in user and leaves a signed-out call
// uncounted, which is what its paired ByIP rule is for.
func TestUserRateKey_CountsTheSignedInUser(t *testing.T) {
	if k, err := UserRateKey(context.Background(), &Call{}); k != "" || err != nil {
		t.Fatalf("signed out = %q, %v; want uncounted", k, err)
	}
	if k, err := UserRateKey(context.Background(), &Call{User: &User{ID: "usr_1"}}); k != "usr_1" || err != nil {
		t.Fatalf("signed in = %q, %v", k, err)
	}
}
