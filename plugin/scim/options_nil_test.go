package scim_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/scim"
)

// TestOptions_RefuseNil: every scim option that takes a func or an
// interface refuses nil with auth.ErrNilOption naming the option, and the
// plugin's OptionErr, which auth.New checks before anything else, reports
// it, instead of the first request that calls the nil value panicking.
// TestGuard_OptionsRefuseNil in the core module fails when an option that
// takes a func or an interface is missing from this table.
func TestOptions_RefuseNil(t *testing.T) {
	for name, opt := range map[string]scim.Option{
		"scim.ManagedConnections": scim.ManagedConnections(nil),
		"scim.ReconcileUser":      scim.ReconcileUser(nil),
		"scim.ResolveUser":        scim.ResolveUser(nil),
		"scim.TrustEmail":         scim.TrustEmail(nil),
		"scim.VerifyBearerToken":  scim.VerifyBearerToken(nil),
		"scim.WithGroupMapper":    scim.WithGroupMapper(nil),
	} {
		err := scim.New(opt).OptionErr()
		if !errors.Is(err, auth.ErrNilOption) || !strings.Contains(err.Error(), name+"(nil)") {
			t.Errorf("%s(nil): OptionErr = %v, want auth.ErrNilOption naming it", name, err)
		}
	}
}
