package organization_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/organization"
)

// TestOptions_RefuseNil: every organization option that takes a func or an
// interface refuses nil with auth.ErrNilOption naming the option, and the
// plugin's OptionErr, which auth.New checks before anything else, reports
// it, instead of the first request that calls the nil value panicking.
// TestGuard_OptionsRefuseNil in the core module fails when an option that
// takes a func or an interface is missing from this table.
func TestOptions_RefuseNil(t *testing.T) {
	for name, opt := range map[string]organization.Option{
		"organization.CheckAddresses": organization.CheckAddresses(nil),
		"organization.CreateGate":     organization.CreateGate(nil),
		"organization.InviteLink":     organization.InviteLink(nil),
		"organization.KeepUsers":      organization.KeepUsers(nil),
		"organization.InviteMessage":  organization.InviteMessage(nil),
		"organization.SlugRule":       organization.SlugRule(nil),
		"organization.WithAuthorizer": organization.WithAuthorizer(nil),
		"organization.WithHooksFrom":  organization.WithHooksFrom(nil),
	} {
		err := organization.New(opt).OptionErr()
		if !errors.Is(err, auth.ErrNilOption) || !strings.Contains(err.Error(), name+"(nil)") {
			t.Errorf("%s(nil): OptionErr = %v, want auth.ErrNilOption naming it", name, err)
		}
	}
}
