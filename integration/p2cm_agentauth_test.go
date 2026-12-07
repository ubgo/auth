package integration

import (
	"testing"
	"time"

	"github.com/ubgo/auth/plugin/agentauth"
)

// A host sends a CIBA request only to its own owner (or the user its
// agent already acts for): alice's host addressing bob by his address
// reaches no inbox, answers exactly like an unknown address, and bob
// cannot approve anything for alice's agent. CIBAToAnyUser restores the
// old reach, and bob's inbox then shows the request comes from a host
// that is not his.
func TestAgentAuth_CIBAOnlyToTheHostOwner(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newAAEnv(t, e)
		bob := x.signUp(t, aaBob)
		hk, h := x.host(t)
		_, reg := x.register(t, hk, h.HostID, agentauth.RegisterRequest{Capabilities: caps(aaTransfer), ForceApproval: true})
		ciba := func(hint string) (agentauth.CIBAAuthorizeResult, error) {
			return x.ag.CIBAAuthorize(anon(x.a), agentauth.CIBAAuthorizeRequest{Bearer: x.hostTok(t, hk, h.HostID), LoginHint: hint, AgentID: reg.AgentID,
				Capabilities: []string{aaTransfer}, BindingMessage: "Sign in to Acme Helper"})
		}
		toBob, err := ciba(aaBob)
		if err != nil || toBob.AuthReqID == "" {
			t.Fatalf("ciba to bob: %+v %v", toBob, err)
		}
		toNobody, err := ciba("nobody@example.com")
		if err != nil || toNobody.ExpiresIn != toBob.ExpiresIn || toNobody.Interval != toBob.Interval {
			t.Fatalf("an unknown address must answer like bob's: %+v %+v %v", toNobody, toBob, err)
		}
		inbox, err := x.ag.PendingApprovalsFor(request(x.a, bob.Token))
		if err != nil || len(inbox.Requests) != 0 {
			t.Fatalf("bob's inbox must stay empty: %+v %v", inbox, err)
		}
		_, err = x.ag.ApproveCapability(request(x.a, bob.Token), agentauth.ApproveRequest{ApprovalID: toBob.AuthReqID, Action: agentauth.ActionApprove})
		if err == nil {
			t.Fatal("bob approved a request alice's host addressed to him")
		}
		// The host's owner still gets her own request, marked as from her host.
		if _, err := ciba(alice); err != nil {
			t.Fatal(err)
		}
		mine, err := x.ag.PendingApprovalsFor(request(x.a, x.alice.Token))
		if err != nil || len(mine.Requests) == 0 || mine.Requests[0].HostID != h.HostID || !mine.Requests[0].FromOwnHost {
			t.Fatalf("alice's inbox: %+v %v", mine, err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		x := newAAEnv(t, e, agentauth.CIBAToAnyUser())
		bob := x.signUp(t, aaBob)
		hk, h := x.host(t)
		_, reg := x.register(t, hk, h.HostID, agentauth.RegisterRequest{Capabilities: caps(aaRead), ForceApproval: true})
		if _, err := x.ag.CIBAAuthorize(anon(x.a), agentauth.CIBAAuthorizeRequest{Bearer: x.hostTok(t, hk, h.HostID), LoginHint: aaBob, AgentID: reg.AgentID,
			Capabilities: []string{aaRead}}); err != nil {
			t.Fatal(err)
		}
		inbox, err := x.ag.PendingApprovalsFor(request(x.a, bob.Token))
		if err != nil || len(inbox.Requests) != 1 || inbox.Requests[0].HostID != h.HostID || inbox.Requests[0].FromOwnHost ||
			inbox.Requests[0].HostName == nil || *inbox.Requests[0].HostName != "Laptop" {
			t.Fatalf("CIBAToAnyUser: bob's inbox must show alice's host as not his: %+v %v", inbox, err)
		}
	})
}

// A host's budget grants capabilities only to agents that act for the
// host's owner: an agent bob approved through a device code (or, with
// CIBAToAnyUser, a CIBA request) acts for bob, and a capability bob never
// saw on his approval page is not granted from alice's budget at
// execution, at request-capability or at reactivation.
func TestAgentAuth_BudgetOnlyForTheHostOwnersAgents(t *testing.T) {
	for _, via := range []string{agentauth.MethodDeviceAuthorization, agentauth.MethodCIBA} {
		t.Run(via, func(t *testing.T) {
			eachEngine(t, func(t *testing.T, e *env) {
				x := newAAEnv(t, e, agentauth.CIBAToAnyUser(), agentauth.AgentSessionTTL(time.Hour))
				bob := x.signUp(t, aaBob)
				hk, h := x.host(t, aaTransfer)
				ak, reg := x.register(t, hk, h.HostID, agentauth.RegisterRequest{Capabilities: caps(aaRead), ForceApproval: true})
				approve := agentauth.ApproveRequest{AgentID: reg.AgentID, Action: agentauth.ActionApprove}
				if via == agentauth.MethodCIBA {
					res, err := x.ag.CIBAAuthorize(anon(x.a), agentauth.CIBAAuthorizeRequest{Bearer: x.hostTok(t, hk, h.HostID), LoginHint: aaBob, AgentID: reg.AgentID,
						Capabilities: []string{aaRead}})
					if err != nil {
						t.Fatal(err)
					}
					approve = agentauth.ApproveRequest{ApprovalID: res.AuthReqID, Action: agentauth.ActionApprove}
				} else {
					if reg.Approval == nil || reg.Approval.UserCode == "" {
						t.Fatalf("no device code: %+v", reg)
					}
					approve.UserCode = reg.Approval.UserCode
				}
				if _, err := x.ag.ApproveCapability(request(x.a, bob.Token), approve); err != nil {
					t.Fatalf("bob approves %s: %v", aaRead, err)
				}
				if _, err := x.ag.Execute(anon(x.a), agentauth.ExecuteRequest{Bearer: x.agentTok(t, ak, reg.AgentID), Capability: aaRead}); err != nil {
					t.Fatalf("what bob approved: %v", err)
				}
				if last := x.executed[len(x.executed)-1]; last.Session.UserID == nil || *last.Session.UserID != bob.User.ID {
					t.Fatalf("the agent acts for bob: %+v", last.Session)
				}
				_, err := x.ag.Execute(anon(x.a), agentauth.ExecuteRequest{Bearer: x.agentTok(t, ak, reg.AgentID), Capability: aaTransfer})
				aaWant(t, "alice's budget for bob's agent", err, agentauth.ErrCapabilityNotGranted)
				req, err := x.ag.RequestCapability(anon(x.a), agentauth.RequestCapabilityRequest{Bearer: x.agentTok(t, ak, reg.AgentID), Capabilities: caps(aaTransfer)})
				if err != nil {
					t.Fatal(err)
				}
				for _, g := range req.Grants {
					if g.Capability == aaTransfer && g.Status == agentauth.GrantActive {
						t.Fatalf("request-capability granted %s from alice's budget: %+v", aaTransfer, req)
					}
				}
				if req.Approval == nil {
					t.Fatalf("request-capability must ask bob: %+v", req)
				}
				_, err = x.ag.Execute(anon(x.a), agentauth.ExecuteRequest{Bearer: x.agentTok(t, ak, reg.AgentID), Capability: aaTransfer})
				aaWant(t, "after request-capability", err, agentauth.ErrCapabilityNotGranted)
				// Reactivation does not grant alice's budget to bob's agent.
				e.clock.Advance(61 * time.Minute)
				back, err := x.ag.Reactivate(anon(x.a), agentauth.ReactivateRequest{Bearer: x.hostTok(t, hk, h.HostID), AgentID: reg.AgentID})
				if err != nil {
					t.Fatal(err)
				}
				for _, g := range back.Grants {
					if g.Status == agentauth.GrantActive {
						t.Fatalf("reactivation granted %s from alice's budget to bob's agent", g.Capability)
					}
				}
			})
		})
	}
	// The host owner's own agents still take the budget at once.
	eachEngine(t, func(t *testing.T, e *env) {
		x := newAAEnv(t, e)
		hk, h := x.host(t, aaRead, aaTransfer)
		ak, reg := x.register(t, hk, h.HostID, agentauth.RegisterRequest{Capabilities: caps(aaRead)})
		if reg.Status != agentauth.AgentActive {
			t.Fatalf("read_data is inside the budget: %+v", reg)
		}
		// transfer_money was not asked for at registration: execution
		// grants it from the budget.
		if _, err := x.ag.Execute(anon(x.a), agentauth.ExecuteRequest{Bearer: x.agentTok(t, ak, reg.AgentID), Capability: aaTransfer}); err != nil {
			t.Fatalf("the owner's agent and the owner's budget: %v", err)
		}
	})
}

// A host that exists without an owner is linked by create-host only with
// proof of its key: its public key alone is refused like a host another
// user owns, so a signed-in user cannot take a dynamically registered
// host and receive the agents its runtime registers next.
func TestAgentAuth_CreateHostNeedsProofForAnUnownedHost(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newAAEnv(t, e, agentauth.AllowDynamicHostRegistration())
		victim := aaNewKey(t)
		_, first := x.register(t, victim, "", agentauth.RegisterRequest{Capabilities: caps(aaRead)})
		_, err := x.ag.CreateHost(request(x.a, x.alice.Token), agentauth.CreateHostRequest{PublicKey: victim.pub, DefaultCapabilities: []string{aaRead, aaTransfer}})
		aaWant(t, "public key alone", err, agentauth.ErrHostAlreadyLinked)
		_, err = x.ag.CreateHost(request(x.a, x.alice.Token), agentauth.CreateHostRequest{PublicKey: victim.pub, HostJWT: x.hostTok(t, aaNewKey(t), first.HostID).Token})
		aaWant(t, "a JWT another key signed", err, agentauth.ErrHostAlreadyLinked)
		ak, second := x.register(t, victim, "", agentauth.RegisterRequest{})
		if second.Status != agentauth.AgentPending {
			t.Fatalf("the victim's next agent must still wait for its user: %+v", second)
		}
		_, err = x.ag.Execute(anon(x.a), agentauth.ExecuteRequest{Bearer: x.agentTok(t, ak, second.AgentID), Capability: aaRead})
		if err == nil {
			t.Fatal("the victim's pending agent executed")
		}
		// The key's holder links it with a host JWT.
		res, err := x.ag.CreateHost(request(x.a, x.alice.Token), agentauth.CreateHostRequest{PublicKey: victim.pub, HostJWT: x.hostTok(t, victim, first.HostID).Token})
		if err != nil || res.HostID != first.HostID || !res.Reactivated {
			t.Fatalf("with proof: %+v %v", res, err)
		}
	})
}
