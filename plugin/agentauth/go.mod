// Module agentauth lets AI agents authenticate to the app with their own
// keys and act under capabilities a user granted: the Agent Auth Protocol.
// A separate module because serving agents
// is opt-in and most apps never need it.
module github.com/ubgo/auth/plugin/agentauth

go 1.24.0

require (
	github.com/ubgo/auth v0.1.25
	github.com/ubgo/sqlb v0.1.11
)

require github.com/ubgo/sqlb/contrib/migrate v0.1.25 // indirect
