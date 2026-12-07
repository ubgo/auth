package oauthprovider

import "github.com/ubgo/sqlb"

// lockedRead makes sel a locking read where the engine needs one to see the
// latest committed row: FOR UPDATE on Postgres and MySQL, nothing on SQLite
// (auth.Auth.LockedRead, where the reasons are).
func (p *Plugin) lockedRead(sel *sqlb.AnySelect) *sqlb.AnySelect { return p.core.LockedRead(sel) }
