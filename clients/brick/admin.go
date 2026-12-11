package authbrick

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/admin"
)

// The admin functions call the admin plugin as the signed-in admin: every
// one runs the plugin's operation, which checks the caller's permission
// (and a fresh sign-in for a change) on each call, whatever a page shows or
// posts. A user id a page posts only names whom the admin acts on.

// scratchAdminNotice is the success line of an admin action, for the
// response that took it.
const scratchAdminNotice = "admin.notice"

// The query keys AdminUsersTable reads: a plain GET form writes them, so
// search, filters, sort and paging work without JavaScript and a page can
// be bookmarked.
const (
	queryUsersSearch = "q"
	queryUsersField  = "field"
	queryUsersRole   = "role"
	queryUsersStatus = "status"
	queryUsersSort   = "sort"
	queryUsersPage   = "page"
	queryUserID      = "id"
)

// adminSorts is the closed set of sort keys the table offers.
var adminSorts = []admin.UserSort{admin.UserSortNewest, admin.UserSortOldest, admin.UserSortNameAsc, admin.UserSortNameDesc}

// flagOf maps a filter value to the request's flag: "yes" and "no", any
// other value no filter.
func flagOf(v string) admin.Flag {
	switch v {
	case "yes":
		return admin.FlagTrue
	case "no":
		return admin.FlagFalse
	}
	return ""
}

// fnAdminUsers is one page of users for AdminUsersTable, from the page's
// query: {users: [{id, name, email, initials, admin, banned, you, roles,
// createdSeconds, lastActiveSeconds, href}], total, page, pages, from, to,
// query: {q, field, role, status, sort}, limit, pageHref (the
// pager's link, %d the page), filtered}. A
// search goes through the plugin's search-users (its own rate rule), the
// rest through users. size is the page size (0: the plugin's default).
func (c *Client) fnAdminUsers(ctx context.Context, _ []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	q := query(ctx)
	search := strings.TrimSpace(q.Get(queryUsersSearch))
	field := admin.SearchField(q.Get(queryUsersField))
	if field != admin.SearchName {
		field = admin.SearchEmail
	}
	sort := admin.UserSort(q.Get(queryUsersSort))
	known := false
	for _, s := range adminSorts {
		known = known || s == sort
	}
	if !known {
		sort = admin.UserSortNewest
	}
	page, _ := strconv.Atoi(q.Get(queryUsersPage))
	page = max(page, 1)
	size, _ := kw["size"].(int64)
	role, status := q.Get(queryUsersRole), q.Get(queryUsersStatus)
	var (
		res admin.UsersResult
		err error
	)
	if search != "" {
		res, err = c.adm.SearchUsers(ctx, admin.SearchUsersRequest{Value: search, Field: field, Page: page, Limit: int(size), Sort: sort, Admin: flagOf(role), Banned: flagOf(status)})
	} else {
		res, err = c.adm.Users(ctx, admin.UsersRequest{Page: page, Limit: int(size), Sort: sort, Admin: flagOf(role), Banned: flagOf(status)})
	}
	if err != nil {
		return c.fail(ctx, err), nil
	}
	me := c.me(ctx)
	rows := make([]any, 0, len(res.Users))
	for _, u := range res.Users {
		roles := make([]any, 0, len(u.Roles))
		for _, r := range u.Roles {
			roles = append(roles, r)
		}
		rows = append(rows, map[string]any{
			"id": u.ID, "name": u.Name, "email": u.Email, "initials": initials(cmpOr(u.Name, u.Email)), "admin": u.Admin, "banned": u.Banned,
			"you": u.ID == me, "roles": roles, "createdSeconds": c.seconds(&u.CreatedAt), "lastActiveSeconds": c.seconds(u.LastActiveAt),
			"href": c.paths.AdminUser + "?" + queryUserID + "=" + url.QueryEscape(u.ID),
		})
	}
	limit := max(res.Limit, 1)
	pages := max(int((res.Total+int64(limit)-1)/int64(limit)), 1)
	from, to := 0, 0
	if len(res.Users) > 0 {
		from = res.Offset + 1
		to = res.Offset + len(res.Users)
	}
	keep := url.Values{}
	for k, v := range map[string]string{queryUsersSearch: search, queryUsersField: string(field), queryUsersRole: role, queryUsersStatus: status, queryUsersSort: string(sort)} {
		if v != "" && !(k == queryUsersField && search == "") && !(k == queryUsersSort && sort == admin.UserSortNewest) {
			keep.Set(k, v)
		}
	}
	// The pager's links keep the search, the filters and the sort; %d is
	// the page.
	pageHref := c.paths.AdminUsers + "?"
	if len(keep) > 0 {
		pageHref += strings.ReplaceAll(keep.Encode(), "%", "%%") + "&"
	}
	pageHref += queryUsersPage + "=%d"
	return ok(map[string]any{
		"users": rows, "total": res.Total, "page": int64(res.Page), "pages": int64(pages), "from": int64(from), "to": int64(to),
		"query": map[string]any{"q": search, "field": string(field), "role": role, "status": status, "sort": string(sort)},
		"limit": int64(limit), "pageHref": pageHref,
		"filtered": search != "" || role != "" || status != "",
	}), nil
}

// me is the signed-in user's id, or "": it reads the session through the
// core (which resolves it for this request) before CurrentSession.
func (c *Client) me(ctx context.Context) string {
	if _, err := c.a.Session(ctx); err != nil {
		return ""
	}
	if s, signedIn := auth.CurrentSession(ctx); signedIn {
		return s.UserID
	}
	return ""
}

// adminCaps are the capabilities AdminUserDetail and AdminUsersTable ask
// for, each one permission of the plugin's vocabulary.
var adminCaps = map[string][2]string{
	"list":             {admin.ResourceUser, admin.ActionList},
	"get":              {admin.ResourceUser, admin.ActionGet},
	"ban":              {admin.ResourceUser, admin.ActionBan},
	"setRole":          {admin.ResourceUser, admin.ActionSetRole},
	"setPassword":      {admin.ResourceUser, admin.ActionSetPassword},
	"impersonate":      {admin.ResourceUser, admin.ActionImpersonate},
	"delete":           {admin.ResourceUser, admin.ActionDelete},
	"sessions":         {admin.ResourceSession, admin.ActionList},
	"revoke":           {admin.ResourceSession, admin.ActionRevoke},
	"twoFactor":        {admin.ResourceTwoFactor, admin.ActionGet},
	"twoFactorDisable": {admin.ResourceTwoFactor, admin.ActionDisable},
	"twoFactorEnable":  {admin.ResourceTwoFactor, admin.ActionEnable},
	"twoFactorReset":   {admin.ResourceTwoFactor, admin.ActionReset},
}

// fnAdminCan is what the signed-in user may do as an admin, one boolean
// per capability ({list, get, ban, …}), decided by the plugin's
// authorizer for the user's roles (RolesOf, CheckRolePermission: the
// plugin's way for a UI to show or hide a button by role; has-permission
// is a mutation, which a page render cannot call). The plugin checks
// every call again, so this only decides what is shown. Signed out or
// without the plugin: every one false.
func (c *Client) fnAdminCan(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	out := make(map[string]any, len(adminCaps))
	for k := range adminCaps {
		out[k] = false
	}
	if c.adm == nil {
		return out, nil
	}
	me := c.me(ctx)
	if me == "" {
		return out, nil
	}
	roles, err := c.adm.RolesOf(ctx, me)
	if err != nil || len(roles) == 0 {
		return out, nil
	}
	role := strings.Join(roles, ",")
	for k, p := range adminCaps {
		out[k] = c.adm.CheckRolePermission(ctx, role, admin.Permissions{p[0]: {p[1]}})
	}
	return out, nil
}

// fnAdminUser is one user for AdminUserDetail: the id from the call (the
// component's id prop) or the page's ?id=. {user: {id, name, email,
// initials, admin, banned, you, roles, role, createdSeconds,
// lastActiveSeconds}, banReason, identities: [{kind, value, verified,
// primary}], sessionCount, sessions: [...] (with sessions:list), twoFactor:
// {enrolled, enabled, method} (with two-factor:get)}.
func (c *Client) fnAdminUser(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	id := str(args, kw, "id")
	if id == "" {
		id = query(ctx).Get(queryUserID)
	}
	d, err := c.adm.User(ctx, id)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	me := c.me(ctx)
	roles := make([]any, 0, len(d.User.Roles))
	for _, r := range d.User.Roles {
		roles = append(roles, r)
	}
	user := map[string]any{
		"id": d.User.ID, "name": d.User.Name, "email": d.User.Email, "initials": initials(cmpOr(d.User.Name, d.User.Email)),
		"admin": d.User.Admin, "banned": d.User.Banned, "you": d.User.ID == me, "roles": roles, "role": strings.Join(d.User.Roles, ","),
		"createdSeconds": c.seconds(&d.User.CreatedAt), "lastActiveSeconds": c.seconds(d.User.LastActiveAt),
	}
	ids := make([]any, 0, len(d.Identities))
	for _, i := range d.Identities {
		ids = append(ids, map[string]any{"kind": string(i.Kind), "value": i.Value, "verified": i.Verified, "primary": i.Primary})
	}
	out := map[string]any{"user": user, "banReason": d.BanReason, "identities": ids, "sessionCount": int64(d.Sessions), "sessions": nil, "twoFactor": nil}
	if list, err := c.adm.Sessions(ctx, d.User.ID); err == nil {
		rows := make([]any, 0, len(list))
		now := c.a.Now()
		for _, s := range list {
			browser, os := describeAgent(s.UserAgent)
			rows = append(rows, map[string]any{
				"id": s.ID, "device": os, "browser": browser, "os": os, "ip": s.IP, "location": "",
				"lastSeconds": int64(s.LastSeenAt.Sub(now) / time.Second), "current": false, "impersonated": s.Impersonated, "icon": "monitor",
			})
		}
		out["sessions"] = rows
	}
	if tf, err := c.adm.TwoFactor(ctx, d.User.ID); err == nil {
		out["twoFactor"] = map[string]any{"enrolled": tf.Enrolled, "enabled": tf.Enabled, "method": tf.Method}
	}
	return ok(out), nil
}

// adminDone is a finished admin action: its success line for the same
// response (admin_notice()), from the fixed text keys.
func (c *Client) adminDone(ctx context.Context, key string) map[string]any {
	scratchOf(ctx).set(scratchAdminNotice, c.text(ctx, "authbrick.adminUser."+key))
	return ok(nil)
}

// fnAdminNotice is the success line of the admin action this response
// took, or "".
func (c *Client) fnAdminNotice(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if s, isString := scratchOf(ctx).get(scratchAdminNotice).(string); isString {
		return s, nil
	}
	return "", nil
}

// fnAdminBan bans a user, with a reason (shown to them) and hours (empty
// or 0: until unbanned, or the plugin's DefaultBanDuration). It runs the
// ban operation through the pipeline (the typed Ban takes no duration).
func (c *Client) fnAdminBan(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	hours, _ := strconv.Atoi(strings.TrimSpace(str(nil, kw, "hours")))
	in := admin.BanRequest{UserID: str(args, kw, "id"), Reason: strings.TrimSpace(str(nil, kw, "reason")), Minutes: max(hours, 0) * 60}
	if _, _, err := c.invoke(ctx, admin.EndpointBan, in); err != nil {
		return c.fail(ctx, err), nil
	}
	return c.adminDone(ctx, "bannedDone"), nil
}

func (c *Client) fnAdminUnban(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	if err := c.adm.Unban(ctx, str(args, kw, "id")); err != nil {
		return c.fail(ctx, err), nil
	}
	return c.adminDone(ctx, "unbannedDone"), nil
}

// fnAdminSetRole replaces a user's roles with role (one name, or several
// comma-joined).
func (c *Client) fnAdminSetRole(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	var roles admin.Roles
	for _, r := range strings.Split(str(nil, kw, "role"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			roles = append(roles, r)
		}
	}
	if err := c.adm.SetRole(ctx, admin.SetRoleRequest{UserID: str(args, kw, "id"), Role: roles}); err != nil {
		return c.fail(ctx, err), nil
	}
	return c.adminDone(ctx, "roleDone"), nil
}

func (c *Client) fnAdminRevokeSession(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	if err := c.adm.RevokeSession(ctx, str(args, kw, "id"), str(nil, kw, "session")); err != nil {
		return c.fail(ctx, err), nil
	}
	return c.adminDone(ctx, "revokedDone"), nil
}

func (c *Client) fnAdminRevokeSessions(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	if err := c.adm.RevokeSessions(ctx, str(args, kw, "id")); err != nil {
		return c.fail(ctx, err), nil
	}
	return c.adminDone(ctx, "revokedAllDone"), nil
}

// fnAdminTwoFactor pauses ("pause"), switches back on ("resume") or
// resets ("reset") a user's second factor.
func (c *Client) fnAdminTwoFactor(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	id := str(args, kw, "id")
	var (
		err  error
		done string
	)
	switch str(nil, kw, "do") {
	case "pause":
		err, done = c.adm.DisableTwoFactor(ctx, id), "pausedDone"
	case "resume":
		err, done = c.adm.EnableTwoFactor(ctx, id), "resumedDone"
	case "reset":
		err, done = c.adm.ResetTwoFactor(ctx, id), "resetDone"
	default:
		err = auth.ErrBadRequest
	}
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return c.adminDone(ctx, done), nil
}

// fnAdminSetPassword sets a user's password (they are signed out
// everywhere). The password is a plain form field, passed on and dropped.
func (c *Client) fnAdminSetPassword(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	if err := c.adm.SetUserPassword(ctx, str(args, kw, "id"), auth.Token(str(nil, kw, "password"))); err != nil {
		return c.fail(ctx, err), nil
	}
	return c.adminDone(ctx, "passwordDone"), nil
}

// fnAdminRemove deletes a user and goes back to the users list.
func (c *Client) fnAdminRemove(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	if err := c.adm.RemoveUser(ctx, str(args, kw, "id")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"next": c.paths.AdminUsers}), redirect(ctx, c.paths.AdminUsers)
}

// fnAdminImpersonate starts acting as a user: the session cookie becomes
// theirs (an effect) and the page goes to AfterSignIn. The admin's own
// session waits in the flow cookie for stop_impersonating.
func (c *Client) fnAdminImpersonate(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	if _, err := c.adm.Impersonate(ctx, admin.ImpersonateRequest{UserID: str(args, kw, "id")}); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"next": c.opts.AfterSignIn}), redirect(ctx, c.opts.AfterSignIn)
}

// fnImpersonation is {active, name} for ImpersonationBanner: active when
// the current session is one an admin opened as this user.
func (c *Client) fnImpersonation(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	res, err := c.a.Session(ctx)
	if err != nil {
		return map[string]any{"active": false}, nil
	}
	if s, signedIn := auth.CurrentSession(ctx); !signedIn || s.ImpersonatedBy == nil {
		return map[string]any{"active": false}, nil
	}
	return map[string]any{"active": true, "name": res.User.Name}, nil
}

// fnStopImpersonating ends the impersonation: back to the admin's own
// session on the users list, or signed out on the sign-in page when the
// admin's session is gone.
func (c *Client) fnStopImpersonating(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.adm == nil {
		return c.missing(ctx), nil
	}
	res, err := c.adm.StopImpersonating(ctx)
	if err != nil && !errors.Is(err, admin.ErrNotImpersonating) {
		return c.fail(ctx, err), nil
	}
	to := c.paths.AdminUsers
	if !res.Restored {
		to = withNotice(c.paths.SignIn, noticeSignedOut)
	}
	return ok(map[string]any{"next": to, "restored": res.Restored}), redirect(ctx, to)
}
