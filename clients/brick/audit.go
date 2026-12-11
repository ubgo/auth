package authbrick

import (
	"context"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/brick"
)

// The query keys AuditLog reads (its type filter, a plain GET form, and its
// pager's links); their own names, so the log can share a page with
// AdminUsersTable's.
const (
	queryEventsType = "events_type"
	queryEventsPage = "events_page"
	queryEventsUser = "user"
)

// auditTypes are the event types the filter offers by default, the ones a
// person looks for most; a component's types prop replaces them.
var auditTypes = []audit.EventType{
	audit.TypeUserSignedIn, audit.TypeUserSignedOut, audit.TypePasswordChanged, audit.TypePasswordResetCompleted,
	audit.TypeSessionRevoked, audit.TypeSessionsRevokedAll, audit.TypeAccountLinked, audit.TypeAccountUnlinked,
	audit.TypeUserProfileUpdated, audit.TypeUserBanned, audit.TypeUserUnbanned, audit.TypeUserImpersonated,
}

// typeText is an event type in words: the key authbrick.audit.type.<type>
// when the texts have one, else the type in words: an operation's id
// ("organization.add-domain", for an operation the audit plugin has no
// named type for) or a type ("user_signed_in") with its separators as
// spaces, "Organization add domain".
func (c *Client) typeText(ctx context.Context, t audit.EventType) string {
	if s := c.text(ctx, "authbrick.audit.type."+string(t)); s != "" {
		return s
	}
	s := strings.NewReplacer("_", " ", ".", " ", "-", " ").Replace(string(t))
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// fnAuditEvents is one page of the audit log for AuditLog: scope "mine" is
// the signed-in user's own history (the audit plugin's my-events, which
// hides who an admin is), scope "all" every event, or one user's (the
// user argument, else the page's ?user=), through the admin plugin's
// audit, which needs user:list; on Paths.AdminUser it is the ?id= user's. {events: [{id, type, typeText, ok, code,
// ip, browser, os, atSeconds, impersonated, actor, actorHref, subject,
// subjectHref}], total, page, pages, limit, pageHref, type, types:
// [{value, text}]}.
func (c *Client) fnAuditEvents(ctx context.Context, _ []any, kw map[string]any) (any, error) {
	all := str(nil, kw, "scope") == "all"
	if (all && (c.adm == nil || c.au == nil)) || (!all && c.au == nil) {
		return c.missing(ctx), nil
	}
	q := query(ctx)
	page, _ := strconv.Atoi(q.Get(queryEventsPage))
	page = max(page, 1)
	size, _ := kw["size"].(int64)
	offered := auditTypes
	if list, isList := kw["types"].([]any); isList && len(list) > 0 {
		offered = offered[:0:0]
		for _, v := range list {
			if s, isString := v.(string); isString && s != "" {
				offered = append(offered, audit.EventType(s))
			}
		}
	}
	typ := audit.EventType(q.Get(queryEventsType))
	known := false
	for _, t := range offered {
		known = known || t == typ
	}
	if !known {
		typ = ""
	}
	var (
		res audit.Page
		err error
	)
	user := ""
	if all {
		user = str(nil, kw, "user")
		if user == "" {
			user = q.Get(queryEventsUser)
		}
		if path, _ := currentPath(ctx); user == "" && path == c.paths.AdminUser {
			// Beside AdminUserDetail: that user's events.
			user = q.Get(queryUserID)
		}
		res, err = c.adm.Audit(ctx, audit.Query{UserID: user, Type: typ, Page: page, Limit: int(size)})
	} else {
		res, err = c.au.MyEvents(ctx, audit.MyQuery{Type: typ, Page: page, Limit: int(size)})
	}
	if err != nil {
		return c.fail(ctx, err), nil
	}
	rows := make([]any, 0, len(res.Events))
	for _, e := range res.Events {
		browser, os := describeAgent(e.UserAgent)
		if e.UserAgent == "" {
			browser, os = "", ""
		}
		t := c.au.TypeOf(e.Op)
		row := map[string]any{
			"id": e.ID, "type": string(t), "typeText": c.typeText(ctx, t), "ok": e.OK, "code": e.Code, "ip": e.IP,
			"browser": browser, "os": os, "atSeconds": c.seconds(&e.At), "impersonated": e.ImpersonatorID != "",
			"actor": "", "actorHref": "", "subject": "", "subjectHref": "",
		}
		if all {
			// Ids, linked to the user page, for an admin; a person's own
			// history names nobody.
			for k, id := range map[string]string{"actor": e.ActorID, "subject": e.SubjectID} {
				if id != "" {
					row[k], row[k+"Href"] = id, c.paths.AdminUser+"?"+queryUserID+"="+url.QueryEscape(id)
				}
			}
		}
		rows = append(rows, row)
	}
	limit := max(res.Limit, 1)
	pages := max(int((res.Total+int64(limit)-1)/int64(limit)), 1)
	keep := url.Values{}
	for k, v := range q {
		if k != queryEventsPage {
			keep[k] = v
		}
	}
	base := ""
	if r, isHTTP := currentPath(ctx); isHTTP {
		base = r
	}
	pageHref := base + "?"
	if len(keep) > 0 {
		pageHref += strings.ReplaceAll(keep.Encode(), "%", "%%") + "&"
	}
	pageHref += queryEventsPage + "=%d"
	// The filter form keeps the page's other query keys (AdminUserDetail's
	// ?id=, a users list's search) as hidden fields.
	hidden := []any{}
	for _, k := range slices.Sorted(maps.Keys(q)) {
		if k == queryEventsPage || k == queryEventsType {
			continue
		}
		for _, v := range q[k] {
			hidden = append(hidden, map[string]any{"name": k, "value": v})
		}
	}
	types := make([]any, 0, len(offered))
	for _, t := range offered {
		types = append(types, map[string]any{"value": string(t), "text": c.typeText(ctx, t)})
	}
	return ok(map[string]any{
		"events": rows, "total": res.Total, "page": int64(res.Page), "pages": int64(pages), "limit": int64(limit),
		"pageHref": pageHref, "type": string(typ), "types": types, "user": user, "action": base, "hidden": hidden,
	}), nil
}

// currentPath is the path of the page being rendered: the request's, or
// for an action the posting page's (sent by the runtime).
func currentPath(ctx context.Context) (string, bool) {
	r, isHTTP := authhttp.HTTPRequest(ctx)
	if !isHTTP {
		return "", false
	}
	if r.URL.Path == brick.DefaultAssetBase+brick.ActionEndpoint {
		u, err := url.Parse(brick.CurrentURLFrom(ctx))
		if err != nil {
			return "", false
		}
		return u.Path, true
	}
	return r.URL.Path, true
}
