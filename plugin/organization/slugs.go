package organization

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
)

// The slug options: words no organization may take, an app's own rule on
// top of SlugPattern, and the former slugs of renamed organizations.
//
// An app whose organizations live at example.com/<slug> needs all three:
// the words its own pages use at the top level (admin, settings, login)
// must never become an organization, its router may accept a narrower
// shape than SlugPattern (no trailing or double dash), and a renamed
// organization's old links must never lead to a stranger who took the old
// name afterwards.

// ReservedSlugs names slugs no organization may take: create (the request,
// CreateFor and the organization EnsureOwners makes), a rename and
// check-slug refuse them. Each is compared after the same folding a slug
// gets (trimmed, lower-cased); several calls add up. An entry SlugPattern
// would never accept (such as "-" or "_internal") is allowed and changes
// nothing, so an app can pass the one list its router uses. Off by default:
// no slug is reserved. The refusal is ErrSlugReserved; check-slug answers
// available false. An organization that already holds a slug reserved later
// keeps it until it is renamed.
//
//ds:def id=organization-reservedslugs-8q3wn5kx owner=@khanakia stability=stable
func ReservedSlugs(slugs ...string) Option {
	return func(p *Plugin) {
		if p.reservedSlugs == nil {
			p.reservedSlugs = map[string]bool{}
		}
		for _, s := range slugs {
			if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
				p.reservedSlugs[s] = true
			}
		}
	}
}

// SlugRule adds the app's own rule to SlugPattern: a slug is accepted only
// when it matches SlugPattern and fn returns true for it (fn sees the
// folded slug). An app whose URLs accept no trailing or double dash passes
// a rule such as regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`).MatchString,
// so every organization it creates is one its router can serve. A slug the
// rule refuses is ErrBadSlug wherever SlugPattern is checked (create, a
// rename, a Before hook's slug), and check-slug answers available false.
// Lookups by slug are not held to it, so an organization created before the
// rule is still found. Off by default: SlugPattern alone. A nil fn is
// refused at auth.New (auth.ErrNilOption).
//
//ds:def id=organization-slugrule-5k9wq2nx owner=@khanakia stability=stable
func SlugRule(fn func(slug string) bool) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("organization.SlugRule", fn) {
			return
		}
		p.slugRule = fn
	}
}

// KeepFormerSlugs keeps a renamed organization's old slugs for it: a rename
// records the old slug in auth_org_former_slug, and from then on no other
// organization may take it (create, a rename and check-slug refuse it with
// ErrSlugTaken, as for a slug in use), so a link to the old address can
// never be captured by a stranger. The organization itself may take a
// former slug back, which removes it from the record. FormerSlugOwner finds
// the organization behind an old slug, for an app that redirects old links,
// and FormerSlugs lists an organization's.
//
// Deleting an organization releases its former slugs with its other rows
// (in the delete's transaction): a product that must keep names after a
// delete keeps the organization, for example through a grace period before
// the delete. Migrate creates the table (migration 0009) only under this
// option. Off by default: a rename frees the old slug at once.
//
//ds:def id=organization-keepformerslugs-3n7xk4qw owner=@khanakia stability=stable
func KeepFormerSlugs() Option { return func(p *Plugin) { p.formerSlugs = true } }

var (
	// ErrSlugReserved is a slug ReservedSlugs names.
	ErrSlugReserved = auth.NewError("organization.slug_reserved", http.StatusConflict, "This address is reserved.")
	// ErrFormerSlugsOff is FormerSlugOwner or FormerSlugs without
	// KeepFormerSlugs: there is no record to read.
	ErrFormerSlugsOff = errors.New("organization: FormerSlugOwner and FormerSlugs need the KeepFormerSlugs option")
)

// The record of former slugs (KeepFormerSlugs): one row per slug an
// organization was renamed away from.
const (
	TableNameFormerSlug  = "auth_org_former_slug"
	TableAliasFormerSlug = "ofs"

	// ColFormerSlugSlug is the former slug, the key: one organization holds
	// it at a time.
	ColFormerSlugSlug = "slug"
	// ColFormerSlugOrgID is the organization that had the slug.
	ColFormerSlugOrgID = "org_id"
	// ColFormerSlugRetiredAt is when the organization was renamed away
	// from it.
	ColFormerSlugRetiredAt = "retired_at"

	// migrationFormerSlugs creates the record; permanent.
	migrationFormerSlugs = "0009_organization_former_slugs"
	// formerSlugOrgIndexSuffix names the index on org_id after the table's
	// real name, so two prefixed instances never collide.
	formerSlugOrgIndexSuffix = "_org_idx"
)

// TableFormerSlug is the record of former slugs; it exists under
// KeepFormerSlugs.
var TableFormerSlug = sqlb.Table{Name: TableNameFormerSlug, Alias: TableAliasFormerSlug}

// Typed columns of auth_org_former_slug.
var (
	FormerSlugSlug      = sqlb.Col[string](TableFormerSlug, ColFormerSlugSlug)
	FormerSlugOrgID     = sqlb.Col[string](TableFormerSlug, ColFormerSlugOrgID)
	FormerSlugRetiredAt = sqlb.Col[time.Time](TableFormerSlug, ColFormerSlugRetiredAt)
)

// FormerSlug is one slug an organization was renamed away from.
type FormerSlug struct {
	Slug      string    `json:"slug"`
	RetiredAt time.Time `json:"retiredAt"`
}

// formerSlugMigration, part of legacyMigrations, is FROZEN. It created the
// record of former slugs. MySQL has no
// CREATE INDEX IF NOT EXISTS, so there the index is declared inside the
// CREATE TABLE.
func (p *Plugin) formerSlugMigration(engine string, t auth.SQLTypes) auth.Migration {
	table := p.core.TableName(TableFormerSlug)
	index := table + formerSlugOrgIndexSuffix
	create := "CREATE TABLE IF NOT EXISTS " + table + " (" +
		ColFormerSlugSlug + " " + t.Key + " NOT NULL PRIMARY KEY, " +
		ColFormerSlugOrgID + " " + t.ID + " NOT NULL, " +
		ColFormerSlugRetiredAt + " " + t.Timestamp + " NOT NULL"
	st := []string{create + ")" + t.TableSuffix, "CREATE INDEX IF NOT EXISTS " + index + " ON " + table + " (" + ColFormerSlugOrgID + ")"}
	if engine == auth.EngineMySQL {
		st = []string{create + ", INDEX " + index + " (" + ColFormerSlugOrgID + "))" + t.TableSuffix}
	}
	return auth.Migration{Owner: PluginName, Name: migrationFormerSlugs, Statements: st}
}

// acceptSlug folds raw like normalizeSlug and holds it to SlugRule too:
// what create and a rename store. Empty when the slug is not acceptable.
func (p *Plugin) acceptSlug(raw string) string {
	slug := normalizeSlug(raw)
	if slug != "" && p.slugRule != nil && !p.slugRule(slug) {
		return ""
	}
	return slug
}

// slugFree refuses a folded slug that ReservedSlugs names
// (ErrSlugReserved) or that is the former slug of an organization other
// than orgID (ErrSlugTaken); orgID is "" for a new organization. Whether a
// live organization uses the slug is the caller's check.
func (p *Plugin) slugFree(ctx context.Context, orgID, slug string) error {
	if p.reservedSlugs[slug] {
		return ErrSlugReserved
	}
	if !p.formerSlugs {
		return nil
	}
	owner, ok, err := p.formerSlugOwner(ctx, slug)
	if err != nil {
		return err
	}
	if ok && owner != orgID {
		return ErrSlugTaken
	}
	return nil
}

// slugInUse reports whether a live organization uses the folded slug.
func (p *Plugin) slugInUse(ctx context.Context, slug string) (bool, error) {
	var n int64
	q := p.core.Select().Columns(sqlb.Bind(sqlb.Count(), &n)).From(TableOrg).Where(sqlb.Eq(OrgSlug, slug))
	if err := p.core.One(ctx, q); err != nil {
		return false, err
	}
	return n > 0, nil
}

// retireSlug records, for a rename of orgID from old to slug, that old is
// now a former slug of orgID, and takes slug out of the record when it was
// one of orgID's own (slugFree let nobody else's through). A row for old
// left by data from before the option is replaced, not doubled.
func (p *Plugin) retireSlug(ctx context.Context, orgID, old, slug string) error {
	d := p.core.Dialect()
	for _, st := range []auth.Statement{
		sqlb.NewDelete(d).From(TableFormerSlug).Where(sqlb.Eq(FormerSlugSlug, slug), sqlb.Eq(FormerSlugOrgID, orgID)),
		sqlb.NewDelete(d).From(TableFormerSlug).Where(sqlb.Eq(FormerSlugSlug, old)),
		sqlb.NewInsert(d).Into(TableFormerSlug).Row(sqlb.Set(FormerSlugSlug, old), sqlb.Set(FormerSlugOrgID, orgID),
			sqlb.Set(FormerSlugRetiredAt, p.core.Now())),
	} {
		if _, err := p.core.Exec(ctx, st); err != nil {
			return err
		}
	}
	return nil
}

// formerSlugOwner is FormerSlugOwner for a folded slug, without the checks.
func (p *Plugin) formerSlugOwner(ctx context.Context, slug string) (string, bool, error) {
	var orgID string
	q := p.core.Select().Columns(sqlb.Bind(FormerSlugOrgID, &orgID)).From(TableFormerSlug).Where(sqlb.Eq(FormerSlugSlug, slug))
	switch err := p.core.One(ctx, q); {
	case errors.Is(err, sqlb.ErrNoRows):
		return "", false, nil
	case err != nil:
		return "", false, err
	}
	return orgID, true, nil
}

// FormerSlugOwner answers which organization was renamed away from slug,
// for an app that sends an old link on to the organization's current
// address: the organization's id and true, or "" and false when slug is
// nobody's former slug (it may still be a live organization's slug). The
// slug is folded like any other. Go only: an old address is public anyway,
// but which organization it leads to is the app's to show. Without
// KeepFormerSlugs it is ErrFormerSlugsOff.
//
//ds:def id=organization-formerslugowner-6w2kq9xn owner=@khanakia stability=stable
func (p *Plugin) FormerSlugOwner(ctx context.Context, slug string) (orgID string, ok bool, err error) {
	if p.core == nil {
		return "", false, auth.ErrOperationNotWired
	}
	if !p.formerSlugs {
		return "", false, ErrFormerSlugsOff
	}
	if slug = normalizeSlug(slug); slug == "" {
		return "", false, nil
	}
	return p.formerSlugOwner(ctx, slug)
}

// FormerSlugs lists the slugs orgID was renamed away from and still holds,
// the most recent first; empty for an organization never renamed (or an
// unknown id). Go only, for the app's settings page or an operator. Without
// KeepFormerSlugs it is ErrFormerSlugsOff.
//
//ds:def id=organization-formerslugs-9x4nw7kq owner=@khanakia stability=stable
func (p *Plugin) FormerSlugs(ctx context.Context, orgID string) ([]FormerSlug, error) {
	if p.core == nil {
		return nil, auth.ErrOperationNotWired
	}
	if !p.formerSlugs {
		return nil, ErrFormerSlugsOff
	}
	var row FormerSlug
	q := p.core.Select().Columns(sqlb.Bind(FormerSlugSlug, &row.Slug), sqlb.Bind(FormerSlugRetiredAt, &row.RetiredAt)).
		From(TableFormerSlug).Where(sqlb.Eq(FormerSlugOrgID, orgID)).
		Order(sqlb.OrderBy(FormerSlugRetiredAt, sqlb.SortDesc), sqlb.OrderBy(FormerSlugSlug, sqlb.SortAsc))
	out := []FormerSlug{}
	if err := p.core.Each(ctx, q, func() error { out = append(out, row); return nil }); err != nil {
		return nil, err
	}
	return out, nil
}
