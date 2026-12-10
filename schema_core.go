package auth

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/ubgo/sqlb"
)

// The core's tables as they stand, declared once. Every release before the
// switch to auto mode reached this shape through the numbered migrations
// legacy_core.go keeps as history; a database those releases made is adopted
// as it is, and a fresh one is created in this shape directly.
//
// The rate limit, delivery outbox and sweep tables are declared whether or
// not their options are on: each is a few columns and empty until used, and
// a table that exists everywhere is what lets the sweep clean one an earlier
// configuration filled without asking the ledger whether it ever ran.

// coreTables is every core table, under its real name and in the app's
// column types, one table_<name>.go file each. It adds what the
// configuration derives on the core's own tables: an identity uniqueness
// index per unique identifier kind (identityTable), and the app's own user
// columns (WithUserColumns, userTable). A plugin's columns on auth_users are
// the plugin's (pluginExtension), not the core's.
func (a *Auth) coreTables(engine string) ([]tableDef, error) {
	t := a.typesFor(engine)
	user, err := a.userTable(engine, t)
	if err != nil {
		return nil, err
	}
	defs := []tableDef{
		user,
		a.identityTable(engine, t),
		a.sessionTable(t),
		a.verificationTable(t),
		a.codeTable(t),
		a.rateLimitTable(t),
		a.deliveryOutboxTable(t),
		a.sweepRunTable(t),
	}
	for i := range defs {
		defs[i].conventionNamed = true
	}
	return defs, nil
}

// realTable is the table label under its real name in this Auth
// (RenameTable, WithTablePrefix), the name its DDL is written with.
func (a *Auth) realTable(label sqlb.Table) sqlb.Table {
	return sqlb.Table{Name: a.TableName(label)}
}

// uniqueKinds is every identifier kind a configured plugin registers as
// unique, in plugin order.
func (a *Auth) uniqueKinds() []IdentifierKind {
	var out []IdentifierKind
	for _, p := range a.plugins {
		prov, ok := p.(IdentifierProvider)
		if !ok {
			continue
		}
		for _, k := range prov.Identifiers() {
			if k.Unique {
				out = append(out, k)
			}
		}
	}
	return out
}

// identityUnique is the rule that makes kind k unique: on Postgres and
// SQLite a partial unique index, WHERE kind = '<kind>', plus verified_at IS
// NOT NULL when only verified rows must be unique; on MySQL, which has no
// partial index, a stored generated column holding the value only for rows
// that must be unique, and NULL otherwise, with a plain unique index on it,
// so NULLs never collide and the rule is the same. The names are the ones
// every release before the switch gave them (identityIndexName).
func (a *Auth) identityUnique(engine string, t SQLTypes, identity sqlb.Table, k IdentifierKind) (*columnDef, indexDef) {
	kind := sqlb.Col[string](identity, ColIdentityKind)
	cond := sqlb.Eq(kind, string(k.Name))
	if k.UniqueOnlyVerified {
		cond = sqlb.And(cond, sqlb.IsNotNull(sqlb.Col[*string](identity, ColIdentityVerifiedAt)))
	}
	if engine == EngineMySQL {
		gen := string(k.Name) + "_" + uniqueMode(k) + "_uniq_value"
		expr := sqlb.Case[string]().When(cond, sqlb.Col[string](identity, ColIdentityValue)).End()
		cols := []string{gen}
		if k.ScopedByTenant {
			cols = []string{ColIdentityScopeID, gen}
		}
		return &columnDef{name: gen, typ: t.Value, kind: goString, nullable: true, generated: &expr},
			indexDef{name: a.identityIndexName(k), cols: cols, unique: true, was: a.formerIdentityIndexName(k)}
	}
	cols := []string{ColIdentityValue}
	if k.ScopedByTenant {
		cols = []string{ColIdentityScopeID, ColIdentityValue}
	}
	return nil, indexDef{name: a.identityIndexName(k), cols: cols, unique: true, where: cond, was: a.formerIdentityIndexName(k)}
}

// extensionColumns is the columns owner adds to auth_users (a plugin's
// ColumnExtensions, or the app's under AppName), with the unique index each
// Unique one has, as every release before the switch named it.
func (a *Auth) extensionColumns(engine, owner string) (tableDef, error) {
	t := a.typesFor(engine)
	out := tableDef{t: a.realTable(TableUser)}
	for _, c := range a.columns {
		if c.owner != owner {
			continue
		}
		col, err := extensionColumn(t, c.Name, c.Type, c.Nullable, c.Default)
		if err != nil {
			return tableDef{}, fmt.Errorf("auth: column %s.%s: %w", c.Table, c.Name, err)
		}
		out.cols = append(out.cols, col)
		if c.Unique {
			out.indexes = append(out.indexes, indexDef{name: a.columnKeyIndexName(engine, c), cols: []string{c.Name}, unique: true, was: a.formerColumnKeyIndexName(c)})
		}
	}
	return out, nil
}

// extensionColumn declares one column of a portable type, with its default
// given as the SQL literal ColumnExtension and SchemaColumn take.
func extensionColumn(t SQLTypes, name string, ct ColumnType, nullable bool, def string) (columnDef, error) {
	c := columnDef{name: name, nullable: nullable}
	c.typ, c.kind = portableType(t, ct)
	if def == "" {
		return c, nil
	}
	v, err := literalDefault(c.kind, def)
	if err != nil {
		return columnDef{}, err
	}
	c.def = v
	return c, nil
}

// portableType is a ColumnType's spelling in t and the Go kind it is read
// through; validation has refused any other type before this is called.
func portableType(t SQLTypes, ct ColumnType) (string, goKind) {
	switch ct {
	case ColumnTimestamp:
		return t.Timestamp, goTime
	case ColumnBool:
		return t.Bool, goBool
	case ColumnInt:
		return t.Int, goInt
	case ColumnID:
		return t.ID, goString
	case ColumnKey:
		return t.Key, goString
	case ColumnShortText:
		return t.Text, goString
	case ColumnLong:
		return t.Long, goString
	case ColumnDoc:
		return t.Doc, goString
	case ColumnHash:
		return t.Hash, goBytes
	case ColumnBytes:
		return t.Bytes, goBytes
	}
	return t.Value, goString
}

// ErrBadDefault is a column default that is not a constant of the column's
// type: a quoted string for a text column, true or false for a boolean, a
// whole number for an integer. A timestamp or binary column takes none.
var ErrBadDefault = fmt.Errorf("%w: a column default must be a constant of the column's type", ErrBadSchema)

// literalDefault reads the SQL literal a ColumnExtension or SchemaColumn
// gives as its default into a value of the column's Go kind, so the default
// is written and compared as each engine spells it ("false" is 0 on MySQL).
func literalDefault(k goKind, lit string) (any, error) {
	s := strings.TrimSpace(lit)
	switch k {
	case goBool:
		switch strings.ToLower(s) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	case goInt:
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n, nil
		}
	case goString:
		if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
			inner := s[1 : len(s)-1]
			if !strings.Contains(strings.ReplaceAll(inner, "''", ""), "'") {
				return strings.ReplaceAll(inner, "''", "'"), nil
			}
		}
	}
	return nil, fmt.Errorf("%w: %q", ErrBadDefault, lit)
}
