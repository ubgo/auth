package auth

import (
	"strings"
	"time"

	"github.com/ubgo/sqlb"
	"github.com/ubgo/sqlb/contrib/migrate"
	"github.com/ubgo/sqlb/ddl"
	"github.com/ubgo/sqlb/mysql"
	"github.com/ubgo/sqlb/pg"
	"github.com/ubgo/sqlb/sqlite"
)

// A table auth declares, once, and the CREATE TABLE builder of the app's
// engine made from it. The core and every plugin describe their tables with
// these values (a plugin through TableSchema), and declared renders them
// through sqlb's own builders, pg.CreateTable, sqlite.CreateTable and
// mysql.CreateTable, under the table's real name (RenameTable,
// WithTablePrefix) and in the app's column types (SQLTypes, WithSQLTypes).
// contrib/migrate's auto mode compares those builders with the live
// database, so the declaration is the one place a table's shape is written.

// goKind is the Go type a column is read through. It types the column's
// default: a literal false is written as the engine spells a boolean.
type goKind uint8

// The Go types a declared column can have.
const (
	goString goKind = iota
	goTime
	goBool
	goBytes
	goInt
)

// columnDef is one declared column: its name, its engine spelling taken from
// SQLTypes, its Go kind, whether it allows NULL and its default.
type columnDef struct {
	name     string
	typ      string
	kind     goKind
	nullable bool
	// def is the default, of the column's Go kind (string, bool or int64),
	// or nil for none.
	def any
	// generated, when set, makes the column a stored generated column of
	// this expression; the MySQL form of an identity uniqueness rule.
	generated *sqlb.Expr[*string]
}

// indexDef is one declared index of a table, under its real name.
type indexDef struct {
	name   string
	cols   []string
	unique bool
	// where makes the index partial (Postgres and SQLite).
	where sqlb.Predicate
}

// uniqueDef is a UNIQUE constraint written inside its CREATE TABLE, as every
// release before the switch wrote the core's token_hash columns and many
// plugin keys. name is the constraint's name, or empty where the release left
// naming it to the engine. Each engine names what that made in its own way,
// and the declaration names it the same way, so a database those releases
// made is adopted as it is: Postgres names an unnamed one
// <table>_<columns>_key; SQLite keeps it as sqlite_autoindex_<table>_<n>,
// which a unique index of the same columns is matched to (sqlb's auto mode
// does that), so it is declared as a unique index under the Postgres name;
// MySQL names an unnamed one after its first column, with _2, _3 for a name
// the table already has, which depends on the order an install's statements
// ran, so on MySQL it is declared unnamed (mysql.UnnamedUnique) and matched
// by its columns.
type uniqueDef struct {
	name string
	cols []string
}

// tableDef is one declared table.
type tableDef struct {
	t       sqlb.Table
	pk      []string
	cols    []columnDef
	uniques []uniqueDef
	indexes []indexDef
}

// spec is c's column definition on table t, typed by its Go kind.
func (c columnDef) spec(t sqlb.Table) ddl.ColumnSpec {
	switch c.kind {
	case goTime:
		return nullability(ddl.Column(sqlb.Col[time.Time](t, c.name)).As(ddl.RawType[time.Time](c.typ)), c.nullable)
	case goBool:
		d := ddl.Column(sqlb.Col[bool](t, c.name)).As(ddl.RawType[bool](c.typ))
		if v, ok := c.def.(bool); ok {
			d = d.Default(v)
		}
		return nullability(d, c.nullable)
	case goBytes:
		return nullability(ddl.Column(sqlb.Col[[]byte](t, c.name)).As(ddl.RawType[[]byte](c.typ)), c.nullable)
	case goInt:
		d := ddl.Column(sqlb.Col[int64](t, c.name)).As(ddl.RawType[int64](c.typ))
		if v, ok := c.def.(int64); ok {
			d = d.Default(v)
		}
		return nullability(d, c.nullable)
	}
	if c.generated != nil {
		return ddl.Column(sqlb.Col[*string](t, c.name)).As(ddl.RawType[*string](c.typ))
	}
	d := ddl.Column(sqlb.Col[string](t, c.name)).As(ddl.RawType[string](c.typ))
	if v, ok := c.def.(string); ok {
		d = d.Default(v)
	}
	return nullability(d, c.nullable)
}

// nullability sets a definition's NULL rule explicitly, whatever its Go type.
func nullability[T any](d ddl.ColumnDef[T], nullable bool) ddl.ColumnDef[T] {
	if nullable {
		return d.Nullable()
	}
	return d.NotNull()
}

// colRef names a column of t for a key or an index; its Go type is not read.
func colRef(t sqlb.Table, name string) ddl.ColumnRef { return sqlb.Col[string](t, name) }

// colRefs names columns of t.
func colRefs(t sqlb.Table, names []string) []ddl.ColumnRef {
	out := make([]ddl.ColumnRef, len(names))
	for i, n := range names {
		out[i] = colRef(t, n)
	}
	return out
}

// specs is every column definition of d.
func (d tableDef) specs() []ddl.ColumnSpec {
	out := make([]ddl.ColumnSpec, 0, len(d.cols))
	for _, c := range d.cols {
		out = append(out, c.spec(d.t))
	}
	return out
}

// pgUniqueName is the name Postgres gives a UNIQUE constraint u of table
// written without one: the table, the columns and "key", joined by "_".
func pgUniqueName(table string, u uniqueDef) string {
	if u.name != "" {
		return u.name
	}
	return table + "_" + strings.Join(u.cols, "_") + "_key"
}

// build is d's CREATE TABLE builder for engine. engine is one supported()
// accepts.
func (d tableDef) build(engine string, types SQLTypes) migrate.Table {
	switch engine {
	case EnginePostgres:
		return d.buildPostgres()
	case EngineSQLite:
		return d.buildSQLite()
	}
	return d.buildMySQL(types)
}

func (d tableDef) buildPostgres() migrate.Table {
	pk := colRefs(d.t, d.pk)
	cls := []pg.TableClause{pg.PrimaryKey(pk[0], pk[1:]...)}
	for _, u := range d.uniques {
		r := colRefs(d.t, u.cols)
		cls = append(cls, pg.Unique(pg.TableConstraint{Table: d.t, Name: pgUniqueName(d.t.Name, u)}, r[0], r[1:]...))
	}
	ct := pg.CreateTable(d.t).Columns(d.specs()).Clause(cls...)
	for _, ix := range d.indexes {
		r := colRefs(d.t, ix.cols)
		q := pg.CreateIndex(pg.Index{Name: ix.name}, d.t).OnColumns(r[0], r[1:]...)
		if ix.unique {
			q = q.Unique()
		}
		if ix.where != nil {
			q = q.Where(ix.where)
		}
		ct = ct.Index(q)
	}
	return ct
}

func (d tableDef) buildSQLite() migrate.Table {
	pk := colRefs(d.t, d.pk)
	ct := sqlite.CreateTable(d.t).Columns(d.specs()).Clause(sqlite.PrimaryKey(pk[0], pk[1:]...))
	for _, u := range d.uniques {
		r := colRefs(d.t, u.cols)
		ct = ct.Index(sqlite.CreateIndex(sqlite.Index{Name: pgUniqueName(d.t.Name, u)}, d.t).Unique().OnColumns(r[0], r[1:]...))
	}
	for _, ix := range d.indexes {
		r := colRefs(d.t, ix.cols)
		q := sqlite.CreateIndex(sqlite.Index{Name: ix.name}, d.t).OnColumns(r[0], r[1:]...)
		if ix.unique {
			q = q.Unique()
		}
		if ix.where != nil {
			q = q.Where(ix.where)
		}
		ct = ct.Index(q)
	}
	return ct
}

func (d tableDef) buildMySQL(types SQLTypes) migrate.Table {
	pk := colRefs(d.t, d.pk)
	cls := []mysql.TableClause{mysql.PrimaryKey(pk[0], pk[1:]...)}
	for _, u := range d.uniques {
		r := colRefs(d.t, u.cols)
		if u.name == "" {
			// An inline UNIQUE column, as every numbered release wrote it:
			// MySQL named its index after the first column, numbered _2, _3
			// in the order the install's statements ran, so it is declared
			// unnamed and contrib/migrate knows it by its columns.
			cls = append(cls, mysql.UnnamedUnique(r[0], r[1:]...))
			continue
		}
		cls = append(cls, mysql.Unique(mysql.TableConstraint{Table: d.t, Name: u.name}, r[0], r[1:]...))
	}
	for _, c := range d.cols {
		if c.generated != nil {
			cls = append(cls, mysql.GeneratedStored(sqlb.Col[*string](d.t, c.name), *c.generated))
		}
	}
	if o := strings.TrimSpace(types.TableSuffix); o != "" {
		cls = append(cls, mysql.RawTableOption(o))
	}
	ct := mysql.CreateTable(d.t).Columns(d.specs()).Clause(cls...)
	for _, ix := range d.indexes {
		r := colRefs(d.t, ix.cols)
		q := mysql.CreateIndex(mysql.Index{Name: ix.name}, d.t)
		if ix.unique {
			q = q.Unique()
		}
		ct = ct.Index(q.OnColumns(r[0], r[1:]...))
	}
	return ct
}

// build is ix as the engine's CREATE INDEX on t, the value a TableExtension
// carries.
func (ix indexDef) build(engine string, t sqlb.Table) migrate.ExtensionIndex {
	r := colRefs(t, ix.cols)
	switch engine {
	case EnginePostgres:
		q := pg.CreateIndex(pg.Index{Name: ix.name}, t).OnColumns(r[0], r[1:]...)
		if ix.unique {
			q = q.Unique()
		}
		if ix.where != nil {
			q = q.Where(ix.where)
		}
		return q
	case EngineSQLite:
		q := sqlite.CreateIndex(sqlite.Index{Name: ix.name}, t).OnColumns(r[0], r[1:]...)
		if ix.unique {
			q = q.Unique()
		}
		if ix.where != nil {
			q = q.Where(ix.where)
		}
		return q
	}
	q := mysql.CreateIndex(mysql.Index{Name: ix.name}, t)
	if ix.unique {
		q = q.Unique()
	}
	return q.OnColumns(r[0], r[1:]...)
}

// columnRule is a declared column's NULL rule and default, the part of its
// line after the name and the kind: notNull, nullable, or NOT NULL with one
// of the defaults below.
type columnRule struct {
	nullable bool
	// def is the default, of the column's Go kind, or nil for none.
	def any
}

// The rules a core column is declared with. A default is typed by the
// column's Go kind, so defaultFalse is written as each engine spells a
// boolean and defaultZero as an integer.
var (
	// notNull is NOT NULL with no default.
	notNull = columnRule{}
	// nullable allows NULL, with no default.
	nullable = columnRule{nullable: true}
	// defaultEmpty is NOT NULL DEFAULT '' (a text column).
	defaultEmpty = columnRule{def: ""}
	// defaultZero is NOT NULL DEFAULT 0 (an integer column).
	defaultZero = columnRule{def: int64(0)}
	// defaultFalse is NOT NULL DEFAULT false (a boolean column).
	defaultFalse = columnRule{def: false}
)

// column declares one core column: its name, its portable kind, spelled in
// the app's column types t exactly as a plugin's SchemaColumn of that kind
// is (portableType), and its rule. One call is one column, so a table's
// columns read one per line.
func column(t SQLTypes, name string, kind ColumnType, rule columnRule) columnDef {
	c := columnDef{name: name, nullable: rule.nullable, def: rule.def}
	c.typ, c.kind = portableType(t, kind)
	return c
}
