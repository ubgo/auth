package auth

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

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
	// was is the name the index had before the naming convention, renamed in place by
	// Migrate (renames); empty when it never had another.
	was string
}

// formerly is ix with the name it had before the naming convention.
func (ix indexDef) formerly(name string) indexDef {
	ix.was = name
	return ix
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
	// was is the constraint's name before the naming convention when it had one of its
	// own; empty when each engine named it (renames derives that name).
	was string
}

// tableDef is one declared table.
type tableDef struct {
	t       sqlb.Table
	pk      []string
	cols    []columnDef
	uniques []uniqueDef
	indexes []indexDef
	// was is the table's real name before the naming convention, renamed in place by
	// Migrate (renames); empty or t.Name when it keeps its name.
	was string
	// conventionNamed is a table whose indexes and constraints take the convention's names
	// (the core's, and a TableSchema with Type), so renames moves each from
	// the name it had before; a table without it keeps their names.
	conventionNamed bool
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

// formerName is the real name d had before the naming convention: was, or its name now
// when it kept it.
func (d tableDef) formerName() string {
	if d.was != "" {
		return d.was
	}
	return d.t.Name
}

// renames is every contrib/migrate rename hint d needs on engine to move a
// database made before the naming convention to d's names in place, rows and all: the
// table, each index that had another name, and each unique constraint whose
// name changes on this engine. A hint whose rename ran finds nothing the
// next time, so the list stays as it is.
func (d tableDef) renames(engine string) []migrate.Rename {
	var out []migrate.Rename
	if d.formerName() != d.t.Name {
		out = append(out, migrate.RenameTable(d.t, d.formerName()))
	}
	if !d.conventionNamed {
		return out
	}
	for _, ix := range d.indexes {
		if ix.was == "" {
			continue
		}
		// Postgres cut a former name past 63 bytes when it created it.
		from := ix.was
		if engine == EnginePostgres {
			from = postgresCut(from)
		}
		if from != ix.name {
			out = append(out, migrate.RenameIndex(ix.build(engine, d.t), from))
		}
	}
	mysqlNames := map[string]int{}
	for _, u := range d.uniques {
		switch engine {
		case EngineMySQL:
			// An unnamed constraint was named by MySQL after its first
			// column, _2, _3 for a name the table already had; one that stays
			// unnamed keeps that name.
			from := u.was
			if from == "" {
				first := u.cols[0]
				mysqlNames[first]++
				if from = first; mysqlNames[first] > 1 {
					from = first + "_" + strconv.Itoa(mysqlNames[first])
				}
			}
			if u.name != "" && u.name != from {
				out = append(out, migrate.RenameConstraint(ddl.TableConstraint{Table: d.t, Name: u.name}, from))
			}
		case EngineSQLite:
			from := u.was
			if from == "" {
				from = pgUniqueName(d.formerName(), uniqueDef{cols: u.cols})
			}
			if to := pgUniqueName(d.t.Name, u); to != from {
				// SQLite holds it as a unique index (buildSQLite).
				out = append(out, migrate.RenameIndex(indexDef{name: to, cols: u.cols, unique: true}.build(engine, d.t), from))
			}
		default:
			// Postgres: the name the database holds, by how the release that
			// made it wrote the constraint: one it named, cut past 63 bytes;
			// an inline one the numbered releases left unnamed, which Postgres
			// named itself (postgresKeyName); or the name auto mode declared
			// for it (pgUniqueName), cut past 63 bytes.
			to := pgUniqueName(d.t.Name, u)
			froms := []string{postgresCut(u.was)}
			if u.was == "" {
				froms = []string{postgresKeyName(d.formerName(), u.cols), postgresCut(pgUniqueName(d.formerName(), uniqueDef{cols: u.cols}))}
			}
			for i, from := range froms {
				if from != to && !slices.Contains(froms[:i], from) {
					out = append(out, migrate.RenameConstraint(ddl.TableConstraint{Table: d.t, Name: to}, from))
				}
			}
		}
	}
	return out
}

// postgresIdentifierLimit is the longest identifier Postgres keeps; it cuts
// a longer one without an error.
const postgresIdentifierLimit = 63

// postgresCut is name as Postgres keeps it: its first 63 bytes, less the
// bytes of a character the cut would split.
func postgresCut(name string) string {
	n := postgresIdentifierLimit
	if len(name) <= n {
		return name
	}
	for n > 0 && !utf8.RuneStart(name[n]) {
		n--
	}
	return name[:n]
}

// postgresKeyName is the name Postgres gives a UNIQUE constraint on columns
// of table written without one: makeObjectName in its source, table, the
// columns joined by "_" (until they reach 64 bytes) and "key", the longer of
// the first two cut a byte at a time until the whole fits 63 bytes.
func postgresKeyName(table string, columns []string) string {
	var cols string
	for _, c := range columns {
		if cols != "" {
			cols += "_"
		}
		cols += c
		if len(cols) >= 64 {
			break
		}
	}
	const label = "key"
	overhead := len(label) + 2
	n1, n2 := len(table), len(cols)
	for n1+n2 > postgresIdentifierLimit-overhead {
		if n1 > n2 {
			n1--
		} else {
			n2--
		}
	}
	cut := func(s string, n int) string {
		for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
			n--
		}
		return s[:n]
	}
	return cut(table, n1) + "_" + cut(cols, n2) + "_" + label
}
