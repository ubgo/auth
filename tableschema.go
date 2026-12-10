package auth

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/ubgo/sqlb"
)

// Declarative plugin tables: a plugin's `schema` (fields with type,
// required, unique and table-level indexes). A plugin describes its table
// once, as a TableSchema in its SchemaDeclarer's PluginSchema, and the core
// renders it into each engine's CREATE TABLE for contrib/migrate's auto
// mode, so it never hand-writes three dialects of DDL. SchemaMigration
// renders the same description as a hand-written migration, for a plugin
// still on Migrator.
//
// There is no `references`/`onDelete`: the library creates no foreign keys
// (ADR-0002). A table whose rows belong to a user is declared through
// UserTableOwner instead, and DeleteUser removes its rows in Go.

// SchemaColumn is one column of a TableSchema. Type is a portable
// ColumnType; a text column takes the engine's indexable text type, so it
// can be unique or indexed on every engine.
//
//ds:def id=core-schemacolumn-5kq8wn2x owner=@khanakia stability=stable
type SchemaColumn struct {
	Name string
	Type ColumnType
	// Nullable makes the column optional. A NOT NULL column added
	// to a table with rows needs Default.
	Nullable bool
	// Default is a constant SQL literal ("''", "false", "0"), or empty.
	Default string
	// Unique adds a unique index on the column alone.
	Unique bool
}

// SchemaIndex is an index over one or more columns of a TableSchema.
//
//ds:def id=core-schemaindex-3wn7kq4d owner=@khanakia stability=stable
type SchemaIndex struct {
	// Name is unique within the table; the index is created as
	// <real table name>_<Name>, so a renamed table renames its indexes.
	Name    string
	Columns []string
	Unique  bool
}

// TableSchema describes a plugin's table: its primary key, the columns and
// the indexes. A SchemaDeclarer returns it, and the core renders it into the
// engine's CREATE TABLE for auto mode.
//
//ds:def id=core-tableschema-8nq2wk6x owner=@khanakia stability=stable
type TableSchema struct {
	Table sqlb.Table
	// ID names a primary key column of type ColumnID that Columns does not
	// list: the common case, one generated id. Leave it empty and set
	// PrimaryKey for any other key.
	ID string
	// PrimaryKey is the primary key's columns, each listed in Columns, for
	// a table keyed otherwise than by one generated id (a composite key, a
	// key of type ColumnKey). Only one of ID and PrimaryKey is set.
	PrimaryKey []string
	Columns    []SchemaColumn
	Indexes    []SchemaIndex
	// Uniques are UNIQUE constraints written inside the CREATE TABLE, as
	// the releases before auto mode wrote some of them: declared the way
	// they were made, a database those releases made is adopted as it is.
	// A new table uses SchemaColumn.Unique or a unique SchemaIndex instead.
	Uniques []SchemaUnique
	// Type is the table's type name (AuthAccount for auth_accounts).
	// With it the table's indexes and constraints are named by the
	// naming convention: an index, and a unique constraint over
	// several columns, <type in lower case>_<columns>; a unique column
	// <table>_<column>_key on Postgres and SQLite and the column's own name
	// on MySQL (see naming.go in the core). An index's Name and a unique
	// constraint's Name then give the names they had before, which Migrate
	// renames in place. Empty keeps the naming below
	// (<real table name>_<Name>).
	Type string
	// Was is the label the table had before (auth_account for a table now
	// auth_accounts): Migrate renames the table from its real name under
	// that label (TableNameAs), with its rows, and the history a plugin
	// keeps frozen writes that name. Empty when the table kept its label.
	Was string
}

// SchemaUnique is a UNIQUE constraint inside a CREATE TABLE. Name is the
// constraint's name, or empty where each engine named it itself (Postgres
// <table>_<columns>_key, MySQL after the first column).
//
//ds:def id=core-schemaunique-2wq8nd5k owner=@khanakia stability=stable
type SchemaUnique struct {
	Name    string
	Columns []string
}

// ErrBadSchema is a TableSchema the core cannot render: a name that is
// not a lower-case identifier, a duplicate column or index, an unknown type,
// an index naming a column the table does not have, or no primary key (ID
// or PrimaryKey).
var ErrBadSchema = errors.New("auth: table schema is not valid")

// SchemaMigration writes, as SQL, the migration that creates s for engine,
// owned by owner and named name, for a plugin still on Migrator (a new
// plugin declares s through SchemaDeclarer instead), under the table's real name (RenameTable and
// WithTablePrefix apply). Idempotent like the core's own: CREATE TABLE IF
// NOT EXISTS, and indexes with IF NOT EXISTS, or inside the CREATE TABLE on
// MySQL, which has no CREATE INDEX IF NOT EXISTS. It creates no foreign key.
//
//ds:def id=core-schemamigration-6wq3nk8x owner=@khanakia stability=stable
func (a *Auth) SchemaMigration(engine, owner, name string, s TableSchema) (Migration, error) {
	if err := CheckEngine(engine); err != nil {
		return Migration{}, err
	}
	if err := s.validate(); err != nil {
		return Migration{}, err
	}
	t := a.typesFor(engine)
	table := a.TableName(s.Table)
	defs := []string{s.ID + " " + t.ID + " PRIMARY KEY"}
	for _, c := range s.Columns {
		defs = append(defs, c.Name+" "+schemaType(t, c.Type)+nullClause(c.Nullable)+defaultClause(c.Default))
	}
	indexes := s.allIndexes()
	var after []string
	for _, i := range indexes {
		idx := table + "_" + i.Name
		cols := strings.Join(i.Columns, ", ")
		if engine == EngineMySQL {
			kind := "INDEX "
			if i.Unique {
				kind = "UNIQUE INDEX "
			}
			defs = append(defs, kind+idx+" ("+cols+")")
			continue
		}
		kind := "CREATE INDEX IF NOT EXISTS "
		if i.Unique {
			kind = "CREATE UNIQUE INDEX IF NOT EXISTS "
		}
		after = append(after, kind+idx+" ON "+table+" ("+cols+")")
	}
	st := append([]string{"CREATE TABLE IF NOT EXISTS " + table + " (" + strings.Join(defs, ", ") + ")" + t.TableSuffix}, after...)
	return Migration{Owner: owner, Name: name, Statements: st}, nil
}

// schemaType is ct's spelling on the engine of t; validate refused any
// other type.
func schemaType(t SQLTypes, ct ColumnType) string {
	switch ct {
	case ColumnTimestamp:
		return t.Timestamp
	case ColumnBool:
		return t.Bool
	case ColumnInt:
		return t.Int
	}
	return t.Value
}

func nullClause(nullable bool) string {
	if nullable {
		return " NULL"
	}
	return " NOT NULL"
}

func defaultClause(d string) string {
	if d == "" {
		return ""
	}
	return " DEFAULT " + d
}

// allIndexes is the declared indexes plus one unique index per Unique
// column, named <column>_key.
func (s TableSchema) allIndexes() []SchemaIndex {
	out := slices.Clone(s.Indexes)
	for _, c := range s.Columns {
		if c.Unique {
			out = append(out, SchemaIndex{Name: c.Name + "_key", Columns: []string{c.Name}, Unique: true})
		}
	}
	return out
}

// validate checks every name against KindNamePattern (they are written into
// SQL as given) and every reference against the declared columns.
func (s TableSchema) validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s: "+format, append([]any{ErrBadSchema, s.Table.Name}, args...)...)
	}
	switch {
	case s.ID != "" && len(s.PrimaryKey) > 0, s.ID == "" && len(s.PrimaryKey) == 0:
		return bad("set one of ID and PrimaryKey")
	case s.ID != "" && !KindNamePattern.MatchString(s.ID):
		return bad("id column %q", s.ID)
	}
	cols := map[string]bool{}
	if s.ID != "" {
		cols[s.ID] = true
	}
	for _, c := range s.Columns {
		switch {
		case !sqlIdentifier(c.Name) || cols[c.Name]:
			return bad("column %q is not a name or is declared twice", c.Name)
		case !slices.Contains(ColumnTypeValues, c.Type):
			return bad("column %q has unknown type %q", c.Name, c.Type)
		case strings.ContainsAny(c.Default, ";\n"):
			return bad("column %q default %q", c.Name, c.Default)
		}
		cols[c.Name] = true
	}
	for _, k := range s.PrimaryKey {
		if !cols[k] {
			return bad("primary key names column %q, which the table does not have", k)
		}
	}
	for _, u := range s.Uniques {
		if len(u.Columns) == 0 || (u.Name != "" && !sqlIdentifier(u.Name)) {
			return bad("unique constraint %q is not a name or has no column", u.Name)
		}
		for _, c := range u.Columns {
			if !cols[c] {
				return bad("unique constraint names column %q, which the table does not have", c)
			}
		}
	}
	names := map[string]bool{}
	for _, i := range s.allIndexes() {
		if !KindNamePattern.MatchString(i.Name) || names[i.Name] || len(i.Columns) == 0 {
			return bad("index %q is not a name, is declared twice or has no column", i.Name)
		}
		names[i.Name] = true
		for _, c := range i.Columns {
			if !cols[c] {
				return bad("index %q names column %q, which the table does not have", i.Name, c)
			}
		}
	}
	return nil
}

// schemaTable is s declared under its real name in the types t, for auto
// mode: the table SchemaMigration writes, with its indexes named the same
// way, <real table name>_<Name>.
func (a *Auth) schemaTable(engine string, t SQLTypes, s TableSchema) (tableDef, error) {
	if err := s.validate(); err != nil {
		return tableDef{}, err
	}
	table := sqlb.Table{Name: a.TableName(s.Table)}
	former := table.Name
	if s.Was != "" {
		former = a.TableNameAs(s.Table, s.Was)
	}
	d := tableDef{t: table, pk: s.PrimaryKey, was: former}
	if s.ID != "" {
		d.pk = []string{s.ID}
		d.cols = append(d.cols, columnDef{name: s.ID, typ: t.ID, kind: goString})
	}
	for _, c := range s.Columns {
		col, err := extensionColumn(t, c.Name, c.Type, c.Nullable, c.Default)
		if err != nil {
			return tableDef{}, fmt.Errorf("%s.%s: %w", s.Table.Name, c.Name, err)
		}
		d.cols = append(d.cols, col)
	}
	if s.Type == "" {
		for _, u := range s.Uniques {
			d.uniques = append(d.uniques, uniqueDef{name: u.Name, cols: u.Columns})
		}
		for _, i := range s.allIndexes() {
			d.indexes = append(d.indexes, indexDef{name: table.Name + "_" + i.Name, cols: i.Columns, unique: i.Unique})
		}
		return d, nil
	}
	// the convention's names, each object renamed from the name it had before.
	d.conventionNamed = true
	for _, u := range s.Uniques {
		if len(u.Columns) == 1 {
			// A unique field: each engine names it as before, now after the
			// table's new name (pgUniqueName, MySQL after the column).
			d.uniques = append(d.uniques, uniqueDef{cols: u.Columns, was: u.Name})
			continue
		}
		d.uniques = append(d.uniques, uniqueDef{name: a.conventionIndexName(s.Table, s.Type, u.Columns...), cols: u.Columns, was: u.Name})
	}
	for _, i := range s.Indexes {
		d.indexes = append(d.indexes, a.conventionIndex(s.Table, s.Type, i.Columns...).formerly(former+"_"+i.Name))
		d.indexes[len(d.indexes)-1].unique = i.Unique
	}
	for _, c := range s.Columns {
		if c.Unique {
			name := table.Name + "_" + c.Name + "_key"
			if engine == EngineMySQL {
				name = c.Name
			}
			d.indexes = append(d.indexes, indexDef{name: name, cols: []string{c.Name}, unique: true, was: former + "_" + c.Name + "_key"})
		}
	}
	return d, nil
}

// identifierPattern is a lower-case SQL identifier written without quotes.
var identifierPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// sqlIdentifier reports whether name is a column or constraint name every
// engine keeps intact: a lower-case identifier of at most
// maxIdentifierLength bytes. Column and constraint names are not kind names:
// releases before auto mode created columns such as
// backchannel_logout_session_required and constraints named after their
// full table name, longer than KindNamePattern allows, and the declaration
// must name them as they are.
func sqlIdentifier(name string) bool {
	return len(name) <= maxIdentifierLength && identifierPattern.MatchString(name)
}
