package examples_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestExamples_TestPoolsAreGuarded pins that every database pool an
// example's test opens goes through an auth.PoolGuard, so a hook that reads
// the app's own *sql.DB inside the library's transaction fails the test on a
// pool with connections to spare instead of deadlocking production under
// load (docs/concepts/transactions.md, Step 6). A test gets its pool from
// authtest.New, authtest.OpenGuardedDB or authtest.GuardDB; a call to
// sql.OpenDB is a finding, and so is sql.Open unless the pool it returns is
// only a probe for its driver (every other use is .Driver() or .Close()).
func TestExamples_TestPoolsAreGuarded(t *testing.T) {
	files, probes := 0, 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		files++
		name := sqlImportName(f)
		if name == "" {
			return nil
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			for _, bad := range unguardedOpens(fd.Body, name, &probes) {
				t.Errorf("%s: %s in a test opens a pool without auth.PoolGuard; use authtest.New, authtest.OpenGuardedDB or authtest.GuardDB", fset.Position(bad.Pos()), name+"."+bad.Fun.(*ast.SelectorExpr).Sel.Name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 || probes == 0 {
		t.Fatalf("scanned %d test files and %d driver probes; the walk no longer sees the examples", files, probes)
	}
}

// sqlImportName is the name database/sql is imported under in f, or "" when
// f does not import it.
func sqlImportName(f *ast.File) string {
	for _, im := range f.Imports {
		if p, _ := strconv.Unquote(im.Path.Value); p == "database/sql" {
			if im.Name != nil {
				return im.Name.Name
			}
			return "sql"
		}
	}
	return ""
}

// unguardedOpens returns the sql.Open and sql.OpenDB calls in body that open
// a pool a test uses, and counts in probes the sql.Open calls whose pool is
// only asked for its driver and closed.
func unguardedOpens(body *ast.BlockStmt, sqlName string, probes *int) []*ast.CallExpr {
	var out []*ast.CallExpr
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if ok && len(as.Rhs) == 1 {
			if c := openCall(as.Rhs[0], sqlName); c != nil {
				if v, ok := as.Lhs[0].(*ast.Ident); ok && c.Fun.(*ast.SelectorExpr).Sel.Name == "Open" && v.Obj != nil && onlyProbed(body, v) {
					*probes++
				} else {
					out = append(out, c)
				}
				return false
			}
		}
		if c := openCall(n, sqlName); c != nil {
			out = append(out, c) // an open whose pool is not even named
			return false
		}
		return true
	})
	return out
}

// openCall is n as a call to sqlName.Open or sqlName.OpenDB, or nil.
func openCall(n ast.Node, sqlName string) *ast.CallExpr {
	c, ok := n.(*ast.CallExpr)
	if !ok {
		return nil
	}
	s, ok := c.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	if x, ok := s.X.(*ast.Ident); ok && x.Name == sqlName && (s.Sel.Name == "Open" || s.Sel.Name == "OpenDB") {
		return c
	}
	return nil
}

// onlyProbed reports whether every use of v in body, other than its
// declaration, is a call of v.Driver or v.Close.
func onlyProbed(body *ast.BlockStmt, v *ast.Ident) bool {
	ok := true
	var walk func(n ast.Node) bool
	walk = func(n ast.Node) bool {
		if c, isCall := n.(*ast.CallExpr); isCall {
			if s, isSel := c.Fun.(*ast.SelectorExpr); isSel {
				if x, isIdent := s.X.(*ast.Ident); isIdent && x.Obj == v.Obj && (s.Sel.Name == "Driver" || s.Sel.Name == "Close") {
					for _, a := range c.Args {
						ast.Inspect(a, walk)
					}
					return false
				}
			}
		}
		if id, isIdent := n.(*ast.Ident); isIdent && id != v && id.Obj == v.Obj {
			ok = false
		}
		return true
	}
	ast.Inspect(body, walk)
	return ok
}
