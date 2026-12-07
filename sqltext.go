package auth

import (
	"fmt"
	"strings"
)

// placeholders rewrites "?" to "$n" for Postgres. It is used only on the
// core's own fixed statements, which contain no "?" other than parameters.
func placeholders(engine, q string) string {
	if engine != EnginePostgres {
		return q
	}
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
