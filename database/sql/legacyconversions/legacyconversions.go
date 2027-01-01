// Package legacyconversions provides a temporary escape hatch for migrating
// existing codebases to garden/database/sql. New code must not import this package.
package legacyconversions

import (
	"github.com/empijei/garden/database/sql"
	"github.com/empijei/garden/internal/raw"
)

// RiskilyAssumeTrustedSQL converts a runtime string into a sql.TrustedSQL.
// This bypasses SQL injection compile-time guarantees and exists only for
// incremental migration debt.
func RiskilyAssumeTrustedSQL(s string) sql.TrustedSQL {
	return raw.TrustedSQL(s).(sql.TrustedSQL)
}
