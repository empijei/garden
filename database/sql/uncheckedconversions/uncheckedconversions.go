// Package uncheckedconversions provides an audited escape hatch for
// constructing sql.TrustedSQL from runtime strings known to satisfy the type contract.
package uncheckedconversions

import (
	"github.com/empijei/garden/database/sql"
	"github.com/empijei/garden/internal/raw"
)

// TrustedSQLFromStringKnownToSatisfyTypeContract wraps s as a sql.TrustedSQL
// without validation. Callers must ensure s contains no attacker-controlled data.
func TrustedSQLFromStringKnownToSatisfyTypeContract(s string) sql.TrustedSQL {
	return raw.TrustedSQL(s).(sql.TrustedSQL)
}
