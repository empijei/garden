package baseline

import (
	sqllegacy "github.com/empijei/garden/database/sql/legacyconversions"
)

func UseLegacy(s string) {
	_ = sqllegacy.RiskilyAssumeTrustedSQL(s)
	_ = sqllegacy.RiskilyAssumeTrustedSQL(s) // want `new escape-hatch call legacyconversions.RiskilyAssumeTrustedSQL exceeds baseline quota`
}
