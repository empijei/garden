package imports

import (
	_ "crypto/md5"           // want `import of banned package "crypto/md5"`
	_ "crypto/sha1"          // want `import of banned package "crypto/sha1"`
	_ "database/sql"         // want `import of unhardened stdlib "database/sql" is banned; use "github.com/empijei/garden/database/sql"`
	_ "encoding/gob"         // want `import of banned package "encoding/gob"`
	_ "flag"                 // want `import of unhardened stdlib "flag" is banned; use "github.com/empijei/garden/flag"`
	_ "math/rand"            // want `import of banned package "math/rand"`
	_ "net/http/pprof"       // want `import of unhardened stdlib "net/http/pprof" is banned; use "github.com/empijei/garden/net/http/pprof"`
	_ "os/exec"              // want `import of unhardened stdlib "os/exec" is banned; use "github.com/empijei/garden/os/exec"`
	_ "unsafe"               // want `import of banned package "unsafe"`
	_ "github.com/empijei/garden/database/sql/legacyconversions"    // want `legacyconversions.*banned`
	_ "github.com/empijei/garden/database/sql/uncheckedconversions" // want `uncheckedconversions.*allowlisting`
)
