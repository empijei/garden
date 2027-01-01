package allowstdlib

import (
	_ "math/rand/v2"
	_ "reflect"
	_ "crypto/md5" // want `import of banned package "crypto/md5"`
)
