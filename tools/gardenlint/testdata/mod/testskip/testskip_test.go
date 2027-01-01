package testskip

import (
	"net/http" // want `import of unhardened stdlib "net/http" is banned`
	"reflect"  // want `import of banned package "reflect"`
	"testing"
	"time"
)

func TestSomething(t *testing.T) {
	_ = reflect.TypeOf(1)
	var w http.ResponseWriter
	var r *http.Request
	http.ServeContent(w, r, "a.html", time.Time{}, nil) // want `calling stdlib net/http.ServeContent is banned`
}
