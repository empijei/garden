package testskipdefault

import (
	"net/http"
	"reflect"
	"testing"
	"time"
)

func TestSomething(t *testing.T) {
	_ = reflect.TypeOf(1)
	var w http.ResponseWriter
	var r *http.Request
	http.ServeContent(w, r, "a.html", time.Time{}, nil)
}
