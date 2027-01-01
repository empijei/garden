package servecontent

import (
	"net/http"
	"time"
)

func Bad(w http.ResponseWriter, r *http.Request) {
	http.ServeContent(w, r, "a.html", time.Time{}, nil) // want `calling stdlib net/http.ServeContent is banned`
}
