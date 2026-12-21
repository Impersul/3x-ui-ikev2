package controller

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestIkev2DownloadName(t *testing.T) {
	cases := map[string]string{
		"alice@example.com": "alice-example.com",
		"../../etc/passwd":  "etc-passwd",
		`a"b;c`:             "a-b-c",
		"  spaced name  ":   "spaced-name",
		"":                  "ikev2-client",
		"...":               "ikev2-client",
		"user+tag@host":     "user-tag-host",
	}
	for in, want := range cases {
		if got := ikev2DownloadName(in); got != want {
			t.Errorf("ikev2DownloadName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The download handlers reject a bad inbound id before touching the DB and
// always send Cache-Control: no-store (the files embed client passwords).
func TestIkev2DownloadHandlersRejectBadID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	a := &InboundController{}
	handlers := map[string]gin.HandlerFunc{
		"profile":  a.getIkev2Profile,
		"android":  a.getIkev2AndroidProfile,
		"mikrotik": a.getIkev2Mikrotik,
		"windows":  a.getIkev2Windows,
		"ca":       a.getIkev2CA,
	}
	for name, handler := range handlers {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		c.Params = gin.Params{{Key: "id", Value: "not-a-number"}, {Key: "email", Value: "alice"}}
		handler(c)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status=%d want 400", name, w.Code)
		}
		if got := w.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control=%q want no-store", name, got)
		}
	}
}
