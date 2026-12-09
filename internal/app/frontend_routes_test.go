package app

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestFrontendRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Chdir("../..")
	router := gin.New()
	registerFrontendRoutes(router)

	for _, tc := range []struct {
		path     string
		location string
		code     int
	}{
		{"/", "", http.StatusOK},
		{"/api-docs", "/#/api-docs", http.StatusFound},
		{"/static/favicon.ico", "", http.StatusOK},
		{"/static/logo.png", "", http.StatusOK},
		{"/static/site.webmanifest", "", http.StatusOK},
		{"/static/i18n/en-US.json", "", http.StatusOK},
		{"/static/licenses/SheetJS-LICENSE.txt", "", http.StatusOK},
		{"/static/app/", "", http.StatusOK},
		{"/static/js/chat.js", "", http.StatusNotFound},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if w.Code != tc.code {
				t.Fatalf("GET %s = %d, want %d", tc.path, w.Code, tc.code)
			}
			if tc.location != "" && w.Header().Get("Location") != tc.location {
				t.Fatalf("GET %s Location = %q, want %q", tc.path, w.Header().Get("Location"), tc.location)
			}
		})
	}
}

func TestUpgradeDoesNotServeLeftoverClassicAssets(t *testing.T) {
	gin.SetMode(gin.TestMode)
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("web/static/js", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("web/static/js/chat.js", []byte("stale"), 0644); err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	registerFrontendRoutes(router)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/static/js/chat.js", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("leftover classic script returned %d, want 404", w.Code)
	}
}
