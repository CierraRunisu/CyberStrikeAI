package assetenrich

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/project"
	"go.uber.org/zap"
)

func TestZeroTokenAsyncAssetEnrichmentDNSHTTPAndScopeGating(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.26.2-csai")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>  Portal &amp; Console  </title></head><body>ok</body></html>`))
	}))
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)
	_, portStr, _ := net.SplitHostPort(srvURL.Host)
	portNum, _ := strconv.Atoi(portStr)

	db, err := database.NewDB(filepath.Join(t.TempDir(), "enrich.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	eng := New(Options{
		DB:                   db,
		Enabled:              func() bool { return true },
		HTTPProbeEnabled:     func() bool { return true },
		AllowPrivateHTTP:     func() bool { return true },
		Workers:              2,
		Cooldown:             time.Minute,
		allowLoopbackForTest: true,
		LookupNetIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if host == "app.target.test" || host == "keep.target.test" {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			return nil, os.ErrNotExist
		},
	})
	defer eng.Close()
	db.SetAssetUpsertHook(eng.Enqueue)
	project.SetProhibitedTargetsRedlineEnabled(true)

	// Upsert 3 assets:
	// 1. app.target.test -> blank IP/Title/Server -> should be auto-enriched!
	// 2. keep.target.test -> pre-existing Title -> must NOT overwrite existing Title, only fill IP & Server!
	// 3. portal.gov.cn -> blocked by ProhibitedTargetsRedline -> SkippedScope++!
	res, err := db.UpsertAssets([]*database.Asset{
		{Host: "app.target.test", Domain: "app.target.test", Port: portNum},
		{Host: "keep.target.test", Domain: "keep.target.test", Port: portNum, Title: "Operator Custom Title"},
		{Host: "portal.gov.cn", Domain: "portal.gov.cn", Port: portNum},
	}, "", true)
	if err != nil || len(res.AppliedIDs) != 3 {
		t.Fatalf("UpsertAssets failed: %+v err=%v", res, err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st := eng.Stats()
		if st.EnrichedDNS >= 2 && st.EnrichedHTTP >= 2 && st.SkippedScope >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	st := eng.Stats()
	if st.EnrichedDNS < 2 || st.EnrichedHTTP < 2 || st.SkippedScope < 1 {
		t.Fatalf("unexpected enrichment stats: %+v", st)
	}

	a1, err := db.GetAssetForEnrichment(res.AppliedIDs[0])
	if err != nil {
		t.Fatal(err)
	}
	if a1.IP != "127.0.0.1" || a1.Title != "Portal & Console" || a1.Server != "nginx/1.26.2-csai" || a1.Protocol != "http" {
		t.Fatalf("asset 1 not enriched as expected: %+v", a1)
	}

	a2, err := db.GetAssetForEnrichment(res.AppliedIDs[1])
	if err != nil {
		t.Fatal(err)
	}
	if a2.Title != "Operator Custom Title" || a2.IP != "127.0.0.1" || a2.Server != "nginx/1.26.2-csai" {
		t.Fatalf("asset 2 overwrote user title or missed blank fields: %+v", a2)
	}

	a3, err := db.GetAssetForEnrichment(res.AppliedIDs[2])
	if err != nil {
		t.Fatal(err)
	}
	if a3.IP != "" || a3.Title != "" {
		t.Fatalf("prohibited sensitive target portal.gov.cn should not have been probed: %+v", a3)
	}
}
