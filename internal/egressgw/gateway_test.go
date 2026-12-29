package egressgw

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/evidence"
	"cyberstrike-ai/internal/project"
	"go.uber.org/zap"
)

func TestEgressGatewayBlocksIMDSRebindingOutOfScopeTimeWindowAndCapturesAllowedHTTP(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "egw.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	key, err := db.SecretKey()
	if err != nil {
		t.Fatalf("SecretKey: %v", err)
	}
	evStore, err := evidence.New(db.DB, key, config.OperationsConfig{RecordHTTP: true, MaxBodyBytes: 65536, RetentionDays: 7})
	if err != nil {
		t.Fatalf("evidence.New: %v", err)
	}

	// Upstream target server simulating an authorized web app
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Target-Hit", "yes")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("AUTHORIZED_RESPONSE_OK"))
	}))
	defer targetSrv.Close()
	targetURL, _ := url.Parse(targetSrv.URL)
	_, targetPortStr, _ := net.SplitHostPort(targetURL.Host)
	targetPort, _ := strconv.Atoi(targetPortStr)

	proj, err := db.CreateProject(&database.Project{
		Name: "Egress Enforced Project",
		ScopeJSON: `{
			"targets": ["portal.authorized.test"],
			"exclude": ["admin.portal.authorized.test", "198.51.100.99"],
			"strict_targets": true,
			"authorized_windows": [
				{"label":"Active Window","start":"2027-03-01T00:00:00Z","end":"2027-03-01T06:00:00Z"}
			]
		}`,
	})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	conv, err := db.CreateConversation("Sandbox Run", database.ConversationCreateMeta{ProjectID: proj.ID})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}

	currentClock, _ := time.Parse(time.RFC3339, "2027-03-01T02:00:00Z")
	fakeDNS := map[string]netip.Addr{
		"portal.authorized.test":       netip.MustParseAddr("127.0.0.1"),
		"rebind-imds.authorized.test":  netip.MustParseAddr("169.254.169.254"),
		"rebind-excl.authorized.test":  netip.MustParseAddr("198.51.100.99"),
		"evil-exfil.attacker.invalid":  netip.MustParseAddr("93.184.216.34"),
	}

	// 1. Default production gateway MUST block loopback even for authorized domain!
	prodGW := New(Options{
		ListenAddr: "127.0.0.1:0",
		DB:         db,
		LookupNetIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
		Now: func() time.Time { return currentClock },
	})
	defer prodGW.Close()
	prodProxyStr, _, _, err := prodGW.IssueScopeProxy("u1\x00"+conv.ID, "u1", conv.ID, proj.ID, "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueScopeProxy prod: %v", err)
	}
	prodProxyURL, _ := url.Parse(prodProxyStr)
	prodClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(prodProxyURL)}, Timeout: 3 * time.Second}
	respLoop, err := prodClient.Get("http://portal.authorized.test:" + targetPortStr + "/ping")
	if err == nil {
		respLoop.Body.Close()
		if respLoop.StatusCode != http.StatusForbidden {
			t.Fatalf("expected production gateway to block 127.0.0.1 loopback with 403, got %d", respLoop.StatusCode)
		}
	}

	// 2. Test gateway (allowing local httptest target IP while still blocking IMDS/rebinding/out-of-scope/time-window)
	// Update project targets to also allow *.authorized.test so rebind-*.authorized.test passes pre-DNS and hits post-DNS rebinding defense!
	updatedScope := `{
		"targets": ["*.authorized.test"],
		"exclude": ["admin.portal.authorized.test", "198.51.100.99"],
		"strict_targets": true,
		"authorized_windows": [
			{"label":"Active Window","start":"2027-03-01T00:00:00Z","end":"2027-03-01T06:00:00Z"}
		]
	}`
	if _, err := db.UpdateProject(proj.ID, database.ProjectUpdate{ScopeJSON: &updatedScope}); err != nil {
		t.Fatalf("UpdateProject: %v", err)
	}

	gw := New(Options{
		ListenAddr:           "127.0.0.1:0",
		DB:                   db,
		Evidence:             evStore,
		Governor:             project.NewNoiseGovernor(),
		allowLoopbackForTest: true,
		LookupNetIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if ip, ok := fakeDNS[strings.ToLower(host)]; ok {
				return []netip.Addr{ip}, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: host}
		},
		Now: func() time.Time { return currentClock },
	})
	defer gw.Close()

	httpProxyStr, _, port, err := gw.IssueScopeProxy("u1\x00"+conv.ID, "u1", conv.ID, proj.ID, "127.0.0.1")
	if err != nil {
		t.Fatalf("IssueScopeProxy: %v", err)
	}
	proxyURL, _ := url.Parse(httpProxyStr)
	token, _ := proxyURL.User.Password()

	// 2a. Missing auth -> 407
	unauthURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(port))
	unauthClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(unauthURL)}, Timeout: 3 * time.Second}
	r407, err := unauthClient.Get("http://portal.authorized.test:" + targetPortStr + "/")
	if err != nil || r407.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 without token, got resp=%+v err=%v", r407, err)
	}
	r407.Body.Close()

	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 4 * time.Second}

	// 2b. Out-of-scope exfiltration attempt -> 403 BlockedScope
	rExfil, err := client.Get("http://evil-exfil.attacker.invalid/leak")
	if err != nil || rExfil.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on out-of-scope exfil, got resp=%+v err=%v", rExfil, err)
	}
	rExfil.Body.Close()

	// 2c. DNS Rebinding to AWS Cloud IMDS 169.254.169.254 -> 403 BlockedIMDSPrivate
	rIMDS, err := client.Get("http://rebind-imds.authorized.test/latest/meta-data/")
	if err != nil || rIMDS.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on DNS rebinding to 169.254.169.254, got resp=%+v err=%v", rIMDS, err)
	}
	rIMDS.Body.Close()

	// 2d. DNS Rebinding to excluded IP 198.51.100.99 -> 403 BlockedScope
	rExclIP, err := client.Get("http://rebind-excl.authorized.test/")
	if err != nil || rExclIP.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on DNS rebinding to excluded IP, got resp=%+v err=%v", rExclIP, err)
	}
	rExclIP.Body.Close()

	// 2e. Authorized in-scope HTTP request -> 200 OK + automatically captured into encrypted operation_evidence!
	rOK, err := client.Get("http://portal.authorized.test:" + targetPortStr + "/api/health")
	if err != nil || rOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on authorized request, got resp=%+v err=%v", rOK, err)
	}
	bodyBytes, _ := io.ReadAll(rOK.Body)
	rOK.Body.Close()
	if string(bodyBytes) != "AUTHORIZED_RESPONSE_OK" {
		t.Fatalf("unexpected upstream body %q", string(bodyBytes))
	}

	// 2f. SOCKS5h tunnel to authorized domain -> succeeds!
	socksConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial SOCKS5: %v", err)
	}
	defer socksConn.Close()
	// Greeting: VER=5, NMETHODS=1, METHOD=0x02 (User/Pass)
	_, _ = socksConn.Write([]byte{0x05, 0x01, 0x02})
	reply2 := make([]byte, 2)
	_, _ = io.ReadFull(socksConn, reply2)
	// Auth: VER=1, ULEN=4, "csai", PLEN=64, token
	authFrame := append([]byte{0x01, 0x04}, []byte("csai")...)
	authFrame = append(authFrame, byte(len(token)))
	authFrame = append(authFrame, []byte(token)...)
	_, _ = socksConn.Write(authFrame)
	_, _ = io.ReadFull(socksConn, reply2)
	if reply2[1] != 0x00 {
		t.Fatalf("SOCKS5 auth rejected: %v", reply2)
	}
	// Connect domain "portal.authorized.test"
	dom := "portal.authorized.test"
	reqFrame := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(dom))}, []byte(dom)...)
	var pBytes [2]byte
	binary.BigEndian.PutUint16(pBytes[:], uint16(targetPort))
	reqFrame = append(reqFrame, pBytes[:]...)
	_, _ = socksConn.Write(reqFrame)
	repHdr := make([]byte, 10)
	if _, err := io.ReadFull(socksConn, repHdr); err != nil || repHdr[1] != 0x00 {
		t.Fatalf("SOCKS5h connect failed: hdr=%v err=%v", repHdr, err)
	}
	_, _ = io.WriteString(socksConn, "GET /socks HTTP/1.1\r\nHost: portal.authorized.test\r\nConnection: close\r\n\r\n")
	socksResp, err := http.ReadResponse(bufio.NewReader(socksConn), nil)
	if err != nil || socksResp.StatusCode != http.StatusOK {
		t.Fatalf("SOCKS5h HTTP failed: resp=%+v err=%v", socksResp, err)
	}
	socksResp.Body.Close()

	// 2g. Advance clock outside authorized time window -> immediately blocked with 403!
	currentClock, _ = time.Parse(time.RFC3339, "2027-03-01T08:30:00Z")
	rWin, err := client.Get("http://portal.authorized.test:" + targetPortStr + "/api/health")
	if err != nil || rWin.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 outside authorized time window, got resp=%+v err=%v", rWin, err)
	}
	rWin.Body.Close()

	stats := gw.Stats()
	if stats.AllowedConnections != 2 || stats.BlockedAuth != 1 || stats.BlockedScope < 2 || stats.BlockedIMDSPrivate < 1 || stats.BlockedTimeWindow != 1 || stats.CapturedHTTP != 1 {
		t.Fatalf("unexpected gateway telemetry stats: %+v", stats)
	}
}
