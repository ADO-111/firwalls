package proxy

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"separ/internal/eventlog"
	"separ/internal/store"
	"separ/internal/waf"
)

type fakeSource struct{ sites []store.Site }

func (f fakeSource) ActiveSites(context.Context) ([]store.Site, error) { return f.sites, nil }

type nopSink struct{}

func (nopSink) InsertEvents(context.Context, []store.Event) error     { return nil }
func (nopSink) AddStats(context.Context, []store.StatDelta) error     { return nil }
func (nopSink) PurgeEvents(context.Context, time.Time) (int64, error) { return 0, nil }
func (nopSink) PurgeExpiredSessions(context.Context) error            { return nil }

func newTestProxy(t *testing.T, mode waf.Mode) (*Handler, *httptest.Server) {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.1")
		w.Header().Set("X-Powered-By", "PHP/7.0")
		w.Header().Set("X-Frame-Options", "DENY")
		_, _ = io.WriteString(w, "host="+r.Host)
	}))
	t.Cleanup(origin.Close)

	s := waf.DefaultSettings()
	s.Mode = mode
	site := store.Site{ID: 7, Domain: "shop.example", OriginURL: origin.URL, PreserveHost: true,
		Enabled: true, Verified: true, Settings: s}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := New(fakeSource{sites: []store.Site{site}}, waf.NewRateLimiter(), eventlog.New(nopSink{}, log), log,
		Options{AllowPrivateOrigins: true})
	if err := h.Cache().Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	return h, origin
}

func do(h http.Handler, host, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", target, nil)
	r.Host = host
	r.RemoteAddr = "203.0.113.9:5555"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestProxyForwardsAndHardens(t *testing.T) {
	h, _ := newTestProxy(t, waf.ModeBlock)
	w := do(h, "shop.example", "/products?id=3")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body)
	}
	if got := w.Body.String(); got != "host=shop.example" {
		t.Errorf("origin saw %q, want preserved host", got)
	}
	hdr := w.Result().Header
	if hdr.Get("Server") != "" || hdr.Get("X-Powered-By") != "" {
		t.Errorf("server headers not hidden: %v", hdr)
	}
	if hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("security headers missing")
	}
	if hdr.Get("X-Frame-Options") != "DENY" {
		t.Error("origin's own X-Frame-Options was overwritten")
	}
	if hdr.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS sent over plain HTTP")
	}
}

func TestProxyBlocksAttack(t *testing.T) {
	h, _ := newTestProxy(t, waf.ModeBlock)
	w := do(h, "shop.example", "/item?id=1%20union%20select%20pass%20from%20users")
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
	if w.Body.Len() == 0 {
		t.Error("empty block page")
	}
}

func TestProxyMonitorModeLetsThrough(t *testing.T) {
	h, _ := newTestProxy(t, waf.ModeMonitor)
	w := do(h, "shop.example", "/item?id=1%20union%20select%20pass%20from%20users")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 in monitor mode", w.Code)
	}
}

func TestProxyHostRouting(t *testing.T) {
	h, _ := newTestProxy(t, waf.ModeBlock)
	if w := do(h, "WWW.Shop.Example:8000", "/"); w.Code != http.StatusOK {
		t.Errorf("www alias with port: status %d", w.Code)
	}
	if w := do(h, "other.example", "/"); w.Code != http.StatusNotFound {
		t.Errorf("unknown host: status %d, want 404", w.Code)
	}
}

func TestProxyLoopDetection(t *testing.T) {
	h, _ := newTestProxy(t, waf.ModeBlock)
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "shop.example"
	r.Header.Set(hopHeader, "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusLoopDetected {
		t.Fatalf("status = %d, want 508", w.Code)
	}
}

func TestProxyRefusesPrivateOrigin(t *testing.T) {
	h, _ := newTestProxy(t, waf.ModeBlock)
	h.transport = newTransport(false)                              // production setting
	if err := h.Cache().Reload(context.Background()); err != nil { // rebuild routes with it
		t.Fatal(err)
	}
	if w := do(h, "shop.example", "/"); w.Code != http.StatusBadGateway {
		t.Fatalf("loopback origin: status %d, want 502", w.Code)
	}
}

func TestIsPublicAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2606:4700::1111": true,
		"127.0.0.1": false, "10.1.2.3": false, "192.168.1.1": false, "172.16.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "::1": false, "fe80::1": false,
		"fc00::1": false, "0.0.0.0": false, "::ffff:127.0.0.1": false,
	} {
		if got := IsPublicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("IsPublicAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}
