// Package api is the JSON API behind the panel.
package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"separ/internal/config"
	"separ/internal/store"
	"separ/internal/waf"
)

const maxJSONBody = 1 << 20

// Invalidator is told when the proxy's routing table is stale.
type Invalidator interface{ Invalidate() }

// Server holds the API's dependencies.
type Server struct {
	store   *store.Store
	cfg     config.Config
	log     *slog.Logger
	proxy   Invalidator
	limiter *waf.RateLimiter
}

// New returns the API server.
func New(st *store.Store, cfg config.Config, log *slog.Logger, proxy Invalidator, limiter *waf.RateLimiter) *Server {
	return &Server{store: st, cfg: cfg, log: log, proxy: proxy, limiter: limiter}
}

// Handler returns the full HTTP handler: API routes plus the built panel.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	auth := s.authRateLimit
	mux.HandleFunc("POST /api/auth/register", auth(s.handleRegister))
	mux.HandleFunc("POST /api/auth/login", auth(s.handleLogin))
	mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/me", s.requireAuth(s.handleMe))
	mux.HandleFunc("GET /api/meta", s.handleMeta)

	mux.HandleFunc("GET /api/sites", s.requireAuth(s.handleListSites))
	mux.HandleFunc("POST /api/sites", s.requireAuth(s.handleCreateSite))
	mux.HandleFunc("GET /api/sites/{id}", s.requireAuth(s.handleGetSite))
	mux.HandleFunc("PATCH /api/sites/{id}", s.requireAuth(s.handleUpdateSite))
	mux.HandleFunc("DELETE /api/sites/{id}", s.requireAuth(s.handleDeleteSite))
	mux.HandleFunc("PUT /api/sites/{id}/settings", s.requireAuth(s.handleUpdateSettings))
	mux.HandleFunc("POST /api/sites/{id}/verify", s.requireAuth(s.handleVerify))
	mux.HandleFunc("GET /api/sites/{id}/events", s.requireAuth(s.handleEvents))
	mux.HandleFunc("GET /api/sites/{id}/stats", s.requireAuth(s.handleStats))

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "مسیر پیدا نشد.")
	})
	if s.cfg.StaticDir != "" {
		mux.Handle("/", spaHandler(s.cfg.StaticDir))
	}
	return s.recoverer(s.logRequests(s.sameOrigin(securityHeaders(mux))))
}

func (s *Server) handleMeta(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"proxy_host":      s.cfg.PublicProxyHost,
		"tls_enabled":     s.cfg.ProxyTLSAddr != "",
		"dev_auto_verify": s.cfg.DevAutoVerify,
	})
}

// authRateLimit slows down password guessing: 10 attempts per IP per minute.
func (s *Server) authRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.Allow(0, s.clientIP(r), 10) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "rate_limited", "تلاش‌ها بیش از حد بود. یک دقیقه‌ی دیگر دوباره امتحان کنید.")
			return
		}
		next(w, r)
	}
}

func (s *Server) clientIP(r *http.Request) netip.Addr {
	if s.cfg.TrustProxyHeaders {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				return a
			}
		}
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr()
	}
	return netip.IPv4Unspecified()
}

// sameOrigin is the CSRF defence for state-changing requests, on top of the
// SameSite=Strict cookie: browsers always send Origin on cross-site
// POST/PUT/PATCH/DELETE, so a mismatching Origin is rejected.
func (s *Server) sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || !strings.EqualFold(u.Host, r.Host) {
					writeError(w, http.StatusForbidden, "bad_origin", "درخواست از مبدأ نامعتبر.")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			s.log.Info("api", "method", r.Method, "path", r.URL.Path, "status", rec.status,
				"ms", time.Since(start).Milliseconds())
		}
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("panic", "path", r.URL.Path, "value", v, "stack", string(debug.Stack()))
				writeError(w, http.StatusInternalServerError, "internal", "خطای داخلی سرور.")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// spaHandler serves the built panel and falls back to index.html so client
// routes like /sites/3 work on reload.
func spaHandler(dir string) http.Handler {
	fsrv := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// http.Dir already blocks "..", Clean keeps the Stat path tidy.
		p := filepath.Join(dir, filepath.FromSlash(filepath.Clean("/"+r.URL.Path)))
		if fi, err := os.Stat(p); err != nil || fi.IsDir() {
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeFile(w, r, filepath.Join(dir, "index.html"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		fsrv.ServeHTTP(w, r)
	})
}

// decode reads a JSON body strictly. On failure it answers 400 and returns false.
func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "bad_json", "داده‌ی ارسالی معتبر نیست.")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // a write error means the client left
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: msg}})
}

// fail logs an unexpected error and answers 500 without leaking details.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "پیدا نشد.")
		return
	}
	s.log.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "internal", "خطای داخلی سرور.")
}
