// Package proxy is the reverse proxy that sits in front of protected sites,
// applies their WAF policy and forwards clean traffic to the origin.
package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"separ/internal/eventlog"
	"separ/internal/store"
	"separ/internal/waf"
)

// hopHeader marks requests this proxy forwarded, to detect an origin that
// points back at the proxy (an infinite loop).
const hopHeader = "X-Separ-Hop"

// Options configures the proxy.
type Options struct {
	AllowPrivateOrigins bool
	TrustProxyHeaders   bool
}

// Handler is the proxy's http.Handler.
type Handler struct {
	cache     *Cache
	limiter   *waf.RateLimiter
	recorder  *eventlog.Recorder
	log       *slog.Logger
	opts      Options
	transport *http.Transport
}

// New builds the proxy handler and its routing cache.
func New(src SiteSource, limiter *waf.RateLimiter, rec *eventlog.Recorder, log *slog.Logger, opts Options) *Handler {
	h := &Handler{limiter: limiter, recorder: rec, log: log, opts: opts}
	h.transport = newTransport(opts.AllowPrivateOrigins)
	h.cache = newCache(src, log, h.buildProxy)
	return h
}

// Cache exposes the routing cache so the API can invalidate it.
func (h *Handler) Cache() *Cache { return h.cache }

type ctxKey struct{}

// reqInfo travels in the request context from ServeHTTP to ModifyResponse.
type reqInfo struct {
	rayID string
	https bool
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rt := h.cache.lookup(r.Host)
	if rt == nil {
		renderPage(w, http.StatusNotFound, pageNotConfigured, "")
		return
	}
	if r.Header.Get(hopHeader) != "" {
		renderPage(w, http.StatusLoopDetected, pageLoop, "")
		return
	}

	info := &reqInfo{rayID: newRayID(), https: h.isHTTPS(r)}
	ip := h.clientIP(r)
	s := &rt.policy.Settings

	if s.ForceHTTPS && !info.https {
		h.recorder.Count(rt.site.ID, false)
		target := "https://" + r.Host + r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusMovedPermanently)
		return
	}

	if v := rt.policy.Inspect(r, ip, h.limiter); v.Matched() {
		block := s.Mode == waf.ModeBlock
		action := "logged"
		if block {
			action = "blocked"
		}
		h.recorder.Record(store.Event{
			SiteID: rt.site.ID, TS: time.Now().UTC(), IP: ip.String(), Method: r.Method,
			Path: r.URL.RequestURI(), Rule: v.Rule, Detail: v.Detail, Action: action,
			UserAgent: r.UserAgent(), RayID: info.rayID,
		})
		h.recorder.Count(rt.site.ID, block)
		if block {
			if v.Rule == waf.RuleRateLimit {
				w.Header().Set("Retry-After", "60")
			}
			renderPage(w, v.Status, pageBlocked, info.rayID)
			return
		}
	} else {
		h.recorder.Count(rt.site.ID, false)
	}

	r.Body = http.MaxBytesReader(w, r.Body, rt.policy.MaxBodyBytes())
	rt.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, info)))
}

func (h *Handler) isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return h.opts.TrustProxyHeaders && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// clientIP uses the TCP peer unless a trusted load balancer sits in front,
// in which case the right-most X-Forwarded-For entry (added by that load
// balancer, so not spoofable by the client) is used.
func (h *Handler) clientIP(r *http.Request) netip.Addr {
	if h.opts.TrustProxyHeaders {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				return a.Unmap()
			}
		}
	}
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.IPv4Unspecified()
	}
	return ap.Addr().Unmap()
}

func (h *Handler) buildProxy(st store.Site, pol *waf.Policy, origin *url.URL) *httputil.ReverseProxy {
	preserveHost := st.PreserveHost
	s := pol.Settings
	return &httputil.ReverseProxy{
		Transport: h.transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(origin)
			pr.SetXForwarded()
			if preserveHost {
				pr.Out.Host = pr.In.Host
			}
			pr.Out.Header.Set(hopHeader, "1")
		},
		ModifyResponse: func(resp *http.Response) error {
			info, _ := resp.Request.Context().Value(ctxKey{}).(*reqInfo)
			hardenResponse(resp.Header, s, info)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			info, _ := r.Context().Value(ctxKey{}).(*reqInfo)
			ray := ""
			if info != nil {
				ray = info.rayID
			}
			var maxErr *http.MaxBytesError
			switch {
			case errors.As(err, &maxErr):
				renderPage(w, http.StatusRequestEntityTooLarge, pageBlocked, ray)
			case errors.Is(err, context.Canceled):
				// Client went away; nothing useful to send.
			default:
				h.log.Warn("origin error", "site", st.ID, "domain", st.Domain, "err", err)
				renderPage(w, http.StatusBadGateway, pageOriginDown, ray)
			}
		},
	}
}

func hardenResponse(hdr http.Header, s waf.Settings, info *reqInfo) {
	if info != nil {
		hdr.Set("X-Separ-Ray", info.rayID)
	}
	if s.HideServerHeaders {
		for _, k := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"} {
			hdr.Del(k)
		}
	}
	if s.SecurityHeaders {
		setDefault(hdr, "X-Content-Type-Options", "nosniff")
		setDefault(hdr, "X-Frame-Options", "SAMEORIGIN")
		setDefault(hdr, "Referrer-Policy", "strict-origin-when-cross-origin")
		setDefault(hdr, "Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		setDefault(hdr, "Cross-Origin-Opener-Policy", "same-origin-allow-popups")
	}
	// HSTS is only meaningful (and only allowed by browsers) over HTTPS.
	if s.HSTS && info != nil && info.https {
		setDefault(hdr, "Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
}

// setDefault keeps a header the origin already chose, so the site owner's
// own policy (e.g. a stricter X-Frame-Options) is never weakened.
func setDefault(h http.Header, k, v string) {
	if h.Get(k) == "" {
		h.Set(k, v)
	}
}

func newRayID() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails on supported platforms
	return hex.EncodeToString(b[:])
}

var errBlockedOrigin = errors.New("origin resolves to a private or reserved address")

// newTransport returns the shared upstream transport. Unless private origins
// are allowed, its dialer refuses non-public IPs after DNS resolution, which
// also defeats DNS-rebinding tricks that pass a check at registration time.
func newTransport(allowPrivate bool) *http.Transport {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if !allowPrivate {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !IsPublicAddr(ap.Addr()) {
				return errBlockedOrigin
			}
			return nil
		}
	}
	return &http.Transport{
		DialContext:           d.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// IsPublicAddr reports whether ip is a globally routable unicast address.
func IsPublicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() &&
		!ip.IsLinkLocalUnicast() && !cgnat.Contains(ip) && ip != netip.IPv4Unspecified()
}
