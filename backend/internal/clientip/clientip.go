// Package clientip finds the real client address behind trusted proxies.
package clientip

import (
	"net/http"
	"net/netip"
	"strings"
)

// Resolver extracts the client IP. Hops is the number of trusted proxies in
// front of this server that each append to X-Forwarded-For (e.g. 2 for
// Cloudflare + nginx). With Hops == 0 headers are ignored and the TCP peer is
// used, because any client can forge X-Forwarded-For.
type Resolver struct {
	Hops int
}

// IP returns the client address for r.
func (c Resolver) IP(r *http.Request) netip.Addr {
	if c.Hops > 0 {
		var parts []string
		for _, v := range r.Header.Values("X-Forwarded-For") {
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					parts = append(parts, p)
				}
			}
		}
		// The last proxy appended the address it saw, so the entry Hops
		// from the right was written by the outermost trusted proxy.
		if i := len(parts) - c.Hops; i >= 0 {
			if a, err := netip.ParseAddr(parts[i]); err == nil {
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

// HTTPS reports whether the client used HTTPS, trusting X-Forwarded-Proto
// only when proxies are trusted.
func (c Resolver) HTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return c.Hops > 0 && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}
