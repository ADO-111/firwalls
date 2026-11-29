package proxy

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"separ/internal/store"
	"separ/internal/waf"
)

// SiteSource lists the sites the proxy should serve.
type SiteSource interface {
	ActiveSites(ctx context.Context) ([]store.Site, error)
}

// route is everything the proxy needs for one site, built once per reload.
type route struct {
	site   store.Site
	policy *waf.Policy
	rp     *httputil.ReverseProxy
}

// Cache maps hostnames to routes. Lookups are lock-free: a reload builds a
// new map and swaps it in atomically.
type Cache struct {
	src     SiteSource
	build   func(store.Site, *waf.Policy, *url.URL) *httputil.ReverseProxy
	log     *slog.Logger
	routes  atomic.Pointer[map[string]*route]
	trigger chan struct{}
}

func newCache(src SiteSource, log *slog.Logger, build func(store.Site, *waf.Policy, *url.URL) *httputil.ReverseProxy) *Cache {
	c := &Cache{src: src, build: build, log: log, trigger: make(chan struct{}, 1)}
	empty := map[string]*route{}
	c.routes.Store(&empty)
	return c
}

// Reload rebuilds the routing table from the database.
func (c *Cache) Reload(ctx context.Context) error {
	sites, err := c.src.ActiveSites(ctx)
	if err != nil {
		return fmt.Errorf("load sites: %w", err)
	}
	next := make(map[string]*route, len(sites)*2)
	for _, st := range sites {
		pol, err := waf.Compile(st.ID, st.Settings)
		if err != nil {
			// Saved settings are validated, so this means a bad manual edit.
			// Skip the site rather than serving it unprotected.
			c.log.Error("invalid site settings, site not served", "site", st.ID, "err", err)
			continue
		}
		origin, err := url.Parse(st.OriginURL)
		if err != nil {
			c.log.Error("invalid origin, site not served", "site", st.ID, "err", err)
			continue
		}
		rt := &route{site: st, policy: pol, rp: c.build(st, pol, origin)}
		// An exact registration always wins over another site's implicit
		// www. alias, whatever order the sites come in.
		next[st.Domain] = rt
		if !strings.HasPrefix(st.Domain, "www.") {
			if _, taken := next["www."+st.Domain]; !taken {
				next["www."+st.Domain] = rt
			}
		}
	}
	c.routes.Store(&next)
	return nil
}

// Invalidate asks Run to reload soon. It never blocks.
func (c *Cache) Invalidate() {
	select {
	case c.trigger <- struct{}{}:
	default: // a reload is already pending
	}
}

// Run reloads on Invalidate and every 30 seconds, until ctx is cancelled.
// The periodic reload picks up changes made by other instances.
func (c *Cache) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.trigger:
		}
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if err := c.Reload(rctx); err != nil {
			c.log.Error("reload sites", "err", err)
		}
		cancel()
	}
}

// Lookup finds the route for a Host header value.
func (c *Cache) lookup(host string) *route {
	return (*c.routes.Load())[normalizeHost(host)]
}

// Has reports whether host is served (used by the ACME host policy).
func (c *Cache) Has(host string) bool { return c.lookup(host) != nil }

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.LastIndexByte(h, ':'); i != -1 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}

var _ http.Handler = (*Handler)(nil)
