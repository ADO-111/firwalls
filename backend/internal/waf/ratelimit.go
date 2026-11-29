package waf

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// maxTrackedClients bounds memory when an attacker rotates through many IPs.
// Past it, new clients are allowed through untracked (fail open) instead of
// growing the map without limit.
const maxTrackedClients = 1_000_000

// RateLimiter is an in-memory sliding-window limiter keyed by (scope, client).
// The window estimate is prev*(1-elapsed) + cur, which smooths the burst a
// fixed window allows at its boundary while storing only two counters.
type RateLimiter struct {
	mu      sync.Mutex
	entries map[rlKey]*rlEntry
	now     func() time.Time
}

type rlKey struct {
	scope  int64
	client netip.Prefix
}

type rlEntry struct {
	window    int64
	cur, prev int
}

// NewRateLimiter returns an empty limiter. Call Run to evict stale entries.
func NewRateLimiter() *RateLimiter {
	return &RateLimiter{entries: make(map[rlKey]*rlEntry), now: time.Now}
}

// clientKey groups IPv6 clients by /64, because one user usually owns a
// whole /64 and could otherwise dodge the limit by rotating addresses.
func clientKey(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits) // cannot fail: bits is valid for the address family
	return p
}

// Allow records one request and reports whether it is within perMinute.
func (l *RateLimiter) Allow(scope int64, ip netip.Addr, perMinute int) bool {
	now := l.now()
	win := now.Unix() / 60
	elapsed := float64(now.UnixNano()%int64(time.Minute)) / float64(time.Minute)
	k := rlKey{scope: scope, client: clientKey(ip)}

	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.entries[k]
	if e == nil {
		if len(l.entries) >= maxTrackedClients {
			return true
		}
		e = &rlEntry{window: win}
		l.entries[k] = e
	}
	switch {
	case e.window == win:
	case e.window == win-1:
		e.prev, e.cur, e.window = e.cur, 0, win
	default:
		e.prev, e.cur, e.window = 0, 0, win
	}
	if float64(e.prev)*(1-elapsed)+float64(e.cur) >= float64(perMinute) {
		return false
	}
	e.cur++
	return true
}

// Run evicts entries idle for over two minutes until ctx is cancelled.
func (l *RateLimiter) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.sweep()
		}
	}
}

func (l *RateLimiter) sweep() {
	cutoff := l.now().Unix()/60 - 1
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, e := range l.entries {
		if e.window < cutoff {
			delete(l.entries, k)
		}
	}
}
