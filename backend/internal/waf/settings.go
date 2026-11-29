// Package waf holds the per-site security settings and the engine that
// inspects requests against them.
package waf

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Mode decides what happens when a rule matches.
type Mode string

const (
	// ModeBlock rejects matching requests.
	ModeBlock Mode = "block"
	// ModeMonitor only logs matching requests and lets them through.
	// Useful to test new rules on a live site without breaking it.
	ModeMonitor Mode = "monitor"
)

// Settings is the set of security features a site owner can switch on.
type Settings struct {
	Mode Mode `json:"mode"`

	// Response hardening.
	SecurityHeaders   bool `json:"security_headers"`
	HSTS              bool `json:"hsts"`
	ForceHTTPS        bool `json:"force_https"`
	HideServerHeaders bool `json:"hide_server_headers"`

	// Attack signatures.
	BlockSQLi             bool `json:"block_sqli"`
	BlockXSS              bool `json:"block_xss"`
	BlockPathTraversal    bool `json:"block_path_traversal"`
	BlockCommandInjection bool `json:"block_command_injection"`

	BlockBadBots        bool `json:"block_bad_bots"`
	BlockSensitiveFiles bool `json:"block_sensitive_files"`

	RateLimit      RateLimit      `json:"rate_limit"`
	IPBlocklist    []string       `json:"ip_blocklist"`
	IPAllowlist    []string       `json:"ip_allowlist"`
	ProtectedPaths ProtectedPaths `json:"protected_paths"`

	// MaxBodyKB caps the request body size.
	MaxBodyKB int `json:"max_body_kb"`
}

// RateLimit limits requests per client IP.
type RateLimit struct {
	Enabled           bool `json:"enabled"`
	RequestsPerMinute int  `json:"requests_per_minute"`
}

// ProtectedPaths restricts some paths (admin areas) to a set of IPs.
type ProtectedPaths struct {
	Enabled    bool     `json:"enabled"`
	Paths      []string `json:"paths"`
	AllowedIPs []string `json:"allowed_ips"`
}

const (
	maxListLen    = 500
	maxBodyKBCap  = 100 * 1024 // 100 MB
	defaultBodyKB = 10 * 1024  // 10 MB
)

// DefaultSettings is what a newly registered site starts with: safe rules on,
// anything that could change site behaviour (HSTS, forced HTTPS, rate limit) off.
func DefaultSettings() Settings {
	return Settings{
		Mode:                  ModeBlock,
		SecurityHeaders:       true,
		HideServerHeaders:     true,
		BlockSQLi:             true,
		BlockXSS:              true,
		BlockPathTraversal:    true,
		BlockCommandInjection: true,
		BlockBadBots:          true,
		BlockSensitiveFiles:   true,
		RateLimit:             RateLimit{Enabled: false, RequestsPerMinute: 300},
		ProtectedPaths:        ProtectedPaths{Paths: []string{"/admin", "/wp-admin"}},
		MaxBodyKB:             defaultBodyKB,
	}
}

// Normalize trims list entries and fills zero values with defaults.
func (s *Settings) Normalize() {
	if s.Mode == "" {
		s.Mode = ModeBlock
	}
	if s.MaxBodyKB == 0 {
		s.MaxBodyKB = defaultBodyKB
	}
	if s.RateLimit.RequestsPerMinute == 0 {
		s.RateLimit.RequestsPerMinute = 300
	}
	s.IPBlocklist = cleanList(s.IPBlocklist)
	s.IPAllowlist = cleanList(s.IPAllowlist)
	s.ProtectedPaths.Paths = cleanList(s.ProtectedPaths.Paths)
	s.ProtectedPaths.AllowedIPs = cleanList(s.ProtectedPaths.AllowedIPs)
}

// Validate reports the first invalid field, in a form fit to show the user.
func (s *Settings) Validate() error {
	if s.Mode != ModeBlock && s.Mode != ModeMonitor {
		return errors.New("mode must be block or monitor")
	}
	if rpm := s.RateLimit.RequestsPerMinute; rpm < 10 || rpm > 100000 {
		return errors.New("requests_per_minute must be between 10 and 100000")
	}
	if s.MaxBodyKB < 1 || s.MaxBodyKB > maxBodyKBCap {
		return fmt.Errorf("max_body_kb must be between 1 and %d", maxBodyKBCap)
	}
	for name, list := range map[string][]string{
		"ip_blocklist":                 s.IPBlocklist,
		"ip_allowlist":                 s.IPAllowlist,
		"protected_paths.allowed_ips": s.ProtectedPaths.AllowedIPs,
	} {
		if len(list) > maxListLen {
			return fmt.Errorf("%s: at most %d entries", name, maxListLen)
		}
		if _, err := parsePrefixes(list); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if len(s.ProtectedPaths.Paths) > maxListLen {
		return fmt.Errorf("protected_paths.paths: at most %d entries", maxListLen)
	}
	for _, p := range s.ProtectedPaths.Paths {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("protected_paths.paths: %q must start with /", p)
		}
	}
	return nil
}

func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// parsePrefixes accepts single IPs ("1.2.3.4") and CIDRs ("10.0.0.0/8").
func parsePrefixes(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, v := range list {
		if strings.Contains(v, "/") {
			p, err := netip.ParsePrefix(v)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q", v)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(v)
		if err != nil {
			return nil, fmt.Errorf("invalid IP %q", v)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}
