package waf

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

// Rule names, stored with each event and shown in the panel.
const (
	RuleIPBlocklist      = "ip_blocklist"
	RuleProtectedPath    = "protected_path"
	RuleRateLimit        = "rate_limit"
	RuleBadBot           = "bad_bot"
	RuleSensitiveFile    = "sensitive_file"
	RuleBodyTooLarge     = "body_too_large"
	RuleSQLi             = "sqli"
	RuleXSS              = "xss"
	RulePathTraversal    = "path_traversal"
	RuleCommandInjection = "command_injection"
)

// bodyInspectLimit is how much of a body is scanned for signatures. The rest
// streams to the origin unread, so large uploads never sit in memory.
const bodyInspectLimit = 64 << 10

// Verdict is the outcome of inspecting one request. A zero Verdict means pass.
type Verdict struct {
	Rule   string
	Detail string
	Status int
}

// Matched reports whether a rule fired.
func (v Verdict) Matched() bool { return v.Rule != "" }

// Policy is a site's Settings compiled for fast per-request checks.
type Policy struct {
	SiteID   int64
	Settings Settings

	block     []netip.Prefix
	allow     []netip.Prefix
	protAllow []netip.Prefix
}

// Compile validates s and pre-parses its IP lists.
func Compile(siteID int64, s Settings) (*Policy, error) {
	s.Normalize()
	if err := s.Validate(); err != nil {
		return nil, err
	}
	p := &Policy{SiteID: siteID, Settings: s}
	var err error
	if p.block, err = parsePrefixes(s.IPBlocklist); err != nil {
		return nil, err
	}
	if p.allow, err = parsePrefixes(s.IPAllowlist); err != nil {
		return nil, err
	}
	if p.protAllow, err = parsePrefixes(s.ProtectedPaths.AllowedIPs); err != nil {
		return nil, err
	}
	return p, nil
}

// MaxBodyBytes is the body size limit the proxy must enforce while streaming.
func (p *Policy) MaxBodyBytes() int64 { return int64(p.Settings.MaxBodyKB) << 10 }

// Inspect runs every enabled rule against r, cheapest first. It may replace
// r.Body with an equivalent reader after peeking at its start.
func (p *Policy) Inspect(r *http.Request, ip netip.Addr, rl *RateLimiter) Verdict {
	s := &p.Settings
	ip = ip.Unmap()

	if contains(p.allow, ip) {
		return Verdict{}
	}
	if contains(p.block, ip) {
		return Verdict{Rule: RuleIPBlocklist, Detail: ip.String(), Status: http.StatusForbidden}
	}

	path := r.URL.Path
	lowerPath := strings.ToLower(path)
	if s.ProtectedPaths.Enabled && !contains(p.protAllow, ip) {
		for _, pp := range s.ProtectedPaths.Paths {
			pp = strings.ToLower(pp)
			if lowerPath == pp || strings.HasPrefix(lowerPath, strings.TrimSuffix(pp, "/")+"/") {
				return Verdict{Rule: RuleProtectedPath, Detail: pp, Status: http.StatusForbidden}
			}
		}
	}

	if s.RateLimit.Enabled && rl != nil && !rl.Allow(p.SiteID, ip, s.RateLimit.RequestsPerMinute) {
		return Verdict{Rule: RuleRateLimit, Status: http.StatusTooManyRequests}
	}

	if s.BlockBadBots {
		if m := isBadBot(r.UserAgent()); m != "" {
			return Verdict{Rule: RuleBadBot, Detail: m, Status: http.StatusForbidden}
		}
	}

	if s.BlockSensitiveFiles {
		if m := isSensitivePath(path); m != "" {
			return Verdict{Rule: RuleSensitiveFile, Detail: m, Status: http.StatusForbidden}
		}
	}

	if r.ContentLength > p.MaxBodyBytes() {
		return Verdict{Rule: RuleBodyTooLarge, Status: http.StatusRequestEntityTooLarge}
	}

	// Signatures: the path (both decoded and raw), the query, and the body.
	targets := []string{normalize(r.URL.EscapedPath()), normalize(r.URL.RawQuery)}
	if body := peekBody(r); body != "" {
		targets = append(targets, normalize(body))
	}
	if s.BlockPathTraversal {
		if v := scan(targets, traversalPatterns, RulePathTraversal); v.Matched() {
			return v
		}
	}
	if s.BlockSQLi {
		if v := scan(targets, sqliPatterns, RuleSQLi); v.Matched() {
			return v
		}
	}
	if s.BlockXSS {
		if v := scan(targets, xssPatterns, RuleXSS); v.Matched() {
			return v
		}
	}
	if s.BlockCommandInjection {
		if v := scan(targets, cmdPatterns, RuleCommandInjection); v.Matched() {
			return v
		}
	}
	return Verdict{}
}

func scan(targets []string, patterns []*regexp.Regexp, rule string) Verdict {
	for _, t := range targets {
		if m := matchAny(patterns, t); m != "" {
			if len(m) > 80 {
				m = m[:80]
			}
			return Verdict{Rule: rule, Detail: m, Status: http.StatusForbidden}
		}
	}
	return Verdict{}
}

func contains(list []netip.Prefix, ip netip.Addr) bool {
	for _, p := range list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// peekBody reads up to bodyInspectLimit bytes of a text-like body and puts
// them back in front of the unread remainder, so the origin still gets the
// whole body. Binary and multipart bodies (uploads) are not scanned.
func peekBody(r *http.Request) string {
	if r.Body == nil || r.Body == http.NoBody || !inspectableType(r.Header.Get("Content-Type")) {
		return ""
	}
	buf := make([]byte, bodyInspectLimit)
	n, err := io.ReadFull(r.Body, buf)
	buf = buf[:n]
	rest := r.Body
	if err != nil { // body shorter than the limit (EOF) or a read error
		rest = http.NoBody
		if err != io.EOF && err != io.ErrUnexpectedEOF {
			// Hand the error to the proxy so it fails the upstream request.
			rest = io.NopCloser(errReader{err})
		}
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), rest), r.Body}
	return string(buf)
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func inspectableType(ct string) bool {
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	switch {
	case mt == "application/x-www-form-urlencoded",
		mt == "application/json",
		mt == "application/xml",
		strings.HasPrefix(mt, "text/"),
		strings.HasSuffix(mt, "+json"),
		strings.HasSuffix(mt, "+xml"):
		return true
	}
	return false
}
