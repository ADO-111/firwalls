package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"separ/internal/proxy"
	"separ/internal/store"
	"separ/internal/waf"
)

const verifyRecordPrefix = "_separ-challenge."

var domainRe = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// siteView is what the panel sees: the site plus its DNS instructions.
type siteView struct {
	store.Site
	VerifyRecord string `json:"verify_record"`
	VerifyValue  string `json:"verify_value"`
}

func view(st store.Site) siteView {
	return siteView{Site: st, VerifyRecord: verifyRecordPrefix + st.Domain, VerifyValue: "separ-verify=" + st.VerifyToken}
}

func siteID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// withSite resolves {id} to a site the caller owns, or answers 404.
func (s *Server) withSite(w http.ResponseWriter, r *http.Request) (store.Site, bool) {
	id, ok := siteID(r)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "سایت پیدا نشد.")
		return store.Site{}, false
	}
	st, err := s.store.GetSite(r.Context(), userFrom(r.Context()).ID, id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "سایت پیدا نشد.")
		return store.Site{}, false
	}
	if err != nil {
		s.fail(w, r, err)
		return store.Site{}, false
	}
	return st, true
}

func (s *Server) handleListSites(w http.ResponseWriter, r *http.Request) {
	sites, err := s.store.ListSites(r.Context(), userFrom(r.Context()).ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]siteView, 0, len(sites))
	for _, st := range sites {
		out = append(out, view(st))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetSite(w http.ResponseWriter, r *http.Request) {
	if st, ok := s.withSite(w, r); ok {
		writeJSON(w, http.StatusOK, view(st))
	}
}

func (s *Server) handleCreateSite(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain    string `json:"domain"`
		OriginURL string `json:"origin_url"`
	}
	if !decode(w, r, &in) {
		return
	}
	domain, ok := cleanDomain(in.Domain)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_domain", "دامنه معتبر نیست؛ مثلاً example.com وارد کنید.")
		return
	}
	origin, msg := s.checkOrigin(r.Context(), in.OriginURL, domain)
	if msg != "" {
		writeError(w, http.StatusBadRequest, "invalid_origin", msg)
		return
	}
	var tok [16]byte
	if _, err := rand.Read(tok[:]); err != nil {
		s.fail(w, r, err)
		return
	}
	st, err := s.store.CreateSite(r.Context(), store.Site{
		UserID: userFrom(r.Context()).ID, Domain: domain, OriginURL: origin, PreserveHost: true,
		Verified: s.cfg.DevAutoVerify, VerifyToken: hex.EncodeToString(tok[:]), Settings: waf.DefaultSettings(),
	})
	if errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "domain_taken", "این دامنه قبلاً ثبت شده است.")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.proxy.Invalidate()
	writeJSON(w, http.StatusCreated, view(st))
}

func (s *Server) handleUpdateSite(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.withSite(w, r)
	if !ok {
		return
	}
	var in struct {
		OriginURL    *string `json:"origin_url"`
		PreserveHost *bool   `json:"preserve_host"`
		Enabled      *bool   `json:"enabled"`
	}
	if !decode(w, r, &in) {
		return
	}
	upd := store.SiteUpdate{OriginURL: cur.OriginURL, PreserveHost: cur.PreserveHost, Enabled: cur.Enabled}
	if in.OriginURL != nil {
		origin, msg := s.checkOrigin(r.Context(), *in.OriginURL, cur.Domain)
		if msg != "" {
			writeError(w, http.StatusBadRequest, "invalid_origin", msg)
			return
		}
		upd.OriginURL = origin
	}
	if in.PreserveHost != nil {
		upd.PreserveHost = *in.PreserveHost
	}
	if in.Enabled != nil {
		upd.Enabled = *in.Enabled
	}
	st, err := s.store.UpdateSite(r.Context(), cur.UserID, cur.ID, upd)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.proxy.Invalidate()
	writeJSON(w, http.StatusOK, view(st))
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.withSite(w, r)
	if !ok {
		return
	}
	in := waf.DefaultSettings()
	if !decode(w, r, &in) {
		return
	}
	in.Normalize()
	if err := in.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_settings", err.Error())
		return
	}
	st, err := s.store.UpdateSettings(r.Context(), cur.UserID, cur.ID, in)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.proxy.Invalidate()
	writeJSON(w, http.StatusOK, view(st))
}

func (s *Server) handleDeleteSite(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.withSite(w, r)
	if !ok {
		return
	}
	if err := s.store.DeleteSite(r.Context(), cur.UserID, cur.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.proxy.Invalidate()
	w.WriteHeader(http.StatusNoContent)
}

// handleVerify checks the DNS TXT record that proves domain ownership.
// Without it, anyone could register someone else's domain and read or alter
// that site's traffic once it points here.
func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.withSite(w, r)
	if !ok {
		return
	}
	if !cur.Verified {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		want := "separ-verify=" + cur.VerifyToken
		txts, err := net.DefaultResolver.LookupTXT(ctx, verifyRecordPrefix+cur.Domain)
		found := false
		for _, t := range txts {
			if strings.TrimSpace(t) == want {
				found = true
				break
			}
		}
		if err != nil || !found {
			writeError(w, http.StatusUnprocessableEntity, "not_verified",
				"رکورد TXT پیدا نشد. اگر تازه آن را ساخته‌اید، چند دقیقه صبر کنید تا DNS به‌روز شود و دوباره امتحان کنید.")
			return
		}
		var err2 error
		if cur, err2 = s.store.MarkVerified(r.Context(), cur.UserID, cur.ID); err2 != nil {
			s.fail(w, r, err2)
			return
		}
		s.proxy.Invalidate()
	}
	writeJSON(w, http.StatusOK, view(cur))
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.withSite(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	if before < 0 {
		before = 0
	}
	evs, err := s.store.ListEvents(r.Context(), cur.UserID, cur.ID, before, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var next int64
	if len(evs) == limit {
		next = evs[len(evs)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": evs, "next_before": next})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.withSite(w, r)
	if !ok {
		return
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 90 {
		days = 14
	}
	st, err := s.store.Stats(r.Context(), cur.ID, days)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// cleanDomain accepts "Example.com", "https://example.com/" or "example.com."
// and returns the bare lowercase hostname.
func cleanDomain(in string) (string, bool) {
	d := strings.ToLower(strings.TrimSpace(in))
	d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
	if i := strings.IndexAny(d, "/?#"); i != -1 {
		d = d[:i]
	}
	d = strings.TrimSuffix(d, ".")
	return d, len(d) <= 253 && domainRe.MatchString(d)
}

// checkOrigin validates an origin URL and returns it cleaned, or a message
// for the user. It rejects origins that loop back to the site's own domain
// and, unless allowed, ones that are or resolve to private addresses.
func (s *Server) checkOrigin(ctx context.Context, raw, domain string) (string, string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", "آدرس سرور اصلی باید با http:// یا https:// شروع شود؛ مثلاً http://203.0.113.10"
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "آدرس سرور اصلی نباید نام کاربری، ? یا # داشته باشد."
	}
	host := strings.ToLower(u.Hostname())
	if host == domain || host == "www."+domain {
		return "", "سرور اصلی نمی‌تواند همان دامنه‌ی سایت باشد، چون آن دامنه به سپر اشاره خواهد کرد. IP سرور یا یک زیردامنه مثل origin." + domain + " را وارد کنید."
	}
	if !s.cfg.AllowPrivateOrigins {
		ips, err := resolve(ctx, host)
		if err != nil {
			return "", "نام سرور اصلی قابل‌پیدا کردن نیست: " + host
		}
		for _, ip := range ips {
			if !proxy.IsPublicAddr(ip) {
				return "", "آدرس سرور اصلی به یک IP داخلی یا رزروشده اشاره می‌کند و مجاز نیست."
			}
		}
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	return u.String(), ""
}

func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}
