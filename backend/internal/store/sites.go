package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"separ/internal/waf"
)

// Site is a protected website.
type Site struct {
	ID           int64        `json:"id"`
	UserID       int64        `json:"-"`
	Domain       string       `json:"domain"`
	OriginURL    string       `json:"origin_url"`
	PreserveHost bool         `json:"preserve_host"`
	Enabled      bool         `json:"enabled"`
	Verified     bool         `json:"verified"`
	VerifyToken  string       `json:"verify_token"`
	Settings     waf.Settings `json:"settings"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
}

const siteCols = `id, user_id, domain, origin_url, preserve_host, enabled, verified,
	verify_token, settings, created_at, updated_at`

func scanSite(row pgx.Row) (Site, error) {
	var (
		st  Site
		raw []byte
	)
	err := row.Scan(&st.ID, &st.UserID, &st.Domain, &st.OriginURL, &st.PreserveHost,
		&st.Enabled, &st.Verified, &st.VerifyToken, &raw, &st.CreatedAt, &st.UpdatedAt)
	if err != nil {
		return Site{}, err
	}
	st.Settings = waf.DefaultSettings()
	if err := json.Unmarshal(raw, &st.Settings); err != nil {
		return Site{}, fmt.Errorf("decode settings of site %d: %w", st.ID, err)
	}
	st.Settings.Normalize()
	return st, nil
}

func collectSites(rows pgx.Rows) ([]Site, error) {
	defer rows.Close()
	var out []Site
	for rows.Next() {
		st, err := scanSite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// CreateSite inserts a site. It returns ErrConflict if the domain is taken.
func (s *Store) CreateSite(ctx context.Context, st Site) (Site, error) {
	raw, err := json.Marshal(st.Settings)
	if err != nil {
		return Site{}, fmt.Errorf("encode settings: %w", err)
	}
	out, err := scanSite(s.pool.QueryRow(ctx,
		`INSERT INTO sites (user_id, domain, origin_url, preserve_host, verified, verify_token, settings)
		 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING `+siteCols,
		st.UserID, st.Domain, st.OriginURL, st.PreserveHost, st.Verified, st.VerifyToken, raw))
	if isUniqueViolation(err) {
		return Site{}, ErrConflict
	}
	if err != nil {
		return Site{}, fmt.Errorf("insert site: %w", err)
	}
	return out, nil
}

// ListSites returns a user's sites, newest first.
func (s *Store) ListSites(ctx context.Context, userID int64) ([]Site, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+siteCols+` FROM sites WHERE user_id = $1 ORDER BY id DESC LIMIT 500`, userID)
	if err != nil {
		return nil, fmt.Errorf("list sites: %w", err)
	}
	return collectSites(rows)
}

// ActiveSites returns every enabled, verified site, for the proxy.
func (s *Store) ActiveSites(ctx context.Context) ([]Site, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+siteCols+` FROM sites WHERE enabled AND verified`)
	if err != nil {
		return nil, fmt.Errorf("list active sites: %w", err)
	}
	return collectSites(rows)
}

// GetSite returns a site only if userID owns it.
func (s *Store) GetSite(ctx context.Context, userID, id int64) (Site, error) {
	st, err := scanSite(s.pool.QueryRow(ctx,
		`SELECT `+siteCols+` FROM sites WHERE id = $1 AND user_id = $2`, id, userID))
	if err != nil {
		return Site{}, notFound(err)
	}
	return st, nil
}

// SiteUpdate holds the general fields a user may change.
type SiteUpdate struct {
	OriginURL    string
	PreserveHost bool
	Enabled      bool
}

// UpdateSite changes the general fields of a site owned by userID.
func (s *Store) UpdateSite(ctx context.Context, userID, id int64, u SiteUpdate) (Site, error) {
	st, err := scanSite(s.pool.QueryRow(ctx,
		`UPDATE sites SET origin_url = $3, preserve_host = $4, enabled = $5, updated_at = now()
		 WHERE id = $1 AND user_id = $2 RETURNING `+siteCols,
		id, userID, u.OriginURL, u.PreserveHost, u.Enabled))
	if err != nil {
		return Site{}, notFound(err)
	}
	return st, nil
}

// UpdateSettings replaces the security settings of a site owned by userID.
func (s *Store) UpdateSettings(ctx context.Context, userID, id int64, set waf.Settings) (Site, error) {
	raw, err := json.Marshal(set)
	if err != nil {
		return Site{}, fmt.Errorf("encode settings: %w", err)
	}
	st, err := scanSite(s.pool.QueryRow(ctx,
		`UPDATE sites SET settings = $3, updated_at = now()
		 WHERE id = $1 AND user_id = $2 RETURNING `+siteCols, id, userID, raw))
	if err != nil {
		return Site{}, notFound(err)
	}
	return st, nil
}

// MarkVerified records that the owner proved control of the domain.
func (s *Store) MarkVerified(ctx context.Context, userID, id int64) (Site, error) {
	st, err := scanSite(s.pool.QueryRow(ctx,
		`UPDATE sites SET verified = true, updated_at = now()
		 WHERE id = $1 AND user_id = $2 RETURNING `+siteCols, id, userID))
	if err != nil {
		return Site{}, notFound(err)
	}
	return st, nil
}

// DeleteSite removes a site and, by cascade, its events and stats.
func (s *Store) DeleteSite(ctx context.Context, userID, id int64) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sites WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return fmt.Errorf("delete site: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
