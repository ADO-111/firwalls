package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Event is one request a rule matched.
type Event struct {
	ID        int64     `json:"id"`
	SiteID    int64     `json:"site_id"`
	TS        time.Time `json:"ts"`
	IP        string    `json:"ip"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Rule      string    `json:"rule"`
	Detail    string    `json:"detail"`
	Action    string    `json:"action"` // "blocked" or "logged"
	UserAgent string    `json:"user_agent"`
	RayID     string    `json:"ray_id"`
}

// InsertEvents bulk-inserts events with COPY.
func (s *Store) InsertEvents(ctx context.Context, evs []Event) error {
	_, err := s.pool.CopyFrom(ctx, pgx.Identifier{"events"},
		[]string{"site_id", "ts", "ip", "method", "path", "rule", "detail", "action", "user_agent", "ray_id"},
		pgx.CopyFromSlice(len(evs), func(i int) ([]any, error) {
			e := evs[i]
			return []any{e.SiteID, e.TS, e.IP, e.Method, e.Path, e.Rule, e.Detail, e.Action, e.UserAgent, e.RayID}, nil
		}))
	if err != nil {
		return fmt.Errorf("copy events: %w", err)
	}
	return nil
}

// ListEvents pages through a site's events newest first. before is the
// smallest id of the previous page (0 for the first page).
func (s *Store) ListEvents(ctx context.Context, userID, siteID, before int64, limit int) ([]Event, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT e.id, e.site_id, e.ts, e.ip, e.method, e.path, e.rule, e.detail, e.action, e.user_agent, e.ray_id
		 FROM events e JOIN sites s ON s.id = e.site_id
		 WHERE e.site_id = $1 AND s.user_id = $2 AND ($3::bigint = 0 OR e.id < $3)
		 ORDER BY e.id DESC LIMIT $4`, siteID, userID, before, limit)
	if err != nil {
		return nil, fmt.Errorf("list events: %w", err)
	}
	defer rows.Close()
	out := make([]Event, 0, limit)
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.SiteID, &e.TS, &e.IP, &e.Method, &e.Path, &e.Rule,
			&e.Detail, &e.Action, &e.UserAgent, &e.RayID); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PurgeEvents deletes events older than before.
func (s *Store) PurgeEvents(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM events WHERE ts < $1`, before.UTC())
	if err != nil {
		return 0, fmt.Errorf("purge events: %w", err)
	}
	return tag.RowsAffected(), nil
}

// StatDelta is a counter increment for one site and day.
type StatDelta struct {
	SiteID   int64
	Day      time.Time
	Requests int64
	Blocked  int64
}

// AddStats upserts a batch of counter increments. Rows for sites deleted
// meanwhile are skipped instead of failing the whole batch.
func (s *Store) AddStats(ctx context.Context, deltas []StatDelta) error {
	b := &pgx.Batch{}
	for _, d := range deltas {
		b.Queue(`INSERT INTO site_stats (site_id, day, requests, blocked)
			SELECT $1::bigint, $2::date, $3::bigint, $4::bigint
			WHERE EXISTS (SELECT 1 FROM sites WHERE id = $1::bigint)
			ON CONFLICT (site_id, day) DO UPDATE
			SET requests = site_stats.requests + EXCLUDED.requests,
			    blocked  = site_stats.blocked  + EXCLUDED.blocked`,
			d.SiteID, d.Day, d.Requests, d.Blocked)
	}
	if err := s.pool.SendBatch(ctx, b).Close(); err != nil {
		return fmt.Errorf("upsert stats: %w", err)
	}
	return nil
}

// DayStat is the traffic of one day.
type DayStat struct {
	Day      string `json:"day"` // YYYY-MM-DD (UTC)
	Requests int64  `json:"requests"`
	Blocked  int64  `json:"blocked"`
}

// Count is a value with how often it occurred.
type Count struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// SiteStats is the overview dashboard data.
type SiteStats struct {
	Days     []DayStat `json:"days"`
	TopRules []Count   `json:"top_rules"`
	TopIPs   []Count   `json:"top_ips"`
	TopPaths []Count   `json:"top_paths"`
}

// Stats returns the last `days` days of traffic for a site the caller owns
// (check ownership first). Missing days are filled with zeros.
func (s *Store) Stats(ctx context.Context, siteID int64, days int) (SiteStats, error) {
	var out SiteStats
	rows, err := s.pool.Query(ctx,
		`SELECT to_char(d::date, 'YYYY-MM-DD'), COALESCE(st.requests, 0), COALESCE(st.blocked, 0)
		 FROM generate_series((now() AT TIME ZONE 'UTC')::date - ($2::int - 1), (now() AT TIME ZONE 'UTC')::date, '1 day') d
		 LEFT JOIN site_stats st ON st.site_id = $1 AND st.day = d::date
		 ORDER BY d`, siteID, days)
	if err != nil {
		return out, fmt.Errorf("query day stats: %w", err)
	}
	out.Days, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (DayStat, error) {
		var d DayStat
		err := r.Scan(&d.Day, &d.Requests, &d.Blocked)
		return d, err
	})
	if err != nil {
		return out, fmt.Errorf("scan day stats: %w", err)
	}

	since := time.Now().UTC().AddDate(0, 0, -days)
	for _, q := range []struct {
		col string
		dst *[]Count
	}{{"rule", &out.TopRules}, {"ip", &out.TopIPs}, {"path", &out.TopPaths}} {
		// col comes from the fixed list above, never from input.
		rows, err := s.pool.Query(ctx,
			`SELECT `+q.col+`, count(*) FROM events WHERE site_id = $1 AND ts >= $2
			 GROUP BY 1 ORDER BY 2 DESC LIMIT 8`, siteID, since)
		if err != nil {
			return out, fmt.Errorf("query top %s: %w", q.col, err)
		}
		*q.dst, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Count, error) {
			var c Count
			err := r.Scan(&c.Value, &c.Count)
			return c, err
		})
		if err != nil {
			return out, fmt.Errorf("scan top %s: %w", q.col, err)
		}
	}
	return out, nil
}
