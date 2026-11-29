// Package eventlog records matched requests and traffic counters off the
// request path, writing them to the database in batches.
package eventlog

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"separ/internal/store"
)

const (
	queueSize     = 8192
	batchSize     = 500
	flushInterval = 2 * time.Second
	statsInterval = 10 * time.Second
	retention     = 30 * 24 * time.Hour
)

// Sink is the part of the store the recorder writes to.
type Sink interface {
	InsertEvents(ctx context.Context, evs []store.Event) error
	AddStats(ctx context.Context, deltas []store.StatDelta) error
	PurgeEvents(ctx context.Context, before time.Time) (int64, error)
	PurgeExpiredSessions(ctx context.Context) error
}

// Recorder buffers events and counters in memory. Under a flood it drops
// events rather than slowing requests or growing memory without bound;
// counters are never dropped.
type Recorder struct {
	sink    Sink
	log     *slog.Logger
	queue   chan store.Event
	dropped atomic.Int64

	mu    sync.Mutex
	stats map[statKey]*counts
}

type statKey struct {
	site int64
	day  string
}

type counts struct{ requests, blocked int64 }

// New returns a Recorder. Call Run to start writing.
func New(sink Sink, log *slog.Logger) *Recorder {
	return &Recorder{
		sink:  sink,
		log:   log,
		queue: make(chan store.Event, queueSize),
		stats: make(map[statKey]*counts),
	}
}

// Count adds one request to a site's daily counters.
func (r *Recorder) Count(siteID int64, blocked bool) {
	k := statKey{site: siteID, day: time.Now().UTC().Format(time.DateOnly)}
	r.mu.Lock()
	c := r.stats[k]
	if c == nil {
		c = &counts{}
		r.stats[k] = c
	}
	c.requests++
	if blocked {
		c.blocked++
	}
	r.mu.Unlock()
}

// Record queues an event without blocking.
func (r *Recorder) Record(e store.Event) {
	e.Path = clip(e.Path, 1024)
	e.UserAgent = clip(e.UserAgent, 512)
	e.Detail = clip(e.Detail, 256)
	e.Method = clip(e.Method, 16)
	select {
	case r.queue <- e:
	default:
		r.dropped.Add(1)
	}
}

// clip makes s valid UTF-8 (PostgreSQL rejects anything else) and caps its length.
func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= n {
		return s
	}
	s = s[:n]
	return strings.ToValidUTF8(s, "") // drop a rune cut in half
}

// Run writes batches until ctx is cancelled, then flushes what is left.
func (r *Recorder) Run(ctx context.Context) {
	flush := time.NewTicker(flushInterval)
	statsT := time.NewTicker(statsInterval)
	purge := time.NewTicker(time.Hour)
	defer flush.Stop()
	defer statsT.Stop()
	defer purge.Stop()

	batch := make([]store.Event, 0, batchSize)
	write := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := r.sink.InsertEvents(wctx, batch); err != nil {
			r.log.Error("write events", "count", len(batch), "err", err)
		}
		batch = batch[:0]
	}

	for {
		select {
		case <-ctx.Done():
			// Drain with a fresh context: the parent is already cancelled.
			final, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			for drained := false; !drained; {
				select {
				case e := <-r.queue:
					batch = append(batch, e)
					if len(batch) == batchSize {
						write(final)
					}
				default:
					drained = true
				}
			}
			write(final)
			r.flushStats(final)
			cancel()
			return
		case e := <-r.queue:
			batch = append(batch, e)
			if len(batch) == batchSize {
				write(ctx)
			}
		case <-flush.C:
			write(ctx)
			if n := r.dropped.Swap(0); n > 0 {
				r.log.Warn("event queue full, events dropped", "dropped", n)
			}
		case <-statsT.C:
			r.flushStats(ctx)
		case <-purge.C:
			r.purge(ctx)
		}
	}
}

func (r *Recorder) flushStats(ctx context.Context) {
	r.mu.Lock()
	if len(r.stats) == 0 {
		r.mu.Unlock()
		return
	}
	pending := r.stats
	r.stats = make(map[statKey]*counts, len(pending))
	r.mu.Unlock()

	deltas := make([]store.StatDelta, 0, len(pending))
	for k, c := range pending {
		day, err := time.Parse(time.DateOnly, k.day)
		if err != nil {
			continue // impossible: we formatted it
		}
		deltas = append(deltas, store.StatDelta{SiteID: k.site, Day: day, Requests: c.requests, Blocked: c.blocked})
	}
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := r.sink.AddStats(wctx, deltas); err != nil {
		r.log.Error("write stats", "err", err)
		// Put the counts back so a DB blip does not lose traffic numbers.
		r.mu.Lock()
		for k, c := range pending {
			cur := r.stats[k]
			if cur == nil {
				r.stats[k] = c
				continue
			}
			cur.requests += c.requests
			cur.blocked += c.blocked
		}
		r.mu.Unlock()
	}
}

func (r *Recorder) purge(ctx context.Context) {
	pctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	n, err := r.sink.PurgeEvents(pctx, time.Now().Add(-retention))
	if err != nil {
		r.log.Error("purge events", "err", err)
	} else if n > 0 {
		r.log.Info("purged old events", "count", n)
	}
	if err := r.sink.PurgeExpiredSessions(pctx); err != nil {
		r.log.Error("purge sessions", "err", err)
	}
}
