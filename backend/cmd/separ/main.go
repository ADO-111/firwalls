// Command separ runs the panel API and the protecting reverse proxy.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"separ/internal/api"
	"separ/internal/clientip"
	"separ/internal/config"
	"separ/internal/eventlog"
	"separ/internal/proxy"
	"separ/internal/store"
	"separ/internal/waf"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}

	limiter := waf.NewRateLimiter()
	recorder := eventlog.New(st, log)
	px := proxy.New(st, limiter, recorder, log, proxy.Options{
		AllowPrivateOrigins: cfg.AllowPrivateOrigins,
		Client:              clientip.Resolver{Hops: cfg.ProxyHops},
	})
	if err := px.Cache().Reload(ctx); err != nil {
		return err
	}
	apiSrv := api.New(st, cfg, log, px.Cache(), limiter)

	// Background workers stop when ctx is cancelled; wg lets the recorder
	// flush its last batch before the database pool closes.
	var wg sync.WaitGroup
	workerCtx, stopWorkers := context.WithCancel(context.Background())
	for _, fn := range []func(context.Context){limiter.Run, px.Cache().Run, recorder.Run} {
		wg.Add(1)
		go func() { defer wg.Done(); fn(workerCtx) }()
	}

	proxyHandler := http.Handler(px)
	servers := []*http.Server{
		newServer(cfg.APIAddr, apiSrv.Handler()),
	}
	var certs *autocert.Manager
	if cfg.ProxyTLSAddr != "" {
		certs = &autocert.Manager{
			Prompt: autocert.AcceptTOS,
			Cache:  autocert.DirCache(cfg.ACMECacheDir),
			Email:  cfg.ACMEEmail,
			// Only request certificates for verified, active sites, so
			// random Host headers cannot exhaust Let's Encrypt rate limits.
			HostPolicy: func(_ context.Context, host string) error {
				if px.Cache().Has(host) {
					return nil
				}
				return errors.New("host not served")
			},
		}
		proxyHandler = certs.HTTPHandler(px) // answers HTTP-01 challenges
		tlsSrv := newServer(cfg.ProxyTLSAddr, px)
		tlsSrv.TLSConfig = certs.TLSConfig()
		tlsSrv.TLSConfig.MinVersion = tls.VersionTLS12
		servers = append(servers, tlsSrv)
	}
	servers = append(servers, newServer(cfg.ProxyAddr, proxyHandler))

	errc := make(chan error, len(servers))
	for _, srv := range servers {
		log.Info("listening", "addr", srv.Addr, "tls", srv.TLSConfig != nil)
		go func() {
			var err error
			if srv.TLSConfig != nil {
				err = srv.ListenAndServeTLS("", "")
			} else {
				err = srv.ListenAndServe()
			}
			if !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("server %s: %w", srv.Addr, err)
			}
		}()
	}

	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err = <-errc:
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, srv := range servers {
		if e := srv.Shutdown(shutCtx); e != nil {
			log.Error("shutdown", "addr", srv.Addr, "err", e)
		}
	}
	stopWorkers()
	wg.Wait()
	return err
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute, // large uploads to protected sites
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}
