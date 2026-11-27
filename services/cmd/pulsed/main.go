// Command pulsed is the single dev process that hosts the Pulse Go services
// behind their package interfaces (DESIGN §8.3; one process tree in dev).
//
//	pulsed            migrate, then serve HTTP on PULSE_HTTP_ADDR
//	pulsed migrate    apply migrations and exit
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"pulse/services/internal/clock"
	"pulse/services/internal/config"
	"pulse/services/internal/db"
	"pulse/services/internal/events"
	"pulse/services/internal/keystore"
	"pulse/services/internal/outbox"
	"pulse/services/internal/redisx"
	"pulse/services/internal/server"
	"pulse/services/internal/session"
	"pulse/services/migrations"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "pulsed: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	applied, err := db.Migrate(ctx, pool, migrations.FS)
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	for _, m := range applied {
		log.Printf("pulsed: applied migration %s", m)
	}
	if len(args) > 0 && args[0] == "migrate" {
		return nil
	}
	if len(args) > 0 {
		return fmt.Errorf("unknown command %q", args[0])
	}

	// Production always runs on the wall clock; only dev/test get the
	// advanceable clock behind POST /v1/dev/clock/advance.
	var clk clock.Clock = clock.Real{}
	if cfg.DevEndpoints() {
		clk = clock.NewOffset()
	}

	rdb, err := redisx.Open(ctx, cfg.RedisURL)
	if err != nil {
		return err
	}
	defer rdb.Close()
	ks, err := keystore.OpenDir(cfg.KeyDir)
	if err != nil {
		return err
	}
	sessKey, err := ks.SigningKey(keystore.SessionSigning)
	if err != nil {
		return err
	}
	bus := events.NewBus(rdb, clk, "")
	jti := session.NewRedisJTICache(rdb, session.NewMemoryJTICache(clk.Now))
	sessions := session.NewManager(pool, clk, sessKey, jti, bus)

	handler := server.New(server.Deps{
		Config: cfg, Clock: clk, Sessions: sessions, Outbox: outbox.NewPG(pool),
		Ready: func(ctx context.Context) error {
			if err := pool.Ping(ctx); err != nil {
				return err
			}
			return rdb.Ping(ctx).Err()
		},
	})
	srv := &http.Server{Addr: cfg.HTTPAddr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Printf("pulsed: env=%s listening on %s (dev endpoints: %v)", cfg.Env, cfg.HTTPAddr, cfg.DevEndpoints())
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}
