// Command pulsed is the single dev process that hosts the Pulse Go services
// behind their package interfaces (DESIGN §8.3; one process tree in dev).
//
//	pulsed            migrate, then serve HTTP on PULSE_HTTP_ADDR
//	pulsed migrate    apply migrations and exit
package main

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"pulse/services/internal/auth"
	"pulse/services/internal/bavclient"
	"pulse/services/internal/clock"
	"pulse/services/internal/config"
	"pulse/services/internal/db"
	"pulse/services/internal/events"
	"pulse/services/internal/feed"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/grace"
	"pulse/services/internal/graph"
	"pulse/services/internal/keydir"
	"pulse/services/internal/keystore"
	"pulse/services/internal/media"
	"pulse/services/internal/messaging"
	"pulse/services/internal/messaging/reaper"
	"pulse/services/internal/notify"
	"pulse/services/internal/outbox"
	"pulse/services/internal/ratelimit"
	"pulse/services/internal/redisx"
	"pulse/services/internal/server"
	"pulse/services/internal/session"
	"pulse/services/internal/social"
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

	ob := outbox.NewPG(pool)
	otpSecret, err := ks.Secret(keystore.KeystoreMaster)
	if err != nil {
		return err
	}
	otp, err := auth.NewOTPStore(rdb, otpSecret)
	if err != nil {
		return err
	}
	var enroller auth.Enroller // nil: enrollment fails closed (503)
	var issuer gateway.ChallengeIssuer
	var verifier gated.Verifier
	var vtokenKey *ecdsa.PublicKey
	var invalidator auth.CredentialInvalidator
	if cfg.BAVURL != "" {
		callerKey, err := ks.Secret("bav-caller-" + cfg.BAVCaller)
		if err != nil {
			return err
		}
		vt, err := bavclient.LoadVTokenKey(cfg.KeyDir)
		if err != nil {
			return err
		}
		bc, err := bavclient.New(bavclient.Options{BaseURL: cfg.BAVURL, Caller: cfg.BAVCaller,
			Key: callerKey, VTokenKey: vt, Clock: clk})
		if err != nil {
			return err
		}
		enroller, issuer, verifier, vtokenKey, invalidator = bc, bc, bc, vt, bc
	} else {
		log.Printf("pulsed: PULSE_BAV_URL unset; all enrollments and gated writes fail closed")
	}
	authSvc, err := auth.New(auth.Deps{Pool: pool, Clock: clk, Sessions: sessions, OTP: otp,
		Outbox: ob, BAV: enroller, PublicURL: cfg.PublicURL})
	if err != nil {
		return err
	}
	go authSvc.Run(ctx, 30*time.Second)
	keySvc, err := keydir.New(keydir.Deps{Pool: pool, Clock: clk, Sessions: sessions, PublicURL: cfg.PublicURL})
	if err != nil {
		return err
	}

	limiter := ratelimit.New(rdb, clk, "")
	gw := gateway.New(gateway.Deps{
		Sessions: sessions, HTTP: &session.HTTP{M: sessions, PublicURL: cfg.PublicURL},
		Issuer: issuer, Limiter: limiter, Redis: rdb, Clock: clk,
	})
	// The single §8.4 write-path executor shared by every domain service.
	exec := &gated.Executor{Pool: pool, BAV: verifier, VToken: vtokenKey, Caller: cfg.BAVCaller,
		Clock: clk, Limiter: limiter, Bus: bus}
	go exec.RunRelay(ctx, 5*time.Second)
	authSvc.SetWritePath(exec, invalidator)
	msgSvc, err := messaging.New(messaging.Deps{Pool: pool, Clock: clk, Exec: exec, Gateway: gw, Push: ob})
	if err != nil {
		return err
	}
	graceLimits, _ := verifier.(grace.Limits)
	graceSvc, err := grace.New(grace.Deps{Pool: pool, Clock: clk, Exec: exec, Gateway: gw,
		Limits: graceLimits, DevEndpoints: cfg.DevEndpoints()})
	if err != nil {
		return err
	}
	graphSvc, err := graph.New(graph.Deps{Pool: pool, Clock: clk, Gateway: gw, Limiter: limiter,
		OnBlock: graceSvc.OnBlock})
	if err != nil {
		return err
	}
	socialSvc, err := social.New(social.Deps{Pool: pool, Clock: clk, Exec: exec, Gateway: gw, Limiter: limiter})
	if err != nil {
		return err
	}

	feedSvc, err := feed.New(ctx, feed.Deps{Pool: pool, Redis: rdb, Bus: bus, Clock: clk, Gateway: gw})
	if err != nil {
		return err
	}
	go feedSvc.Run(ctx, time.Second)
	notifySvc, err := notify.New(ctx, notify.Deps{Pool: pool, Bus: bus, Sink: ob})
	if err != nil {
		return err
	}
	go notifySvc.Run(ctx, time.Second)
	if cfg.BlobDir == "" {
		return errors.New("PULSE_BLOB_DIR (or PULSE_KEY_DIR) is required for the blob store")
	}
	mediaSvc, err := media.New(media.Deps{Pool: pool, Clock: clk, Dir: cfg.BlobDir, Limiter: limiter})
	if err != nil {
		return err
	}
	go runEvery(ctx, time.Hour, func(ctx context.Context) error { _, err := mediaSvc.Reap(ctx); return err })

	archiveKey, err := ks.SigningKey("audit-archive")
	if err != nil {
		return fmt.Errorf("audit-archive key: %w", err)
	}
	rcptPEM, err := os.ReadFile(filepath.Join(cfg.KeyDir, "bav-receipt.pub"))
	if err != nil {
		return fmt.Errorf("bav receipt public key: %w", err)
	}
	rcptPub, err := bavclient.ParsePublicKeyPEM(rcptPEM)
	if err != nil {
		return err
	}
	jobs, err := reaper.New(reaper.Deps{Pool: pool, Clock: clk, ArchiveKey: archiveKey,
		ReceiptKeys: []*ecdsa.PublicKey{rcptPub}, Notify: msgSvc.PushNotice, Bus: bus})
	if err != nil {
		return err
	}
	go jobs.Run(ctx, 60*time.Second)

	handler := server.New(server.Deps{
		Reaper: jobs,
		Config: cfg, Clock: clk, Sessions: sessions, Outbox: ob, Auth: authSvc, Gateway: gw, Keys: keySvc,
		Mounts: []func(*http.ServeMux, *gateway.Gateway){msgSvc.Mount, graceSvc.Mount,
			graphSvc.Mount, socialSvc.Mount, feedSvc.Mount, mediaSvc.Mount, authSvc.MountGated},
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

// runEvery runs f every period until ctx ends, logging failures.
func runEvery(ctx context.Context, period time.Duration, f func(context.Context) error) {
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := f(ctx); err != nil && ctx.Err() == nil {
				log.Printf("pulsed: periodic job: %v", err)
			}
		}
	}
}
