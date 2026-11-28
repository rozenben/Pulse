// Command pulse-review is the DEV-ONLY public review front door (PUB1):
// password gate + static web app + /v1 proxy + optional auto-provisioned
// simulated primaries. It exits non-zero unless PULSE_ENV=dev.
//
// Environment:
//
//	PULSE_ENV=dev                  required
//	PULSE_REVIEW_PASSWORD          required (>= 12 chars)
//	PULSE_PUBLIC_URL               scheme://host visitors use (the tunnel URL)
//	PULSE_REVIEW_ADDR              listen address (default 127.0.0.1:8443)
//	PULSE_REVIEW_API               pulsed URL (default http://127.0.0.1:8080)
//	PULSE_REVIEW_STATIC            built web app dir (default web/build)
//	PULSE_REVIEW_AUTO_PRIMARY=1    enable auto-provisioned primaries (off by default)
//	PULSE_REVIEW_DEVPRIMARY_BIN    pulse-devprimary binary
//	PULSE_REVIEW_STATE_DIR         simulated primaries' state
//	PULSE_REVIEW_KEY_FILE          persisted cookie-signing key (0600; default <state dir>/../gate.key)
//	PULSE_REVIEW_RESET=1           retire every helper-created review account and release its number
//	PULSE_REVIEW_TLS_CERT/_KEY     optional: serve TLS locally (simulated public origin in tests)
//	PULSE_DATABASE_URL             check whether a phone has an account; retire helper-created accounts
//	PULSE_REDIS_URL                reset a newly provisioned number's OTP send budget
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/auth"
	"pulse/services/internal/db"
	"pulse/services/internal/ids"
	"pulse/services/internal/redisx"
	"pulse/services/internal/review"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// retire soft-deletes one helper-created account and releases its phone
// number (the users.deleted_at convention every lookup already honours),
// and ends its sessions. It matches on BOTH the user id recorded by the
// simulated primary and the phone, so no other account can be affected.
func retire(pool *pgxpool.Pool) func(ctx context.Context, phone, userID string) error {
	return func(ctx context.Context, phone, userID string) error {
		uid, err := ids.ParseKind(userID, ids.User)
		if err != nil {
			return err
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)
		tag, err := tx.Exec(ctx, `UPDATE users SET phone_e164 = NULL, status = 'DELETED', deleted_at = now()
			WHERE id = $1 AND phone_e164 = $2`, uid, phone)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			if _, err := tx.Exec(ctx, `UPDATE session_families SET revoked_at = now(), revoke_reason = 'REVIEW_RESET'
				WHERE user_id = $1 AND revoked_at IS NULL`, uid); err != nil {
				return err
			}
		}
		return tx.Commit(ctx)
	}
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "pulse-review:", err)
		os.Exit(1)
	}
}

func run() error {
	if os.Getenv("PULSE_ENV") != "dev" {
		return review.ErrNotDev
	}
	api, err := url.Parse(env("PULSE_REVIEW_API", "http://127.0.0.1:8080"))
	if err != nil {
		return err
	}
	cfg := review.Config{
		Env:       os.Getenv("PULSE_ENV"),
		Password:  os.Getenv("PULSE_REVIEW_PASSWORD"),
		PublicURL: os.Getenv("PULSE_PUBLIC_URL"),
		Tunnel:    os.Getenv("PULSE_REVIEW_TUNNEL"),
		API:       api,
		StaticDir: env("PULSE_REVIEW_STATIC", "web/build"),
	}
	stateDir := env("PULSE_REVIEW_STATE_DIR", ".dev/review-public/primaries")
	cfg.KeyFile = env("PULSE_REVIEW_KEY_FILE", filepath.Join(filepath.Dir(filepath.Clean(stateDir)), "gate.key"))
	if os.Getenv("PULSE_REVIEW_AUTO_PRIMARY") == "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		pool, err := db.Open(ctx, os.Getenv("PULSE_DATABASE_URL"))
		cancel()
		if err != nil {
			return fmt.Errorf("database (needed for auto-provisioning): %w", err)
		}
		defer pool.Close()
		rctx0, rcancel0 := context.WithTimeout(context.Background(), 10*time.Second)
		rdb, err := redisx.Open(rctx0, os.Getenv("PULSE_REDIS_URL"))
		rcancel0()
		if err != nil {
			return fmt.Errorf("redis (needed for auto-provisioning): %w", err)
		}
		defer rdb.Close()
		pu, err := url.Parse(cfg.PublicURL)
		if err != nil || pu.Host == "" {
			return errors.New("PULSE_PUBLIC_URL must be scheme://host")
		}
		prov := &review.DevPrimaries{
			Bin:      env("PULSE_REVIEW_DEVPRIMARY_BIN", ".dev/bin/pulse-devprimary"),
			API:      api.String(),
			StateDir: stateDir,
			Origin:   pu.Scheme + "://" + pu.Host,
			Retire:   retire(pool),
			ResetBudget: func(ctx context.Context, phone string) error {
				return auth.ResetSendBudget(ctx, rdb, phone)
			},
			Env:  append(os.Environ(), "PULSE_DEVPRIMARY_HTU_ORIGIN="+cfg.PublicURL),
			Logf: log.Printf,
			Exists: func(ctx context.Context, phone string) (bool, error) {
				var one int
				err := pool.QueryRow(ctx, `SELECT 1 FROM users WHERE phone_e164 = $1`, phone).Scan(&one)
				if errors.Is(err, pgx.ErrNoRows) {
					return false, nil
				}
				return err == nil, err
			},
		}
		// Before serving: accounts made under another public URL can never be
		// signed into again (passkeys and the review cookie are bound to the
		// origin), so retire them and release their numbers.
		rctx, rcancel := context.WithTimeout(context.Background(), 60*time.Second)
		n, err := prov.Reconcile(rctx, os.Getenv("PULSE_REVIEW_RESET") == "1")
		rcancel()
		if err != nil {
			log.Printf("review: releasing old review numbers was incomplete: %v", err)
		}
		if n > 0 {
			log.Printf("review: retired %d review account(s) from an earlier public URL (or reset) and released their numbers", n)
		}
		cfg.Provision = prov
	}
	g, err := review.New(cfg)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: env("PULSE_REVIEW_ADDR", "127.0.0.1:8443"), Handler: g,
		ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	cert, key := os.Getenv("PULSE_REVIEW_TLS_CERT"), os.Getenv("PULSE_REVIEW_TLS_KEY")
	go func() {
		if cert != "" {
			// Local TLS (tests with a simulated public HTTPS origin); behind a
			// tunnel, TLS terminates at the tunnel and this listener is plain HTTP.
			errc <- srv.ListenAndServeTLS(cert, key)
			return
		}
		errc <- srv.ListenAndServe()
	}()
	log.Printf("pulse-review listening on %s for %s (auto primaries: %v)", srv.Addr, cfg.PublicURL, cfg.Provision != nil)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errc:
		return err
	case <-sig:
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
}
