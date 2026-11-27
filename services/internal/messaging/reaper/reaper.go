// Package reaper runs the time-driven jobs of the store-and-forward queue
// (DESIGN §17.7, §17.8, §17.12, §14.2) so the server holds nothing past the
// §17 limits:
//
//   - Expiry (30 days): for each message whose queue_expiry hour has
//     passed and whose content still exists, read the remaining pending
//     devices, delete content, capsules and pending rows, and queue a
//     message.expired NOTICE to the sender's devices naming the devices that
//     never received it. It never re-sends (INV-30).
//   - Backstop (31 days): deletes any content the reaper missed, NOTICE and
//     CONTROL items older than 31 days and queue_expiry rows past 32 days
//     (the ScyllaDB table TTLs of §17.12).
//   - Dormancy: devices unseen for 30 days get dormant_since; the
//     devices_queue_release trigger (migration 0008) deletes their inbox
//     and pending rows and releases content they alone were holding. Touch
//     reactivates a device on reconnect.
//   - Retention: consumed challenges, idempotency records and send results
//     after 24 h; message_assertions after 35 days, and only once the hour
//     they belong to has an archived Merkle root (INV-32).
//   - Archive: an hourly, hash-chained, signed Merkle root over
//     message_assertions written to audit_merkle_roots (WORM stand-in).
//   - Reconciliation: every queued_messages row must resolve to a valid
//     message_assertions row (same content hash, sender, conversation and a
//     verifying bav_receipt_sig). Orphans fail the job loudly.
//   - Canary: content older than the TTL plus 3 days means deletion is not
//     happening; it fails loudly too.
//
// Every job takes time from the injected clock, so tests (and the dev-only
// clock-advance endpoint) move through 35 days deterministically.
package reaper

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/clock"
	"pulse/services/internal/events"
	"pulse/services/internal/ids"
)

// Retention parameters (digest §6, §12).
const (
	QueueTTL            = 30 * 24 * time.Hour
	QueueBackstop       = 31 * 24 * time.Hour
	ExpiryRowTTL        = 32 * 24 * time.Hour
	DormancyThreshold   = 30 * 24 * time.Hour
	MessageAssertionTTL = 35 * 24 * time.Hour
	ConsumedRecordTTL   = 24 * time.Hour
	CanarySlack         = 3 * 24 * time.Hour
	// ArchiveGrace keeps the archiver off the hour that has just closed
	// for a minute, so a row stamped right at the boundary is never missed.
	ArchiveGrace = time.Minute
	batchLimit   = 1000
)

// Notifier is told about a NOTICE item queued for a device, so a connected
// device gets it at once (the messaging service pushes it over the socket).
type Notifier func(ctx context.Context, device, itemID ids.UUID)

// Deps wires the jobs.
type Deps struct {
	Pool  *pgxpool.Pool
	Clock clock.Clock
	// ArchiveKey signs every archived Merkle root (KMS stand-in, the
	// audit-archive key from the software keystore). Required.
	ArchiveKey *ecdsa.PrivateKey
	// ReceiptKeys verify bav_receipt_sig during reconciliation (the
	// published BAV receipt key and its rotation history). Required.
	ReceiptKeys []*ecdsa.PublicKey
	// Notify pushes freshly queued notices (optional).
	Notify Notifier
	// Bus receives security alerts (reconciliation orphans, canary);
	// optional, the job error is the primary signal.
	Bus events.Publisher
}

// Jobs runs the queue lifecycle jobs.
type Jobs struct {
	d Deps
}

// New validates deps.
func New(d Deps) (*Jobs, error) {
	if d.Pool == nil || d.Clock == nil || d.ArchiveKey == nil || len(d.ReceiptKeys) == 0 {
		return nil, errors.New("reaper: Pool, Clock, ArchiveKey and ReceiptKeys are required")
	}
	return &Jobs{d: d}, nil
}

// SetNotifier installs the notice push hook (wired after the messaging
// service exists).
func (j *Jobs) SetNotifier(n Notifier) { j.d.Notify = n }

func (j *Jobs) now() time.Time { return j.d.Clock.Now().UTC().Truncate(time.Microsecond) }

func (j *Jobs) tx(ctx context.Context, f func(pgx.Tx) error) error {
	tx, err := j.d.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// TickResult summarizes one pass of every job.
type TickResult struct {
	Expiry      ExpiryResult    `json:"expiry"`
	Backstop    BackstopResult  `json:"backstop"`
	Dormancy    DormancyResult  `json:"dormancy"`
	Archive     ArchiveResult   `json:"archive"`
	Retention   RetentionResult `json:"retention"`
	Reconcile   ReconcileResult `json:"reconcile"`
	Canary      CanaryResult    `json:"canary"`
	Errors      []string        `json:"errors,omitempty"`
	CompletedAt int64           `json:"completed_at"`
}

// Tick runs every job once, in dependency order: expiry before the
// backstop (so senders get their notice), dormancy, archive before the
// purge (no assertion row is deleted before its hour root exists), then
// reconciliation and the canary. Every job runs even if an earlier one
// failed; the joined error reports all failures.
func (j *Jobs) Tick(ctx context.Context) (TickResult, error) {
	var res TickResult
	var errs []error
	note := func(name string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", name, err))
		}
	}
	var err error
	res.Expiry, err = j.Expire(ctx)
	note("expiry", err)
	res.Backstop, err = j.Backstop(ctx)
	note("backstop", err)
	res.Dormancy, err = j.MarkDormant(ctx)
	note("dormancy", err)
	res.Archive, err = j.Archive(ctx)
	note("archive", err)
	res.Retention, err = j.Purge(ctx)
	note("retention", err)
	res.Reconcile, err = j.Reconcile(ctx)
	note("reconcile", err)
	res.Canary, err = j.Canary(ctx)
	note("canary", err)
	res.CompletedAt = j.now().UnixMilli()
	return res, errors.Join(errs...)
}

// Run calls Tick every interval until ctx ends. Failures are logged loudly
// (and the reconciliation/canary alerts are on the security stream).
func (j *Jobs) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := j.Tick(ctx); err != nil && ctx.Err() == nil {
				log.Printf("reaper: SECURITY: queue lifecycle tick failed: %v", err)
			}
		}
	}
}

// alert publishes a security event (identifiers only, INV-43).
func (j *Jobs) alert(ctx context.Context, typ string, data []byte) {
	if j.d.Bus == nil {
		return
	}
	if _, err := j.d.Bus.Publish(ctx, events.StreamSecurity, events.Event{Type: typ, Data: data}); err != nil {
		log.Printf("reaper: publish %s: %v", typ, err)
	}
}
