package messaging_test

// Queue lifecycle (M12, DESIGN §17.7, §17.8, §17.12, §14.2): the reaper,
// dormancy, retention, the hourly Merkle archive, reconciliation and the
// deletion canary, all driven by the stack's test clock.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/messaging/reaper"
	"pulse/services/internal/stacktest"
)

func (e *env) tick() reaper.TickResult {
	e.T.Helper()
	res, err := e.Reaper.Tick(context.Background())
	if err != nil {
		e.T.Fatalf("tick: %v (%+v)", err, res)
	}
	return res
}

// Advancing the clock 30 days deletes undelivered content, capsules and
// pending rows and tells the sender which device never received it. The
// reaper never re-sends (INV-30).
func TestReaperExpiresAfter30DaysWithNotice(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	r := e.post(alice, body(t, conv, e.seal(alice, conv, "never read", bob), bob))
	e.Want(r, 201, "")
	mid := r.Body["message_id"].(string)
	wa := e.dial(alice) // live sender socket: the notice is pushed at once

	// Day 29: nothing is touched.
	e.Clk.Advance(29 * 24 * time.Hour)
	if res := e.tick(); res.Expiry.Expired != 0 {
		t.Fatalf("expired early: %+v", res.Expiry)
	}
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 1 {
		t.Fatal("content deleted before 30 days")
	}
	e.Clk.Advance(24*time.Hour + time.Hour)
	res := e.tick()
	if res.Expiry.Expired != 1 || res.Expiry.NoticesSent < 1 {
		t.Fatalf("expiry: %+v", res.Expiry)
	}
	for _, tbl := range []string{"queued_messages", "message_pending", "queue_expiry"} {
		if n := e.Count(`SELECT count(*) FROM ` + tbl); n != 0 {
			t.Fatalf("%s still has %d rows", tbl, n)
		}
	}
	if n := e.Count(`SELECT count(*) FROM device_inbox WHERE frame_kind = 'MESSAGE'`); n != 0 {
		t.Fatal("capsule rows kept past 30 days")
	}
	// The pushed notice names bob's device.
	f := wa.until("notice")
	var n struct {
		Kind string               `json:"kind"`
		Body reaper.ExpiredNotice `json:"body"`
	}
	mustJSON(t, f.D, &n)
	if n.Kind != "message.expired" || n.Body.MessageID != mid || n.Body.Reason != "ttl" ||
		len(n.Body.Undelivered) != 1 || n.Body.Undelivered[0].DeviceID != bob.DeviceID ||
		n.Body.Undelivered[0].UserID != bob.UserID || n.Body.AssertionID != r.Body["assertion_id"] {
		t.Fatalf("notice: %s", f.D)
	}
	// Only the sender's devices get it; bob gets nothing (no re-send).
	if c := e.Count(`SELECT count(*) FROM device_inbox WHERE device_id = $1`, uuidOf(t, bob.DeviceID)); c != 0 {
		t.Fatalf("bob has %d inbox items", c)
	}
	if c := e.Count(`SELECT next_seq FROM conversations WHERE id = $1`, uuidOf(t, conv)); c != 2 {
		t.Fatalf("next_seq = %d (re-sent?)", c)
	}
	// A second pass is a no-op (idempotent, still no re-send).
	if res := e.tick(); res.Expiry.Expired != 0 || res.Expiry.NoticesSent != 0 {
		t.Fatalf("second pass: %+v", res.Expiry)
	}
	wa.quiet("message.new", 200*time.Millisecond)
}

// seen marks a device as live now (as a reconnect would).
func (e *env) seen(acc *stacktest.Account) {
	e.T.Helper()
	if _, err := e.Pool.Exec(context.Background(), `UPDATE devices SET last_seen_at = $2 WHERE id = $1`,
		uuidOf(e.T.(*testing.T), acc.DeviceID), e.Clk.Now()); err != nil {
		e.T.Fatal(err)
	}
}

// The backstop deletes content the reaper missed (no queue_expiry row) at
// 31 days and old notices.
func TestBackstopPurgesAt31Days(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	r := e.post(alice, body(t, conv, e.seal(alice, conv, "lost index", bob), bob))
	e.Want(r, 201, "")
	if _, err := e.Pool.Exec(context.Background(), `DELETE FROM queue_expiry`); err != nil {
		t.Fatal(err)
	}
	e.Clk.Advance(30*24*time.Hour + 2*time.Hour)
	e.seen(bob) // keep bob out of dormancy: only the backstop may delete
	if res := e.tick(); res.Backstop.Content != 0 {
		t.Fatalf("backstop early: %+v", res.Backstop)
	}
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 1 {
		t.Fatal("content without an expiry row deleted before the backstop")
	}
	e.Clk.Advance(24 * time.Hour)
	e.seen(bob)
	res := e.tick()
	if res.Backstop.Content != 1 {
		t.Fatalf("backstop: %+v", res.Backstop)
	}
	if n := e.Count(`SELECT count(*) FROM queued_messages`) + e.Count(`SELECT count(*) FROM message_pending`); n != 0 {
		t.Fatal("backstop left rows")
	}
	if n := e.Count(`SELECT count(*) FROM device_inbox WHERE frame_kind = 'NOTICE' AND convert_from(inline_payload, 'UTF8') LIKE '%"reason":"backstop"%'`); n != 1 {
		t.Fatalf("backstop notices = %d", n)
	}
	// Notices are themselves deleted 31 days later.
	e.Clk.Advance(32 * 24 * time.Hour)
	e.tick()
	if n := e.Count(`SELECT count(*) FROM device_inbox`); n != 0 {
		t.Fatalf("inbox items past 31 days: %d", n)
	}
}

// After 35 days no message_assertions row remains; only the signed,
// hash-chained hourly Merkle root over it exists (INV-32).
func TestMessageAssertionsPurgedAfter35DaysRootArchived(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	r := e.post(alice, body(t, conv, e.seal(alice, conv, "audited", bob), bob))
	e.Want(r, 201, "")
	aid := uuidOf(t, r.Body["assertion_id"].(string))
	ctx := context.Background()
	var verified time.Time
	if err := e.Pool.QueryRow(ctx, `SELECT verified_at FROM message_assertions WHERE assertion_id = $1`, aid).Scan(&verified); err != nil {
		t.Fatal(err)
	}
	hour := verified.UTC().Truncate(time.Hour)
	leaves, err := reaper.HourLeaves(ctx, e.Pool, hour)
	if err != nil || len(leaves) != 1 {
		t.Fatalf("leaves: %v %d", err, len(leaves))
	}
	want, err := reaper.RootOf(leaves)
	if err != nil {
		t.Fatal(err)
	}
	// Retention is held back while the message is still queued.
	e.Clk.Advance(2 * time.Hour)
	e.tick()
	if n := e.Count(`SELECT count(*) FROM audit_merkle_roots`); n != 1 {
		t.Fatalf("archive rows = %d after the hour closed", n)
	}
	e.Clk.Advance(35*24*time.Hour - time.Hour)
	res := e.tick()
	if n := e.Count(`SELECT count(*) FROM message_assertions WHERE assertion_id = $1`, aid); n != 0 {
		t.Fatalf("message_assertions kept after 35 days (%+v)", res.Retention)
	}
	if n := e.Count(`SELECT count(*) FROM consumed_challenges`); n != 0 {
		t.Fatal("consumed challenges kept past 24 h")
	}
	entries, err := reaper.LoadArchive(ctx, e.Pool)
	if err != nil || len(entries) != 1 {
		t.Fatalf("archive: %v %d", err, len(entries))
	}
	if string(entries[0].MerkleRoot) != string(want[:]) || entries[0].LeafCount != 1 || !entries[0].HourStart.Equal(hour) {
		t.Fatalf("archived root does not match the pre-purge leaves")
	}
	if err := reaper.VerifyChain(entries, &e.ArchiveKey.PublicKey); err != nil {
		t.Fatalf("chain: %v", err)
	}
	// The archive holds no per-message data: only the root columns.
	var cols string
	_ = e.Pool.QueryRow(ctx, `SELECT string_agg(column_name, ',' ORDER BY column_name) FROM information_schema.columns
		WHERE table_name = 'audit_merkle_roots'`).Scan(&cols)
	if strings.Contains(cols, "assertion") || strings.Contains(cols, "content") {
		t.Fatalf("archive columns: %s", cols)
	}
	// WORM: the archive cannot be altered or deleted.
	for _, q := range []string{`UPDATE audit_merkle_roots SET leaf_count = 2`, `DELETE FROM audit_merkle_roots`, `TRUNCATE audit_merkle_roots`} {
		if _, err := e.Pool.Exec(ctx, q); err == nil {
			t.Fatalf("%s succeeded on the WORM archive", q)
		}
	}
	// A tampered chain fails verification.
	entries[0].MerkleRoot[0] ^= 1
	if reaper.VerifyChain(entries, &e.ArchiveKey.PublicKey) == nil {
		t.Fatal("tampered root verified")
	}
}

// A device unseen for 30 days is dormant: its queued rows are released and
// it is left out of new delivery sets; on reconnect it is reactivated, told
// to restore from a sibling, and is in the next set again.
func TestDormantDeviceLeftOutThenReactivated(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	ctx := context.Background()
	r := e.post(alice, body(t, conv, e.seal(alice, conv, "before", bob), bob))
	e.Want(r, 201, "")
	if _, err := e.Pool.Exec(ctx, `UPDATE devices SET last_seen_at = $2, created_at = $2 WHERE id = $1`,
		uuidOf(t, bob.DeviceID), e.Clk.Now().Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	res, err := e.Reaper.MarkDormant(ctx)
	if err != nil || res.MarkedDormant != 1 {
		t.Fatalf("mark dormant: %v %+v", err, res)
	}
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 0 {
		t.Fatal("content kept for a dormant-only delivery set")
	}
	r2 := e.post(alice, body(t, conv, e.seal(alice, conv, "while dormant", bob), bob))
	if r2.Status != 201 && r2.Status != 200 {
		t.Fatalf("send while dormant: %d %s", r2.Status, r2.Raw)
	}
	if n := e.Count(`SELECT count(*) FROM message_pending WHERE device_id = $1`, uuidOf(t, bob.DeviceID)); n != 0 {
		t.Fatal("dormant device in a new delivery set")
	}
	// Reconnect (same session) reactivates.
	wb := e.dial(bob)
	f := wb.until("notice")
	var n struct {
		Kind string                   `json:"kind"`
		Body reaper.ReactivatedNotice `json:"body"`
	}
	mustJSON(t, f.D, &n)
	if n.Kind != "device.reactivated" || n.Body.DeviceID != bob.DeviceID || n.Body.Action != "restore_from_sibling_or_backup" {
		t.Fatalf("reactivated notice: %s", f.D)
	}
	if c := e.Count(`SELECT count(*) FROM devices WHERE id = $1 AND dormant_since IS NULL`, uuidOf(t, bob.DeviceID)); c != 1 {
		t.Fatal("still dormant after reconnect")
	}
	r3 := e.post(alice, body(t, conv, e.seal(alice, conv, "after", bob), bob))
	e.Want(r3, 201, "")
	if c := e.Count(`SELECT count(*) FROM message_pending WHERE device_id = $1 AND message_id = $2`,
		uuidOf(t, bob.DeviceID), uuidOf(t, r3.Body["message_id"].(string))); c != 1 {
		t.Fatalf("reactivated device missing from the new delivery set: %s", r3.Raw)
	}
	if m := wb.message(); m.MessageID != r3.Body["message_id"] {
		t.Fatalf("delivered %s, want %s", m.MessageID, r3.Body["message_id"])
	}
}

// Revoking the last pending device releases the content row; revoking one
// of two keeps it for the other.
func TestRevokingLastPendingDeviceReleasesContent(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	bob2 := e.sibling(bob, "ACTIVE")
	ctx := context.Background()
	r := e.post(alice, body(t, conv, e.seal(alice, conv, "two devices", bob), bob))
	e.Want(r, 201, "")
	if n := e.Count(`SELECT count(*) FROM message_pending`); n != 2 {
		t.Fatalf("pending = %d", n)
	}
	revoke := func(a string) {
		if _, err := e.Pool.Exec(ctx, `UPDATE devices SET revoked_at = now() WHERE id = $1`, uuidOf(t, a)); err != nil {
			t.Fatal(err)
		}
	}
	revoke(bob2.DeviceID)
	if n := e.Count(`SELECT count(*) FROM queued_messages`); n != 1 {
		t.Fatal("content released while bob's device is still pending")
	}
	if n := e.Count(`SELECT count(*) FROM device_inbox WHERE device_id = $1`, uuidOf(t, bob2.DeviceID)); n != 0 {
		t.Fatal("revoked device kept inbox rows")
	}
	revoke(bob.DeviceID)
	for _, tbl := range []string{"queued_messages", "message_pending", "queue_expiry"} {
		if n := e.Count(`SELECT count(*) FROM ` + tbl); n != 0 {
			t.Fatalf("%s kept %d rows after the last pending device was revoked", tbl, n)
		}
	}
}

// injectOrphan writes a queued row whose assertion does not exist, with FK
// and trigger checks off (simulating corruption or a bypassing writer).
func (e *env) injectOrphan(t *testing.T, conv string, sender string, dev string, serverTs time.Time) {
	t.Helper()
	ctx := context.Background()
	tx, err := e.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	sealed := append([]byte{1}, make([]byte, 100)...)
	if _, err := tx.Exec(ctx, `INSERT INTO queued_messages (message_id, conversation_id, conversation_seq, sender_user_id,
		sender_device_id, assertion_id, sealed_content, content_hash, assertion_envelope, server_ts, expires_at, backstop_at)
		VALUES ($1,$2,999,$3,$4,$5,$6,sha256($6),'\x00',$7::timestamptz,$7::timestamptz + interval '30 days',$7::timestamptz + interval '31 days')`,
		ids.NewV7(serverTs), uuidOf(t, conv), uuidOf(t, sender), uuidOf(t, dev), ids.NewV7(serverTs), sealed, serverTs); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// Reconciliation fails loudly on a queued row without a valid assertion.
func TestReconciliationFailsOnOrphan(t *testing.T) {
	e := newEnv(t)
	alice, bob, conv := e.pair()
	e.Want(e.post(alice, body(t, conv, e.seal(alice, conv, "valid", bob), bob)), 201, "")
	ctx := context.Background()
	res, err := e.Reaper.Reconcile(ctx)
	if err != nil || res.Checked != 1 || len(res.Findings) != 0 {
		t.Fatalf("clean reconcile: %v %+v", err, res)
	}
	e.injectOrphan(t, conv, alice.UserID, alice.DeviceID, e.Clk.Now())
	res, err = e.Reaper.Reconcile(ctx)
	if !errors.Is(err, reaper.ErrReconciliation) || len(res.Findings) != 1 {
		t.Fatalf("orphan not flagged: %v %+v", err, res)
	}
	if _, err := e.Reaper.Tick(ctx); !errors.Is(err, reaper.ErrReconciliation) {
		t.Fatalf("tick did not fail loudly: %v", err)
	}
	// A tampered bav_receipt_sig is a finding too.
	if _, err := e.Pool.Exec(ctx, `DELETE FROM queued_messages WHERE conversation_seq = 999`); err != nil {
		t.Fatal(err)
	}
	// message_assertions is immutable for normal writers; simulate storage
	// corruption with triggers off.
	tx, err := e.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE message_assertions SET bav_receipt_sig = '\x3006020101020101'`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reaper.Reconcile(ctx); !errors.Is(err, reaper.ErrReconciliation) {
		t.Fatalf("bad receipt not flagged: %v", err)
	}
}

// The canary flags content older than TTL + 3 days.
func TestDeletionCanary(t *testing.T) {
	e := newEnv(t)
	alice, _, conv := e.pair()
	ctx := context.Background()
	if res, err := e.Reaper.Canary(ctx); err != nil || res.StaleContent != 0 {
		t.Fatalf("clean canary: %v %+v", err, res)
	}
	e.injectOrphan(t, conv, alice.UserID, alice.DeviceID, e.Clk.Now().Add(-34*24*time.Hour))
	res, err := e.Reaper.Canary(ctx)
	if !errors.Is(err, reaper.ErrDeletionCanary) || res.StaleContent != 1 {
		t.Fatalf("canary: %v %+v", err, res)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), "sealed") {
		t.Fatal("canary result carries content")
	}
}
