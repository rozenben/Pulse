package reaper

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
)

// utcHour is the SQL expression for the UTC hour bucket of verified_at.
const utcHour = `(date_trunc('hour', verified_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')`

// archiveLock serializes archivers (one chain, no forks).
const archiveLock = 0x50554c5345 // "PULSE"

// ArchiveResult counts one archive pass.
type ArchiveResult struct {
	Hours  int `json:"hours"`
	Leaves int `json:"leaves"`
}

// Archive writes one signed, chained Merkle root per closed hour of
// message_assertions that has rows and no root yet.
func (j *Jobs) Archive(ctx context.Context) (ArchiveResult, error) {
	var res ArchiveResult
	cutoff := j.now().Add(-ArchiveGrace).Truncate(time.Hour)
	rows, err := j.d.Pool.Query(ctx, `SELECT DISTINCT `+utcHour+` AS h FROM message_assertions m
		WHERE verified_at < $1 AND NOT EXISTS (SELECT 1 FROM audit_merkle_roots r
		    WHERE r.source = $2 AND r.hour_start = `+utcHour+`)
		ORDER BY h`, cutoff, SourceMessageAssertions)
	if err != nil {
		return res, fmt.Errorf("archive scan: %w", err)
	}
	var hours []time.Time
	for rows.Next() {
		var h time.Time
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			return res, err
		}
		hours = append(hours, h.UTC())
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}
	for _, h := range hours {
		n, err := j.archiveHour(ctx, h)
		if err != nil {
			return res, fmt.Errorf("archive hour %s: %w", h.Format(time.RFC3339), err)
		}
		if n > 0 {
			res.Hours++
			res.Leaves += n
		}
	}
	return res, nil
}

// HourLeaves reads the archived view of one hour, in leaf order.
func HourLeaves(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, hour time.Time) ([]Leaf, error) {
	rows, err := q.Query(ctx, `SELECT assertion_id, batch_index, payload_hash, content_hash, bav_receipt_sig, verified_at
		FROM message_assertions WHERE verified_at >= $1 AND verified_at < $2
		ORDER BY verified_at, assertion_id, batch_index`, hour, hour.Add(time.Hour))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Leaf
	for rows.Next() {
		var (
			aid ids.UUID
			l   Leaf
		)
		if err := rows.Scan(&aid, &l.BatchIndex, &l.Digest, &l.ContentHash, &l.BavReceiptSig, &l.VerifiedAt); err != nil {
			return nil, err
		}
		l.AssertionID = ids.Wire(ids.Assertion, aid)
		out = append(out, l)
	}
	return out, rows.Err()
}

func (j *Jobs) archiveHour(ctx context.Context, hour time.Time) (int, error) {
	n := 0
	err := j.tx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(archiveLock)); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_merkle_roots WHERE source = $1 AND hour_start = $2)`,
			SourceMessageAssertions, hour).Scan(&exists); err != nil || exists {
			return err
		}
		leaves, err := HourLeaves(ctx, tx, hour)
		if err != nil || len(leaves) == 0 {
			return err
		}
		root, err := RootOf(leaves)
		if err != nil {
			return err
		}
		e := ArchiveEntry{Seq: 1, Source: SourceMessageAssertions, HourStart: hour, LeafCount: len(leaves),
			MerkleRoot: root[:], PrevEntryHash: make([]byte, 32)}
		var lastSeq int64
		var lastHash []byte
		err = tx.QueryRow(ctx, `SELECT seq, entry_hash FROM audit_merkle_roots ORDER BY seq DESC LIMIT 1`).Scan(&lastSeq, &lastHash)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return err
		default:
			e.Seq, e.PrevEntryHash = lastSeq+1, lastHash
		}
		h, err := ComputeEntryHash(e)
		if err != nil {
			return err
		}
		sig, err := ecdsa.SignASN1(rand.Reader, j.d.ArchiveKey, h[:])
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO audit_merkle_roots (seq, source, hour_start, leaf_count, merkle_root,
			prev_entry_hash, entry_hash, signature, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			e.Seq, e.Source, e.HourStart, e.LeafCount, e.MerkleRoot, e.PrevEntryHash, h[:], sig, j.now()); err != nil {
			return err
		}
		n = len(leaves)
		return nil
	})
	return n, err
}

// LoadArchive returns the whole archive chain in seq order.
func LoadArchive(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) ([]ArchiveEntry, error) {
	rows, err := q.Query(ctx, `SELECT seq, source, hour_start, leaf_count, merkle_root, prev_entry_hash, entry_hash, signature
		FROM audit_merkle_roots ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ArchiveEntry
	for rows.Next() {
		var e ArchiveEntry
		if err := rows.Scan(&e.Seq, &e.Source, &e.HourStart, &e.LeafCount, &e.MerkleRoot, &e.PrevEntryHash,
			&e.EntryHash, &e.Signature); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RetentionResult counts one purge pass.
type RetentionResult struct {
	MessageAssertions  int64 `json:"message_assertions"`
	ConsumedChallenges int64 `json:"consumed_challenges"`
	IdempotencyRecords int64 `json:"idempotency_records"`
	GraceResults       int64 `json:"grace_results"`
	SendResults        int64 `json:"send_results"`
	UnarchivedHeldBack int   `json:"unarchived_held_back"`
	ReferencedHeldBack int   `json:"referenced_held_back"`
}

// Purge deletes records past their retention (§17.8):
//   - message_send_results (the stored idempotent result), consumed
//     challenges and idempotency records after 24 h;
//   - message_assertions after 35 days, but only rows whose hour already
//     has an archived Merkle root and that no queued row still references
//     (the latter cannot happen after the 31-day backstop; such rows are
//     counted and also caught by the canary).
func (j *Jobs) Purge(ctx context.Context) (RetentionResult, error) {
	var res RetentionResult
	now := j.now()
	day := now.Add(-ConsumedRecordTTL)
	for _, p := range []struct {
		q   string
		dst *int64
	}{
		{`DELETE FROM message_send_results WHERE server_ts <= $1`, &res.SendResults},
		{`DELETE FROM consumed_challenges WHERE consumed_at <= $1`, &res.ConsumedChallenges},
		{`DELETE FROM assertion_idempotency WHERE created_at <= $1`, &res.IdempotencyRecords},
		{`DELETE FROM grace_assertion_results WHERE created_at <= $1`, &res.GraceResults},
	} {
		tag, err := j.d.Pool.Exec(ctx, p.q, day)
		if err != nil {
			return res, fmt.Errorf("%s: %w", p.q, err)
		}
		*p.dst = tag.RowsAffected()
	}
	cut := now.Add(-MessageAssertionTTL)
	tag, err := j.d.Pool.Exec(ctx, `DELETE FROM message_assertions m
		WHERE verified_at <= $1
		  AND EXISTS (SELECT 1 FROM audit_merkle_roots r WHERE r.source = $2 AND r.hour_start = `+utcHour+`)
		  AND NOT EXISTS (SELECT 1 FROM queued_messages q WHERE q.assertion_id = m.assertion_id AND q.batch_index = m.batch_index)
		  AND NOT EXISTS (SELECT 1 FROM message_send_results s WHERE s.assertion_id = m.assertion_id AND s.batch_index = m.batch_index)`,
		cut, SourceMessageAssertions)
	if err != nil {
		return res, fmt.Errorf("purge message_assertions: %w", err)
	}
	res.MessageAssertions = tag.RowsAffected()
	if err := j.d.Pool.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM audit_merkle_roots r WHERE r.source = $2 AND r.hour_start = `+utcHour+`)),
		count(*) FILTER (WHERE EXISTS (SELECT 1 FROM queued_messages q WHERE q.assertion_id = m.assertion_id))
		FROM message_assertions m WHERE verified_at <= $1`, cut, SourceMessageAssertions).
		Scan(&res.UnarchivedHeldBack, &res.ReferencedHeldBack); err != nil {
		return res, err
	}
	return res, nil
}
