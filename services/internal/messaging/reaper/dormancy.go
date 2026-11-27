package reaper

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
)

// DormancyResult counts one dormancy pass.
type DormancyResult struct {
	MarkedDormant int64 `json:"marked_dormant"`
}

// MarkDormant flags every live device unseen for 30 days (§17.7). The
// devices_queue_release trigger deletes its inbox and pending rows and
// releases content it alone was holding; the delivery-set and bundle
// queries already skip dormant devices, so it is absent from new sets.
// Revoking linked devices unseen for 90 days is the stale-device job of
// M20, not this one.
func (j *Jobs) MarkDormant(ctx context.Context) (DormancyResult, error) {
	now := j.now()
	tag, err := j.d.Pool.Exec(ctx, `UPDATE devices SET dormant_since = $1
		WHERE revoked_at IS NULL AND dormant_since IS NULL
		  AND coalesce(last_seen_at, created_at) <= $2`, now, now.Add(-DormancyThreshold))
	if err != nil {
		return DormancyResult{}, err
	}
	return DormancyResult{MarkedDormant: tag.RowsAffected()}, nil
}

// ReactivatedNotice is the NOTICE a dormant device receives on reconnect.
type ReactivatedNotice struct {
	DeviceID      string `json:"device_id"`
	DormantSince  int64  `json:"dormant_since"`
	ReactivatedAt int64  `json:"reactivated_at"`
	// Messages queued while dormant were never addressed to this device;
	// it must restore history from a sibling device or a §19 backup.
	Action string `json:"action"`
}

// Touch records that a device is live (WebSocket connect). A dormant
// device is reactivated: dormant_since is cleared, so it is in delivery
// sets again from now on, and it gets a device.reactivated NOTICE telling
// it to restore from a sibling or a backup. Revoked devices are untouched.
// It returns whether the device was reactivated.
func Touch(ctx context.Context, tx pgx.Tx, dev ids.UUID, now time.Time) (bool, error) {
	var was *time.Time
	err := tx.QueryRow(ctx, `SELECT dormant_since FROM devices WHERE id = $1 AND revoked_at IS NULL FOR UPDATE`, dev).Scan(&was)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET last_seen_at = $2, dormant_since = NULL WHERE id = $1`, dev, now); err != nil {
		return false, err
	}
	if was == nil {
		return false, nil
	}
	payload := map[string]any{"kind": "device.reactivated", "body": ReactivatedNotice{
		DeviceID: ids.Wire(ids.Device, dev), DormantSince: was.UnixMilli(), ReactivatedAt: now.UnixMilli(),
		Action: "restore_from_sibling_or_backup",
	}}
	raw, err := marshal(payload)
	if err != nil {
		return false, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO device_inbox (device_id, day, item_id, frame_kind, inline_payload, created_at)
		VALUES ($1,$2,$3,'NOTICE',$4,$5)`, dev, now.Format("2006-01-02"), ids.NewV7(now), raw, now)
	return true, err
}
