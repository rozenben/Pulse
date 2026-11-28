package auth

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

// lockAccountAndSigner serializes device-set changes for one account and
// re-validates the signing credential under that lock.
//
// The BAV's verdict (and the session check) were taken before this
// transaction began, against a status cache of up to 5 s. A concurrent
// DEVICE_REVOKE or PRIMARY_TRANSFER that ended the signer may have committed
// in between. Without this re-check the ended credential would still
// activate a device or revoke another one, and the append-only ledger would
// gain an entry signed by a credential that was no longer live at that
// position, which every peer's verifier rejects permanently (INV-11,
// INV-15, INV-20).
//
// It takes users FOR UPDATE first, then the signer's credential and device
// rows; every device-set change in this package uses the same order.
// Nothing has been written when it fails.
func lockAccountAndSigner(ctx context.Context, tx pgx.Tx, user, signer ids.UUID, needPrimary, refuseFrozen bool) error {
	var frozen *time.Time
	if err := tx.QueryRow(ctx, `SELECT frozen_at FROM users WHERE id = $1 FOR UPDATE`, user).Scan(&frozen); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return problem.New(problem.SessionInvalid, "no such account")
		}
		return err
	}
	if refuseFrozen && frozen != nil {
		return problem.New(problem.AccountFrozen, "account is frozen")
	}
	var status string
	var role *string
	var devRevoked *time.Time
	err := tx.QueryRow(ctx, `SELECT c.status, c.role, d.revoked_at FROM credentials c
		JOIN devices d ON d.id = c.device_id
		WHERE c.id = $1 AND c.user_id = $2 FOR UPDATE OF c, d`, signer, user).Scan(&status, &role, &devRevoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return problem.New(problem.CredentialRevoked, "signing credential is not part of this account")
	}
	if err != nil {
		return err
	}
	switch status {
	case "ACTIVE":
	case "PROBATION":
		return problem.New(problem.ProbationRestricted, "a credential in probation cannot change the device set")
	case "PENDING", "HOLD":
		return problem.New(problem.CredentialOnHold, "signing credential is not approved")
	default: // REVOKED, FROZEN, INVALIDATED
		return problem.New(problem.CredentialRevoked, "signing credential is %s", status)
	}
	if devRevoked != nil {
		return problem.New(problem.CredentialRevoked, "signing device is revoked")
	}
	if needPrimary && (role == nil || *role != "PRIMARY") {
		return problem.New(problem.RoleNotPermitted, "only the primary device can link devices or transfer primary")
	}
	return nil
}
