package db

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Service roles created by the migrations. Each owns the write grants on
// its own tables only (DESIGN §8: only the owning service may write its
// action tables).
const (
	RoleSocial = "pulse_social"
	RoleGraph  = "pulse_graph"
)

var knownRoles = map[string]bool{RoleSocial: true, RoleGraph: true}

// SetLocalRole drops the transaction's privileges to role until commit,
// rollback or ResetRole. role must be one of the known service roles (it is
// interpolated as an identifier).
func SetLocalRole(ctx context.Context, tx pgx.Tx, role string) error {
	if !knownRoles[role] {
		return fmt.Errorf("db: unknown service role %q", role)
	}
	if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+pgx.Identifier{role}.Sanitize()); err != nil {
		return fmt.Errorf("db: set role %s: %w", role, err)
	}
	return nil
}

// ResetRole restores the session role inside tx.
func ResetRole(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "RESET ROLE"); err != nil {
		return fmt.Errorf("db: reset role: %w", err)
	}
	return nil
}

// InRole runs fn in tx with the privileges of role and restores the
// session role afterwards (so the caller's own bookkeeping, e.g. the gated
// executor's outbox insert, keeps working).
func InRole(ctx context.Context, tx pgx.Tx, role string, fn func() error) error {
	if err := SetLocalRole(ctx, tx, role); err != nil {
		return err
	}
	if err := fn(); err != nil {
		return err
	}
	return ResetRole(ctx, tx)
}

// WithRoleTx runs fn in a fresh transaction under role and commits it.
func WithRoleTx(ctx context.Context, pool *pgxpool.Pool, role string, fn func(tx pgx.Tx) error) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("db: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := SetLocalRole(ctx, tx, role); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
