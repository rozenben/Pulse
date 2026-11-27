package gated

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// GraceVerifier is the BAV surface for grace chains (bavclient.Client).
type GraceVerifier interface {
	VerifyGrace(ctx context.Context, envelope []byte, exp bavclient.GraceExpected) (*bavclient.Outcome, error)
	EndGrace(ctx context.Context, r bavclient.GraceEndRequest) ([]bavclient.EndedChain, error)
}

// GraceAction is one MESSAGE_SEND_GRACE frame as prepared by messaging.
type GraceAction struct {
	Principal session.Principal
	// Envelope is the raw grace_assertion member as received.
	Envelope json.RawMessage
	// Server-derived expectation.
	ConversationID string
	ContentHash    string
	SealedLen      int
	WSConnectionID string
	Authorize      func(ctx context.Context) error
	RateLimits     []RateRule
	Persist        func(ctx context.Context, tx pgx.Tx, v *Verified) (*Result, error)
	Lookup         func(ctx context.Context, q Querier, v *Verified) (*Result, bool, error)
	Event          func(v *Verified, r *Result) *Event
}

func (e *Executor) graceVerifier() (GraceVerifier, error) {
	gv, ok := e.BAV.(GraceVerifier)
	if !ok || e.VToken == nil {
		return nil, problem.New(problem.BAVUnavailable, "no grace verifier configured")
	}
	return gv, nil
}

// RunGrace executes a grace frame through the same write-path contract as
// Run: authorization, rate limits (counted against MESSAGE_SEND), the BAV
// grace checks, then one transaction that re-verifies the token against
// the locally recomputed GA digest. Any failure, including one before the
// BAV is called or after it accepted, ends the session credential's chain
// (INV-24): a chain never survives a rejected grace message.
func (e *Executor) RunGrace(ctx context.Context, a GraceAction) (*Response, error) {
	resp, err := e.runGrace(ctx, a)
	if err != nil && a.Principal.CredentialID != (ids.UUID{}) {
		if _, endErr := e.EndGrace(ctx, bavclient.GraceEndRequest{
			CredentialID: ids.Wire(ids.Credential, a.Principal.CredentialID), Reason: "grace_rejected",
		}); endErr != nil {
			log.Printf("gated: end grace after rejection: %v", endErr)
		}
	}
	return resp, err
}

func (e *Executor) runGrace(ctx context.Context, a GraceAction) (*Response, error) {
	if len(a.Envelope) == 0 || string(a.Envelope) == "null" {
		return nil, problem.New(problem.AssertionRequired, "grace_assertion is required")
	}
	if a.Persist == nil {
		return nil, errors.New("gated: Persist is required")
	}
	if a.Principal.Scope != session.ScopeSession || !a.Principal.HasUser() {
		return nil, problem.New(problem.SessionInvalid, "a session is required")
	}
	if a.WSConnectionID == "" {
		return nil, problem.New(problem.GraceNotActive, "grace messages are WebSocket-only")
	}
	gv, err := e.graceVerifier()
	if err != nil {
		return nil, err
	}
	if a.Authorize != nil {
		if err := a.Authorize(ctx); err != nil {
			return nil, err
		}
	}
	for _, rr := range a.RateLimits {
		if e.Limiter == nil {
			return nil, problem.New(problem.BAVUnavailable, "rate limiter unavailable")
		}
		if err := e.Limiter.Check(ctx, rr.Limit, rr.Subject, rr.Cost); err != nil {
			return nil, err
		}
	}
	exp := bavclient.GraceExpected{
		UserID:         ids.Wire(ids.User, a.Principal.UserID),
		DeviceID:       ids.Wire(ids.Device, a.Principal.DeviceID),
		SessionID:      ids.Wire(ids.Session, a.Principal.FamilyID),
		ConversationID: a.ConversationID, ContentHash: a.ContentHash,
		WSConnectionID: a.WSConnectionID, SealedLen: a.SealedLen,
	}
	out, err := gv.VerifyGrace(ctx, a.Envelope, exp)
	if err != nil {
		return nil, bavProblem(err)
	}
	digest, err := bavclient.GraceDigest(a.Envelope)
	if err != nil {
		return nil, bavProblem(err)
	}
	_, au, err := ids.Parse(out.Result.AssertionID)
	if err != nil {
		return nil, problem.New(problem.BAVUnavailable, "verdict has a malformed assertion id")
	}
	v := &Verified{
		AssertionID: out.Result.AssertionID, AssertionUUID: au, Digest: digest,
		ActionType: bavclient.GraceActionType, UserID: exp.UserID, DeviceID: out.Result.DeviceID,
		CredentialID: out.Result.CredentialID, BatchSize: 1, Receipts: out.Result.Receipts,
		Replayed: out.Replayed, Outcome: out, token: out.Token,
	}
	res, err := e.persistOrReplay(ctx, Action{ActionType: v.ActionType, Persist: a.Persist,
		Lookup: a.Lookup, Event: a.Event}, v)
	if err != nil {
		return nil, err
	}
	return e.respond(v, res), nil
}

// EndGrace ends matching grace chains in the BAV. Callers use it for the
// server-enforced chain enders (socket close, policy change, block,
// grace.end, failed anchor persistence).
func (e *Executor) EndGrace(ctx context.Context, r bavclient.GraceEndRequest) ([]bavclient.EndedChain, error) {
	gv, err := e.graceVerifier()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	return gv.EndGrace(ctx, r)
}
