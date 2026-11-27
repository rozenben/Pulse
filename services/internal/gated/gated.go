// Package gated is the single implementation of the DESIGN §8.4 write-path
// contract. Every domain service that commits a gated action (the eight
// action types and the management assertions) calls Executor.Run, which
// performs, in order:
//
//  1. session checks and the domain's own authorization (Action.Authorize);
//  2. the domain's canonical recomputation (Action.Target/ContentHash/Items
//     are derived by the domain from the received bytes, never copied from
//     the client's signed payload);
//  3. rate limits, then BAV.VerifyAndConsume with that expectation;
//  4. one database transaction that re-verifies the 5-second verification
//     token against the digest recomputed here (INV-42), checks that the
//     BAV's assertion rows exist for that digest, runs Action.Persist and
//     writes the event to the transactional outbox;
//  5. publishing the event to Redis Streams after commit.
//
// A failure after step 3 leaves the challenge burned: the client must fetch
// a new challenge and prompt again (§8.4). An identical retry (same digest)
// returns the original result if the domain row was committed; otherwise it
// is refused with 409 CHALLENGE_ALREADY_USED, because no code path, not
// even Pulse's own retry logic, may re-use a consumed assertion.
package gated

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/clock"
	"pulse/services/internal/events"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
	"pulse/services/internal/session"
)

// Verifier is the BAV surface the write path needs (bavclient.Client).
type Verifier interface {
	VerifyAndConsume(ctx context.Context, envelope []byte, exp bavclient.Expected) (*bavclient.Outcome, error)
}

// RateRule is one bucket checked before the BAV is called.
type RateRule struct {
	Limit   ratelimit.Limit
	Subject string
	Cost    int
}

// Result is what a domain Persist (or Lookup) returns.
type Result struct {
	// Status is the HTTP status of a fresh success (default 201).
	Status int
	// ResourceID is back-filled into the assertion rows (resource_id).
	ResourceID string
	// Body is the domain response; assertion_id and next_challenge are added.
	Body map[string]any
}

// Event is a domain event written to the outbox with the row.
type Event struct {
	Stream string
	Type   string
	Data   any
}

// Action is one gated request as prepared by a domain service.
type Action struct {
	Principal session.Principal
	// ActionType is the endpoint's action type (or mgmt type), never the
	// client's claim.
	ActionType string
	// Envelope is the raw `action_assertion` member as received.
	Envelope json.RawMessage
	// Target and ContentHash (single) or Items (batch) are server-derived.
	Target      *bavclient.Target
	ContentHash string
	Items       []bavclient.ExpectedItem
	// NoSession is set only for ONBOARDING_VETO (digest §4.2 step 2).
	NoSession bool
	// Authorize runs before the BAV (membership, blocks, visibility).
	Authorize func(ctx context.Context) error
	// RateLimits are checked before the BAV (fail closed on Redis errors).
	RateLimits []RateRule
	// Persist writes the domain row(s) referencing v.AssertionUUID inside tx.
	Persist func(ctx context.Context, tx pgx.Tx, v *Verified) (*Result, error)
	// Lookup returns the committed result of a previous identical request
	// (found=false if the domain row does not exist).
	Lookup func(ctx context.Context, q Querier, v *Verified) (res *Result, found bool, err error)
	// Event builds the domain event (optional).
	Event func(v *Verified, r *Result) *Event
	// WSConnectionID is set when an anchor MESSAGE_SEND arrived on a
	// WebSocket; only then can it carry a grace grant (INV-24).
	WSConnectionID string
}

// Querier is the read surface shared by pgxpool.Pool and pgx.Tx.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Verified is a BAV verdict whose token has been checked. It is created
// only by the Executor; its token is re-verified at commit.
type Verified struct {
	AssertionID   string
	AssertionUUID ids.UUID
	Digest        string
	ActionType    string
	UserID        string
	DeviceID      string
	CredentialID  string
	BatchSize     int
	Receipts      []bavclient.Receipt
	Replayed      bool
	Outcome       *bavclient.Outcome

	token string
}

// Response is a gated success.
type Response struct {
	Status int
	Body   map[string]any
}

// Executor runs the write-path contract.
type Executor struct {
	Pool    *pgxpool.Pool
	BAV     Verifier
	VToken  *ecdsa.PublicKey
	Caller  string
	Clock   clock.Clock
	Limiter *ratelimit.Limiter
	Bus     events.Publisher
}

func (e *Executor) now() time.Time {
	if e.Clock == nil {
		return time.Now()
	}
	return e.Clock.Now()
}

// messageTypes are stored by the BAV in message_assertions (D-25).
var messageTypes = map[string]bool{"MESSAGE_SEND": true, "MESSAGE_SEND_GRACE": true}

// Run executes a gated action end to end.
func (e *Executor) Run(ctx context.Context, a Action) (*Response, error) {
	if len(a.Envelope) == 0 || string(a.Envelope) == "null" {
		return nil, problem.New(problem.AssertionRequired, "action_assertion is required")
	}
	if a.ActionType == "" || a.Persist == nil {
		return nil, errors.New("gated: ActionType and Persist are required")
	}
	if !a.NoSession && (a.Principal.Scope != session.ScopeSession || !a.Principal.HasUser()) {
		return nil, problem.New(problem.SessionInvalid, "a session is required")
	}
	if e.BAV == nil || e.VToken == nil {
		return nil, problem.New(problem.BAVUnavailable, "no verifier configured")
	}
	// Step 1: domain authorization.
	if a.Authorize != nil {
		if err := a.Authorize(ctx); err != nil {
			return nil, err
		}
	}
	// Step 3a: rate limits (before the challenge is burned).
	for _, rr := range a.RateLimits {
		if e.Limiter == nil {
			return nil, problem.New(problem.BAVUnavailable, "rate limiter unavailable")
		}
		if err := e.Limiter.Check(ctx, rr.Limit, rr.Subject, rr.Cost); err != nil {
			return nil, err
		}
	}
	// Step 3b: BAV.VerifyAndConsume with the server-derived expectation.
	exp := bavclient.Expected{ActionType: a.ActionType, Target: a.Target, ContentHash: a.ContentHash,
		Items: a.Items, WSConnectionID: a.WSConnectionID}
	if a.Principal.HasUser() {
		exp.UserID = ids.Wire(ids.User, a.Principal.UserID)
		exp.DeviceID = ids.Wire(ids.Device, a.Principal.DeviceID)
		exp.SessionID = ids.Wire(ids.Session, a.Principal.FamilyID)
	}
	out, err := e.BAV.VerifyAndConsume(ctx, a.Envelope, exp)
	if err != nil {
		return nil, bavProblem(err)
	}
	v, err := e.verdict(a.Envelope, exp, out)
	if err != nil {
		return nil, err
	}
	res, err := e.persistOrReplay(ctx, a, v)
	if err != nil {
		if bavclient.ParseGrant(out.Grace) != nil {
			// The anchor never committed: its grant must not outlive it.
			if _, endErr := e.EndGrace(ctx, bavclient.GraceEndRequest{
				CredentialID: out.Result.CredentialID, Reason: "anchor_not_committed"}); endErr != nil {
				log.Printf("gated: end grace of uncommitted anchor: %v", endErr)
			}
		}
		return nil, withNextChallenge(err, out)
	}
	return e.respond(v, res), nil
}

// verdict turns a BAV outcome into a Verified, checking the token once.
func (e *Executor) verdict(envelope []byte, exp bavclient.Expected, out *bavclient.Outcome) (*Verified, error) {
	if out == nil {
		return nil, problem.New(problem.BAVUnavailable, "empty verdict")
	}
	digest, err := bavclient.AssertionDigest(envelope)
	if err != nil {
		return nil, bavProblem(err)
	}
	_, au, err := ids.Parse(out.Result.AssertionID)
	if err != nil {
		return nil, problem.New(problem.BAVUnavailable, "verdict has a malformed assertion id")
	}
	userID := exp.UserID
	if userID == "" {
		userID = out.Result.UserID
	}
	v := &Verified{
		AssertionID: out.Result.AssertionID, AssertionUUID: au, Digest: digest,
		ActionType: exp.ActionType, UserID: userID, DeviceID: out.Result.DeviceID,
		CredentialID: out.Result.CredentialID, BatchSize: out.Result.BatchSize,
		Receipts: out.Result.Receipts, Replayed: out.Replayed, Outcome: out, token: out.Token,
	}
	if v.BatchSize < 1 {
		v.BatchSize = 1
	}
	return v, nil
}

func (e *Executor) persistOrReplay(ctx context.Context, a Action, v *Verified) (*Result, error) {
	if v.Replayed {
		if a.Lookup != nil {
			res, found, err := a.Lookup(ctx, e.Pool, v)
			if err != nil {
				return nil, err
			}
			if found {
				return res, nil
			}
		}
		// The assertion was consumed but its domain row never committed:
		// it may not be used again (§8.4). Prompt for a new challenge.
		return nil, problem.New(problem.ChallengeAlreadyUsed,
			"assertion already consumed without a committed result; request a new challenge")
	}
	return e.Commit(ctx, v, a.Persist, a.Event)
}

// Commit runs persist in one transaction that first re-verifies v's token
// against v.Digest and checks the BAV's assertion rows. Nothing commits if
// the token is missing, expired, or bound to another digest, caller, user,
// action type, device or assertion (INV-1, INV-42).
func (e *Executor) Commit(ctx context.Context, v *Verified,
	persist func(context.Context, pgx.Tx, *Verified) (*Result, error),
	event func(*Verified, *Result) *Event) (*Result, error) {
	if err := e.checkToken(v); err != nil {
		return nil, err
	}
	tx, err := e.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return nil, fmt.Errorf("gated: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := e.checkAssertionRows(ctx, tx, v); err != nil {
		return nil, err
	}
	res, err := persist(ctx, tx, v)
	if err != nil {
		return nil, err
	}
	if res == nil {
		res = &Result{}
	}
	if res.ResourceID != "" {
		if err := backfill(ctx, tx, v, res.ResourceID); err != nil {
			return nil, err
		}
	}
	var outboxID int64
	var ev *Event
	if event != nil {
		ev = event(v, res)
	}
	if ev != nil {
		if outboxID, err = insertOutbox(ctx, tx, v, ev, e.now()); err != nil {
			return nil, err
		}
	}
	// The token must still be valid at commit time (5 s lifetime).
	if err := e.checkToken(v); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("gated: commit: %w", err)
	}
	if ev != nil {
		e.publish(ctx, outboxID, v, ev)
	}
	return res, nil
}

func (e *Executor) checkToken(v *Verified) error {
	if v == nil || v.token == "" {
		return problem.New(problem.BAVUnavailable, "no verification token")
	}
	claims, err := bavclient.VerifyToken(e.VToken, v.token, bavclient.Binding{
		Digest: v.Digest, Aud: e.Caller, UserID: v.UserID, ActionType: v.ActionType,
		DeviceID: v.DeviceID, CredentialID: v.CredentialID,
	}, e.now())
	if err != nil {
		return problem.New(problem.BAVUnavailable, "verification token rejected")
	}
	if claims.AssertionID != v.AssertionID {
		return problem.New(problem.BAVUnavailable, "verification token bound to another assertion")
	}
	return nil
}

// checkAssertionRows requires the BAV-written rows for this exact digest.
func (e *Executor) checkAssertionRows(ctx context.Context, tx pgx.Tx, v *Verified) error {
	table := "action_assertions"
	if messageTypes[v.ActionType] {
		table = "message_assertions"
	}
	digest, err := rawHash(v.Digest)
	if err != nil {
		return problem.New(problem.BAVUnavailable, "bad digest")
	}
	_, uid, err := ids.Parse(v.UserID)
	if err != nil {
		return problem.New(problem.BAVUnavailable, "bad user id")
	}
	var n int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM `+table+`
		WHERE assertion_id = $1 AND payload_hash = $2 AND user_id = $3 AND action_type = $4`,
		v.AssertionUUID, digest, uid, v.ActionType).Scan(&n)
	if err != nil {
		return fmt.Errorf("gated: assertion rows: %w", err)
	}
	if n != v.BatchSize {
		return problem.New(problem.BAVUnavailable, "assertion record missing for verified digest")
	}
	return nil
}

func backfill(ctx context.Context, tx pgx.Tx, v *Verified, resourceID string) error {
	table := "action_assertions"
	if messageTypes[v.ActionType] {
		table = "message_assertions"
	}
	_, err := tx.Exec(ctx, `UPDATE `+table+` SET resource_id = $2
		WHERE assertion_id = $1 AND resource_id IS NULL`, v.AssertionUUID, resourceID)
	if err != nil {
		return fmt.Errorf("gated: backfill resource_id: %w", err)
	}
	return nil
}

func (e *Executor) respond(v *Verified, res *Result) *Response {
	body := map[string]any{}
	for k, val := range res.Body {
		body[k] = val
	}
	body["assertion_id"] = v.AssertionID
	if v.Outcome != nil && v.Outcome.NextChallenge != nil {
		body["next_challenge"] = v.Outcome.NextChallenge
	}
	if v.Replayed {
		body["replayed"] = true
	}
	if v.ActionType == "MESSAGE_SEND" || v.ActionType == bavclient.GraceActionType {
		// The anchor's grant (or the chain status after a grace message);
		// null when no grant was made (INV-22).
		var g *bavclient.GraceGrant
		if v.Outcome != nil {
			g = bavclient.ParseGrant(v.Outcome.Grace)
		}
		body["grace"] = g
	}
	st := res.Status
	if st == 0 {
		st = http.StatusCreated
	}
	return &Response{Status: st, Body: body}
}

// bavProblem maps a bavclient error to a problem; anything unexpected is
// BAV_UNAVAILABLE (fail closed).
func bavProblem(err error) error {
	if be := bavclient.AsError(err); be != nil {
		p := problem.New(problem.Code(be.Code), "%s", be.Detail)
		if p.Status == http.StatusInternalServerError && be.Code != string(problem.Internal) {
			p.Status = be.Status
		}
		return p
	}
	if p, ok := problem.As(err); ok {
		return p
	}
	log.Printf("gated: verifier error: %v", err)
	return problem.New(problem.BAVUnavailable, "verifier unavailable")
}

// withNextChallenge attaches the fresh challenge to a post-BAV failure so
// the client can prompt again without a round trip.
func withNextChallenge(err error, out *bavclient.Outcome) error {
	p, ok := problem.As(err)
	if !ok {
		log.Printf("gated: persistence failed after BAV OK: %v", err)
		p = problem.New(problem.Internal, "write failed after verification; request a new challenge")
	} else {
		cp := *p
		p = &cp
	}
	if p.Extra == nil {
		p.Extra = map[string]any{}
	}
	p.Extra["challenge_consumed"] = true
	if out != nil && out.NextChallenge != nil {
		p.Extra["next_challenge"] = out.NextChallenge
	}
	return p
}
