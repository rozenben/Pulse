package grace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/bavclient"
	"pulse/services/internal/gated"
	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/jcs"
	"pulse/services/internal/problem"
	"pulse/services/internal/session"
)

// Scope names besides a conversation id.
const (
	ScopeDefault   = "default"
	ScopeSenderCap = "sender_cap"
)

// PolicyBody is the POST /v1/grace/policy body.
type PolicyBody struct {
	Scope         string          `json:"scope"`
	X             *int            `json:"x"`
	Y             *int            `json:"y"`
	PolicyVersion *int64          `json:"policy_version"`
	Assertion     json.RawMessage `json:"action_assertion"`
}

// policyReq is a validated policy change.
type policyReq struct {
	scopeWire string   // "default", "sender_cap" or cnv_…
	scopeDB   string   // "default", "sender_cap" or the conversation UUID
	conv      ids.UUID // zero unless a chat scope
	x, y      int
	version   int64
	record    []byte // JCS({conversation_id, x, y, policy_version})
}

// ContentHash returns the GRACE_POLICY_SET content hash for a scope (the
// wire conversation id, "default" or "sender_cap") and returns the signed
// record it hashes (digest §3.3).
func ContentHash(scope string, x, y int, version int64) (string, []byte, error) {
	raw, err := json.Marshal(map[string]any{"conversation_id": scope, "x": x, "y": y, "policy_version": version})
	if err != nil {
		return "", nil, err
	}
	rec, err := jcs.Transform(raw)
	if err != nil {
		return "", nil, err
	}
	h := sha256.Sum256(rec)
	return "sha256:" + hex.EncodeToString(h[:]), rec, nil
}

// ValidValues reports whether (x, y) is a policy value: x in 15..120 with y
// in 1..10, or Off as (0, 0).
func ValidValues(x, y int) bool {
	if x == 0 && y == 0 {
		return true
	}
	return x >= XMin && x <= XMax && y >= YMin && y <= YMax
}

func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return problem.New(problem.BadRequest, "malformed JSON body: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return problem.New(problem.BadRequest, "trailing data after JSON body")
	}
	return nil
}

func parsePolicy(raw []byte) (*policyReq, error) {
	var b PolicyBody
	if err := decodeStrict(raw, &b); err != nil {
		return nil, err
	}
	if b.X == nil || b.Y == nil || b.PolicyVersion == nil {
		return nil, problem.New(problem.BadRequest, "scope, x, y and policy_version are required")
	}
	r := &policyReq{scopeWire: b.Scope, x: *b.X, y: *b.Y, version: *b.PolicyVersion}
	switch b.Scope {
	case ScopeDefault, ScopeSenderCap:
		r.scopeDB = b.Scope
	default:
		cid, err := ids.ParseKind(b.Scope, ids.Conversation)
		if err != nil {
			return nil, problem.New(problem.BadRequest, "scope must be default, sender_cap or a conversation id")
		}
		r.conv, r.scopeDB = cid, cid.String()
	}
	if !ValidValues(r.x, r.y) {
		return nil, problem.New(problem.BadRequest, "x must be %d..%d with y %d..%d, or x = y = 0 (Off)", XMin, XMax, YMin, YMax)
	}
	if r.version < 2 {
		return nil, problem.New(problem.BadRequest, "policy_version must be the current version + 1")
	}
	var err error
	if _, r.record, err = ContentHash(r.scopeWire, r.x, r.y, r.version); err != nil {
		return nil, problem.New(problem.BadRequest, "policy not canonicalizable")
	}
	return r, nil
}

// head returns the user's current policy_version (implicitly 1).
func head(ctx context.Context, q gated.Querier, user ids.UUID, lock bool) (int64, error) {
	sql := `SELECT version FROM grace_policy_heads WHERE user_id = $1`
	if lock {
		sql += ` FOR UPDATE`
	}
	var v int64
	err := q.QueryRow(ctx, sql, user).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return DefaultVersion, nil
	}
	return v, err
}

// directMember requires user to be a current member of the DIRECT conv and
// returns the peer.
func directMember(ctx context.Context, q gated.Querier, conv, user ids.UUID) (ids.UUID, error) {
	var peer ids.UUID
	err := q.QueryRow(ctx, `SELECT o.user_id FROM conversations c
		JOIN conversation_members m ON m.conversation_id = c.id AND m.user_id = $2 AND m.left_at IS NULL
		JOIN conversation_members o ON o.conversation_id = c.id AND o.user_id <> $2
		WHERE c.id = $1 AND c.kind = 'DIRECT'`, conv, user).Scan(&peer)
	if errors.Is(err, pgx.ErrNoRows) {
		return peer, problem.New(problem.ForbiddenTarget, "not a member of this direct conversation")
	}
	return peer, err
}

// directPeers lists the other members of the user's DIRECT conversations.
func (s *Service) directPeers(ctx context.Context, user ids.UUID) ([]ids.UUID, error) {
	rows, err := s.d.Pool.Query(ctx, `SELECT DISTINCT o.user_id FROM conversation_members m
		JOIN conversations c ON c.id = m.conversation_id AND c.kind = 'DIRECT'
		JOIN conversation_members o ON o.conversation_id = m.conversation_id AND o.user_id <> m.user_id
		WHERE m.user_id = $1`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ids.UUID
	for rows.Next() {
		var u ids.UUID
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (r *policyReq) body(user ids.UUID, assertionID string) map[string]any {
	return map[string]any{
		"user_id": ids.Wire(ids.User, user), "scope": r.scopeWire, "x": r.x, "y": r.y,
		"policy_version": r.version, "policy_assertion_id": assertionID,
	}
}

// httpSetPolicy is POST /v1/grace/policy (GRACE_POLICY_SET).
func (s *Service) httpSetPolicy(w http.ResponseWriter, r *http.Request, g *gateway.GatedRequest) {
	resp, err := s.setPolicy(r.Context(), g.Principal, g.Body, g.Assertion)
	gateway.WriteResult(w, r, resp, err)
}

func (s *Service) setPolicy(ctx context.Context, p session.Principal, raw []byte, envelope json.RawMessage) (*gated.Response, error) {
	pr, err := parsePolicy(raw)
	if err != nil {
		return nil, err
	}
	ch, _, err := ContentHash(pr.scopeWire, pr.x, pr.y, pr.version)
	if err != nil {
		return nil, err
	}
	tgt := bavclient.Target{Type: "user", ID: ids.Wire(ids.User, p.UserID)}
	if pr.conv != (ids.UUID{}) {
		tgt = bavclient.Target{Type: "conversation", ID: pr.scopeWire}
	}
	versionCheck := func(ctx context.Context, q gated.Querier, lock bool) error {
		h, err := head(ctx, q, p.UserID, lock)
		if err != nil {
			return err
		}
		if pr.version != h+1 {
			return problem.New(problem.VersionConflict, "policy_version must be %d", h+1)
		}
		return nil
	}
	resp, err := s.d.Exec.Run(ctx, gated.Action{
		Principal: p, ActionType: "GRACE_POLICY_SET", Envelope: envelope, Target: &tgt, ContentHash: ch,
		Authorize: func(ctx context.Context) error {
			if pr.conv != (ids.UUID{}) {
				if _, err := directMember(ctx, s.d.Pool, pr.conv, p.UserID); err != nil {
					return err
				}
			}
			return versionCheck(ctx, s.d.Pool, false)
		},
		Persist: func(ctx context.Context, tx pgx.Tx, v *gated.Verified) (*gated.Result, error) {
			now := s.now()
			if _, err := tx.Exec(ctx, `INSERT INTO grace_policy_heads (user_id, version, updated_at)
				VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, p.UserID, DefaultVersion, now); err != nil {
				return nil, fmt.Errorf("grace head: %w", err)
			}
			if err := versionCheck(ctx, tx, true); err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE grace_policy_heads SET version = $2, updated_at = $3 WHERE user_id = $1`,
				p.UserID, pr.version, now); err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO grace_policies (user_id, scope, x, y, policy_version,
				assertion_id, signed_record, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
				ON CONFLICT (user_id, scope) DO UPDATE SET x = EXCLUDED.x, y = EXCLUDED.y,
				  policy_version = EXCLUDED.policy_version, assertion_id = EXCLUDED.assertion_id,
				  signed_record = EXCLUDED.signed_record, updated_at = EXCLUDED.updated_at`,
				p.UserID, pr.scopeDB, pr.x, pr.y, pr.version, v.AssertionUUID, pr.record, now); err != nil {
				return nil, fmt.Errorf("grace policy: %w", err)
			}
			return &gated.Result{Status: http.StatusOK, ResourceID: v.AssertionID, Body: pr.body(p.UserID, v.AssertionID)}, nil
		},
		Lookup: func(ctx context.Context, q gated.Querier, v *gated.Verified) (*gated.Result, bool, error) {
			var n int
			if err := q.QueryRow(ctx, `SELECT count(*) FROM grace_policies WHERE assertion_id = $1`, v.AssertionUUID).Scan(&n); err != nil {
				return nil, false, err
			}
			if n == 0 {
				return nil, false, nil
			}
			return &gated.Result{Status: http.StatusOK, Body: pr.body(p.UserID, v.AssertionID)}, true, nil
		},
		Event: func(v *gated.Verified, r *gated.Result) *gated.Event {
			return &gated.Event{Stream: "grace", Type: "grace.policy_set", Data: map[string]any{
				"user_id": ids.Wire(ids.User, p.UserID), "scope": pr.scopeWire, "policy_version": pr.version,
				"assertion_id": v.AssertionID,
			}}
		},
	})
	if err != nil {
		return nil, err
	}
	if _, replayed := resp.Body["replayed"]; !replayed {
		s.afterPolicyChange(context.WithoutCancel(ctx), p.UserID, resp.Body)
	}
	return resp, nil
}

// afterPolicyChange ends affected chains and syncs devices. Every change
// bumps the user's single policy_version, so chains in both directions are
// stale and end at once (INV-26; stricter than ending only on tightening).
func (s *Service) afterPolicyChange(ctx context.Context, user ids.UUID, body map[string]any) {
	u := ids.Wire(ids.User, user)
	s.endChains(ctx, bavclient.GraceEndRequest{PeerUserID: u, Reason: "policy_changed"})
	s.endChains(ctx, bavclient.GraceEndRequest{UserID: u, Reason: "policy_changed"})
	peers, err := s.directPeers(ctx, user)
	if err != nil {
		peers = nil
	}
	s.pushUsers(ctx, append(peers, user), "grace.policy", body)
}
