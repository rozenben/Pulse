package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/jcs"
)

// Ledger constants (DESIGN §6.7, digest D-21). The entry format mirrors
// pulse_core::ledger::LedgerEntry exactly; pulse-cli ledger-verify checks it.
const (
	DomainLedger     = "PULSE-LEDGER-v1"
	DomainEnrollBind = "PULSE-ENROLL-v1"
	LedgerVersion    = 1

	EventAdd           = "ADD"
	EventPromote       = "PROMOTE"
	EventRevoke        = "REVOKE"
	EventInvalidate    = "INVALIDATE"
	EventRecoveryReset = "RECOVERY_RESET"

	AuthEnrollBinding = "ENROLL_BINDING"
	AuthMgmtAssertion = "MGMT_ASSERTION"
)

// EntryAuth is the signed authorization of an entry.
type EntryAuth struct {
	Type   string `json:"type"`
	Digest string `json:"digest"`
}

// LedgerEntry is the hashed entry body.
type LedgerEntry struct {
	V                  int        `json:"v"`
	UserID             string     `json:"user_id"`
	Seq                int64      `json:"seq"`
	Event              string     `json:"event"`
	CredentialID       string     `json:"credential_id"`
	DeviceID           string     `json:"device_id,omitempty"`
	Role               string     `json:"role,omitempty"`
	PublicKey          string     `json:"public_key,omitempty"`
	IdentityKey        string     `json:"identity_key,omitempty"`
	PrevHash           string     `json:"prev_hash"`
	SignerCredentialID string     `json:"signer_credential_id,omitempty"`
	Auth               *EntryAuth `json:"auth,omitempty"`
	TS                 int64      `json:"ts"`
}

// LedgerItem is one served ledger entry.
type LedgerItem struct {
	Entry     json.RawMessage `json:"entry"`
	EntryHash string          `json:"entry_hash"`
	Signature string          `json:"signature,omitempty"`
	AuthDoc   json.RawMessage `json:"auth_doc,omitempty"`
}

// Segment is a chain segment (genesis or RECOVERY_RESET to the next reset).
type Segment struct {
	Index    int   `json:"index"`
	StartSeq int64 `json:"start_seq"`
	EndSeq   int64 `json:"end_seq"`
}

// Append describes a new ledger entry.
type Append struct {
	UserID       ids.UUID
	CredentialID ids.UUID
	DeviceID     ids.UUID // zero to omit
	Event        string
	Role         string // "" to omit
	PublicKey    []byte // SPKI DER; nil to omit
	IdentityKey  string
	Signer       *ids.UUID
	AuthType     string
	AuthDigest   []byte // 32 bytes the signature covers
	Signature    []byte // DER
	AuthDoc      []byte // canonical JSON of the signed document
}

func hashWire(b []byte) string { return "sha256:" + hex.EncodeToString(b) }

func domainHash(domain string, body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0})
	h.Write(body)
	return h.Sum(nil)
}

var b64 = base64.RawURLEncoding

// AppendLedger appends one entry inside tx. The caller must hold the users
// row lock (SELECT ... FOR UPDATE) so the seq/prev_hash read is serialized;
// the (user_id, seq) primary key is the backstop. It also appends the
// key-transparency leaves for the new head (and the new key, if any).
func AppendLedger(ctx context.Context, tx pgx.Tx, now time.Time, a Append) (int64, []byte, error) {
	if (a.Signer == nil) != (a.Signature == nil) {
		return 0, nil, errors.New("auth: ledger signer and signature must be set together")
	}
	if a.Signer == nil && a.Event != EventRevoke && a.Event != EventRecoveryReset {
		return 0, nil, fmt.Errorf("auth: %s entries must be signed (INV-20)", a.Event)
	}
	var lastSeq int64
	prev := make([]byte, 32)
	err := tx.QueryRow(ctx, `SELECT seq, entry_hash FROM device_ledger WHERE user_id = $1
		ORDER BY seq DESC LIMIT 1`, a.UserID).Scan(&lastSeq, &prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, fmt.Errorf("auth: ledger head: %w", err)
	}
	if lastSeq == 0 && a.Event != EventAdd {
		return 0, nil, errors.New("auth: a ledger must start with ADD")
	}
	e := LedgerEntry{
		V: LedgerVersion, UserID: ids.Wire(ids.User, a.UserID), Seq: lastSeq + 1, Event: a.Event,
		CredentialID: ids.Wire(ids.Credential, a.CredentialID), Role: a.Role,
		IdentityKey: a.IdentityKey, PrevHash: hashWire(prev), TS: now.UnixMilli(),
	}
	if (a.DeviceID != ids.UUID{}) {
		e.DeviceID = ids.Wire(ids.Device, a.DeviceID)
	}
	if a.PublicKey != nil {
		e.PublicKey = b64.EncodeToString(a.PublicKey)
	}
	if a.Signer != nil {
		e.SignerCredentialID = ids.Wire(ids.Credential, *a.Signer)
		e.Auth = &EntryAuth{Type: a.AuthType, Digest: hashWire(a.AuthDigest)}
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return 0, nil, err
	}
	body, err := jcs.Transform(raw)
	if err != nil {
		return 0, nil, err
	}
	entryHash := domainHash(DomainLedger, body)
	var signer any
	if a.Signer != nil {
		signer = *a.Signer
	}
	var role any
	if a.Role != "" {
		role = a.Role
	}
	_, err = tx.Exec(ctx, `INSERT INTO device_ledger
		(user_id, seq, event, credential_id, role, prev_hash, entry_hash, signer_credential_id,
		 signature, created_at, entry_body, auth_doc)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		a.UserID, e.Seq, a.Event, a.CredentialID, role, prev, entryHash, signer,
		a.Signature, now, body, a.AuthDoc)
	if err != nil {
		return 0, nil, fmt.Errorf("auth: ledger insert: %w", err)
	}
	if a.PublicKey != nil {
		if err := appendKT(ctx, tx, now, "CREDENTIAL_KEY", &a.UserID, map[string]any{
			"user_id": e.UserID, "credential_id": e.CredentialID, "public_key": e.PublicKey,
			"identity_key": e.IdentityKey, "ledger_seq": e.Seq,
		}); err != nil {
			return 0, nil, err
		}
	}
	if err := appendKT(ctx, tx, now, "LEDGER_HEAD", &a.UserID, map[string]any{
		"user_id": e.UserID, "seq": e.Seq, "head": hashWire(entryHash),
	}); err != nil {
		return 0, nil, err
	}
	return e.Seq, entryHash, nil
}

// appendKT appends one key-transparency leaf (RFC 6962 leaf hash).
func appendKT(ctx context.Context, tx pgx.Tx, now time.Time, kind string, user *ids.UUID, payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	body, err := jcs.Transform(raw)
	if err != nil {
		return err
	}
	leaf := sha256.Sum256(append([]byte{0}, body...))
	var uid any
	if user != nil {
		uid = *user
	}
	if _, err := tx.Exec(ctx, `INSERT INTO kt_log (kind, user_id, payload, leaf_hash, created_at)
		VALUES ($1,$2,$3,$4,$5)`, kind, uid, body, leaf[:], now); err != nil {
		return fmt.Errorf("auth: kt_log append: %w", err)
	}
	return nil
}

// querier is satisfied by pgxpool.Pool and pgx.Tx.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// LoadLedger returns every entry of a user's ledger in order (old segments
// included, §6.7) and its segments.
func LoadLedger(ctx context.Context, q querier, userID ids.UUID) ([]LedgerItem, []Segment, error) {
	rows, err := q.Query(ctx, `SELECT seq, event, entry_body, entry_hash, signature, auth_doc
		FROM device_ledger WHERE user_id = $1 ORDER BY seq`, userID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	items := []LedgerItem{}
	segs := []Segment{}
	for rows.Next() {
		var (
			seq          int64
			event        string
			body, h, sig []byte
			authDoc      []byte
		)
		if err := rows.Scan(&seq, &event, &body, &h, &sig, &authDoc); err != nil {
			return nil, nil, err
		}
		it := LedgerItem{Entry: body, EntryHash: hashWire(h)}
		if sig != nil {
			it.Signature = b64.EncodeToString(sig)
		}
		if authDoc != nil {
			it.AuthDoc = authDoc
		}
		items = append(items, it)
		if len(segs) == 0 || event == EventRecoveryReset {
			segs = append(segs, Segment{Index: len(segs), StartSeq: seq})
		}
		segs[len(segs)-1].EndSeq = seq
	}
	return items, segs, rows.Err()
}
