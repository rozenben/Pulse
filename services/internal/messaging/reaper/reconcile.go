package reaper

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"time"

	"pulse/services/internal/ids"
)

// ErrReconciliation is returned when a queued row does not resolve to a
// valid message_assertions row. It pages security (§14.2).
var ErrReconciliation = errors.New("reconciliation: queued content without a valid assertion")

// ErrDeletionCanary is returned when content outlives the TTL plus 3 days.
var ErrDeletionCanary = errors.New("deletion canary: content older than TTL + 3 days")

// Finding is one reconciliation failure (identifiers only, INV-43).
type Finding struct {
	MessageID   string `json:"message_id"`
	AssertionID string `json:"assertion_id"`
	Reason      string `json:"reason"`
}

// ReconcileResult reports one reconciliation pass.
type ReconcileResult struct {
	Checked  int       `json:"checked"`
	Findings []Finding `json:"findings"`
}

const domainReceipt = "PULSE-BAV-RCPT-v1\x00"

// receiptDigest mirrors pulse-core::receipt::ReceiptInput::digest.
func receiptDigest(assertionID string, batch int, digest, contentHash []byte, verifiedAtMs int64) ([32]byte, error) {
	c, err := canon(map[string]any{
		"v": 1, "assertion_id": assertionID, "batch_index": batch,
		"digest": "sha256:" + hex.EncodeToString(digest), "content_hash": "sha256:" + hex.EncodeToString(contentHash),
		"verified_at": verifiedAtMs,
	})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte(domainReceipt), c...)), nil
}

// verifyReceipt checks bav_receipt_sig against any published receipt key,
// strict low-S as the BAV signs it.
func (j *Jobs) verifyReceipt(d [32]byte, sig []byte) bool {
	for _, k := range j.d.ReceiptKeys {
		if ecdsa.VerifyASN1(k, d[:], sig) && lowS(k, sig) {
			return true
		}
	}
	return false
}

func lowS(k *ecdsa.PublicKey, der []byte) bool {
	// Minimal DER parse: SEQUENCE { INTEGER r, INTEGER s }.
	if len(der) < 8 || der[0] != 0x30 {
		return false
	}
	p := 2
	if der[1]&0x80 != 0 {
		p += int(der[1] & 0x7f)
	}
	if p+2 > len(der) || der[p] != 0x02 {
		return false
	}
	p += 2 + int(der[p+1])
	if p+2 > len(der) || der[p] != 0x02 {
		return false
	}
	l := int(der[p+1])
	if p+2+l > len(der) {
		return false
	}
	s := new(big.Int).SetBytes(der[p+2 : p+2+l])
	half := new(big.Int).Rsh(k.Curve.Params().N, 1)
	return s.Cmp(half) <= 0
}

// Reconcile checks that every queued_messages row resolves to a valid
// message_assertions row: present, a MESSAGE_SEND(_GRACE) type, the same
// sender user and device, target = its conversation, the same content hash
// as the queued row and as SHA-256 of the stored C, and a bav_receipt_sig
// that verifies. Any finding fails the job loudly: an error, a log line and
// a security event per finding.
func (j *Jobs) Reconcile(ctx context.Context) (ReconcileResult, error) {
	res := ReconcileResult{Findings: []Finding{}}
	rows, err := j.d.Pool.Query(ctx, `SELECT q.message_id, q.assertion_id, q.batch_index, q.conversation_id,
		q.sender_user_id, q.sender_device_id, q.content_hash, sha256(q.sealed_content),
		m.assertion_id IS NOT NULL, coalesce(m.action_type, ''), coalesce(m.target_type, ''), coalesce(m.target_id, ''),
		m.user_id, m.device_id, m.content_hash, m.payload_hash, m.bav_receipt_sig, m.verified_at
		FROM queued_messages q
		LEFT JOIN message_assertions m ON m.assertion_id = q.assertion_id AND m.batch_index = q.batch_index
		ORDER BY q.message_id`)
	if err != nil {
		return res, fmt.Errorf("reconcile scan: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			msg, aid, conv, su, sd ids.UUID
			batch                  int
			qHash, cHash           []byte
			found                  bool
			atype, ttype, tid      string
			mu, md                 *ids.UUID
			mHash, digest, receipt []byte
			verifiedAt             *time.Time
		)
		if err := rows.Scan(&msg, &aid, &batch, &conv, &su, &sd, &qHash, &cHash, &found, &atype, &ttype, &tid,
			&mu, &md, &mHash, &digest, &receipt, &verifiedAt); err != nil {
			return res, err
		}
		res.Checked++
		reason := ""
		switch {
		case !found:
			reason = "no message_assertions row"
		case atype != "MESSAGE_SEND" && atype != "MESSAGE_SEND_GRACE":
			reason = "assertion is not a message assertion"
		case ttype != "conversation" || tid != ids.Wire(ids.Conversation, conv):
			reason = "assertion target is not the queued conversation"
		case mu == nil || md == nil || *mu != su || *md != sd:
			reason = "assertion signer is not the queued sender"
		case string(mHash) != string(qHash) || string(qHash) != string(cHash):
			reason = "content hash does not match the assertion"
		default:
			d, err := receiptDigest(ids.Wire(ids.Assertion, aid), batch, digest, mHash, verifiedAt.UnixMilli())
			if err != nil || !j.verifyReceipt(d, receipt) {
				reason = "bav_receipt_sig does not verify"
			}
		}
		if reason != "" {
			res.Findings = append(res.Findings, Finding{MessageID: ids.Wire(ids.Message, msg),
				AssertionID: ids.Wire(ids.Assertion, aid), Reason: reason})
		}
	}
	if err := rows.Err(); err != nil {
		return res, err
	}
	if len(res.Findings) == 0 {
		return res, nil
	}
	for _, f := range res.Findings {
		log.Printf("reaper: SECURITY: reconciliation orphan message=%s assertion=%s: %s", f.MessageID, f.AssertionID, f.Reason)
		raw, _ := json.Marshal(f)
		j.alert(ctx, "queue.reconciliation_orphan", raw)
	}
	return res, fmt.Errorf("%w: %d of %d queued rows", ErrReconciliation, len(res.Findings), res.Checked)
}

// CanaryResult reports one deletion-canary pass.
type CanaryResult struct {
	StaleContent    int `json:"stale_content"`    // queued_messages older than TTL + 3 days
	StaleInbox      int `json:"stale_inbox"`      // device_inbox items older than TTL + 3 days
	StaleAssertions int `json:"stale_assertions"` // message_assertions older than 35 days + 3 days
}

// Canary checks that deletion is really happening (§17.9 "a second job";
// digest §6: alert on content older than TTL plus 3 days).
func (j *Jobs) Canary(ctx context.Context) (CanaryResult, error) {
	var res CanaryResult
	now := j.now()
	limit := now.Add(-(QueueTTL + CanarySlack))
	if err := j.d.Pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM queued_messages WHERE server_ts <= $1),
		(SELECT count(*) FROM device_inbox WHERE created_at <= $1),
		(SELECT count(*) FROM message_assertions WHERE verified_at <= $2)`,
		limit, now.Add(-(MessageAssertionTTL+CanarySlack))).
		Scan(&res.StaleContent, &res.StaleInbox, &res.StaleAssertions); err != nil {
		return res, fmt.Errorf("canary: %w", err)
	}
	if res.StaleContent == 0 && res.StaleInbox == 0 && res.StaleAssertions == 0 {
		return res, nil
	}
	raw, _ := json.Marshal(res)
	log.Printf("reaper: SECURITY: deletion canary: %s", raw)
	j.alert(ctx, "queue.deletion_canary", raw)
	return res, fmt.Errorf("%w: %s", ErrDeletionCanary, raw)
}
