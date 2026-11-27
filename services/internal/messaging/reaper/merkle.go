package reaper

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"pulse/services/internal/jcs"
)

// Archive hashing (no format is given by the design; recorded in
// docs/DEVIATIONS.md):
//
//	leaf_data  = "PULSE-MA-LEAF-v1" ‖ 0x00 ‖ JCS({assertion_id, batch_index,
//	             digest, content_hash, bav_receipt_sig, verified_at})
//	leaf_hash  = SHA-256(0x00 ‖ leaf_data)                 (RFC 6962)
//	node_hash  = SHA-256(0x01 ‖ left ‖ right)              (RFC 6962 split)
//	entry_hash = SHA-256("PULSE-AUDIT-ROOT-v1" ‖ 0x00 ‖ JCS({seq, source,
//	             hour_start, leaf_count, merkle_root, prev_entry_hash}))
//	signature  = ECDSA-P256(audit-archive key, prehash = entry_hash), DER
//
// Leaves are ordered by (verified_at, assertion_id, batch_index).
const (
	domainLeaf  = "PULSE-MA-LEAF-v1\x00"
	domainEntry = "PULSE-AUDIT-ROOT-v1\x00"
	// SourceMessageAssertions is the only archived source today.
	SourceMessageAssertions = "message_assertions"
)

var b64 = base64.RawURLEncoding

// Leaf is the archived view of one message_assertions row: hashes and the
// receipt only, never content or the signed payload.
type Leaf struct {
	AssertionID   string // aa_… wire form
	BatchIndex    int
	Digest        []byte // payload_hash (AA/GA digest)
	ContentHash   []byte
	BavReceiptSig []byte
	VerifiedAt    time.Time
}

func canon(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

func marshal(v any) ([]byte, error) { return json.Marshal(v) }

// LeafHash is the RFC 6962 leaf hash of l.
func LeafHash(l Leaf) ([32]byte, error) {
	c, err := canon(map[string]any{
		"assertion_id": l.AssertionID, "batch_index": l.BatchIndex,
		"digest": "sha256:" + hex.EncodeToString(l.Digest), "content_hash": "sha256:" + hex.EncodeToString(l.ContentHash),
		"bav_receipt_sig": b64.EncodeToString(l.BavReceiptSig), "verified_at": l.VerifiedAt.UnixMilli(),
	})
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write([]byte(domainLeaf))
	h.Write(c)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// MerkleRoot is the RFC 6962 Merkle tree hash over leaf hashes (n ≥ 1).
func MerkleRoot(leaves [][32]byte) [32]byte {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	l, r := MerkleRoot(leaves[:k]), MerkleRoot(leaves[k:])
	buf := make([]byte, 0, 65)
	buf = append(buf, 0x01)
	buf = append(buf, l[:]...)
	buf = append(buf, r[:]...)
	return sha256.Sum256(buf)
}

// RootOf computes the hour root for rows (already in leaf order).
func RootOf(rows []Leaf) ([32]byte, error) {
	hs := make([][32]byte, 0, len(rows))
	for _, l := range rows {
		h, err := LeafHash(l)
		if err != nil {
			return [32]byte{}, err
		}
		hs = append(hs, h)
	}
	return MerkleRoot(hs), nil
}

// ArchiveEntry is one audit_merkle_roots row.
type ArchiveEntry struct {
	Seq           int64
	Source        string
	HourStart     time.Time
	LeafCount     int
	MerkleRoot    []byte
	PrevEntryHash []byte
	EntryHash     []byte
	Signature     []byte
}

// ComputeEntryHash is the chained hash of e (EntryHash and Signature are
// ignored).
func ComputeEntryHash(e ArchiveEntry) ([32]byte, error) {
	c, err := canon(map[string]any{
		"seq": e.Seq, "source": e.Source, "hour_start": e.HourStart.UTC().UnixMilli(), "leaf_count": e.LeafCount,
		"merkle_root": "sha256:" + hex.EncodeToString(e.MerkleRoot), "prev_entry_hash": "sha256:" + hex.EncodeToString(e.PrevEntryHash),
	})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte(domainEntry), c...)), nil
}

// VerifyChain checks that entries (ascending seq, starting at 1) form an
// unbroken hash chain and that every signature verifies under pub.
func VerifyChain(entries []ArchiveEntry, pub *ecdsa.PublicKey) error {
	prev := make([]byte, 32)
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			return fmt.Errorf("archive: seq %d at position %d", e.Seq, i)
		}
		if string(e.PrevEntryHash) != string(prev) {
			return fmt.Errorf("archive: entry %d does not chain to its predecessor", e.Seq)
		}
		h, err := ComputeEntryHash(e)
		if err != nil {
			return err
		}
		if string(h[:]) != string(e.EntryHash) {
			return fmt.Errorf("archive: entry %d hash mismatch", e.Seq)
		}
		if !ecdsa.VerifyASN1(pub, h[:], e.Signature) {
			return fmt.Errorf("archive: entry %d signature invalid", e.Seq)
		}
		prev = e.EntryHash
	}
	return nil
}
