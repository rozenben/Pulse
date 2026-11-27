package reaper

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
	"time"
)

func leaf(i byte) Leaf {
	return Leaf{AssertionID: "aa_test", BatchIndex: int(i), Digest: make([]byte, 32), ContentHash: []byte{i},
		BavReceiptSig: []byte{1, 2, 3}, VerifiedAt: time.UnixMilli(1767225600123)}
}

func TestMerkleRootShape(t *testing.T) {
	var hs [][32]byte
	for i := byte(0); i < 5; i++ {
		h, err := LeafHash(leaf(i))
		if err != nil {
			t.Fatal(err)
		}
		hs = append(hs, h)
	}
	if MerkleRoot(hs[:1]) != hs[0] {
		t.Fatal("single-leaf root")
	}
	node := func(a, b [32]byte) [32]byte { return sha256.Sum256(append(append([]byte{1}, a[:]...), b[:]...)) }
	// RFC 6962: 5 leaves split 4 | 1.
	want := node(node(node(hs[0], hs[1]), node(hs[2], hs[3])), hs[4])
	if MerkleRoot(hs) != want {
		t.Fatal("5-leaf root does not follow RFC 6962")
	}
	swapped := []([32]byte){hs[1], hs[0], hs[2], hs[3], hs[4]}
	if MerkleRoot(swapped) == want {
		t.Fatal("root is order-insensitive")
	}
	// Any leaf field change changes the leaf hash.
	l := leaf(0)
	l.BavReceiptSig = []byte{9}
	if h, _ := LeafHash(l); h == hs[0] {
		t.Fatal("receipt not bound in the leaf")
	}
}

func TestVerifyChainDetectsTampering(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var entries []ArchiveEntry
	prev := make([]byte, 32)
	for i := 1; i <= 3; i++ {
		root := sha256.Sum256([]byte{byte(i)})
		e := ArchiveEntry{Seq: int64(i), Source: SourceMessageAssertions,
			HourStart: time.Date(2026, 1, 1, i, 0, 0, 0, time.UTC), LeafCount: i, MerkleRoot: root[:], PrevEntryHash: prev}
		h, err := ComputeEntryHash(e)
		if err != nil {
			t.Fatal(err)
		}
		e.EntryHash = h[:]
		e.Signature, _ = ecdsa.SignASN1(rand.Reader, k, h[:])
		entries = append(entries, e)
		prev = e.EntryHash
	}
	if err := VerifyChain(entries, &k.PublicKey); err != nil {
		t.Fatal(err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if VerifyChain(entries, &other.PublicKey) == nil {
		t.Fatal("wrong key verified")
	}
	if VerifyChain([]ArchiveEntry{entries[0], entries[2]}, &k.PublicKey) == nil {
		t.Fatal("dropped entry verified")
	}
	mut := append([]ArchiveEntry(nil), entries...)
	mut[1].LeafCount = 99
	if VerifyChain(mut, &k.PublicKey) == nil {
		t.Fatal("altered leaf count verified")
	}
}
