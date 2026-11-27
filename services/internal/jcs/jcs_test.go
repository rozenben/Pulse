package jcs

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"testing"
)

// The shared vectors are produced by pulse-core; Go must agree byte for byte.
func loadVectors(t *testing.T) (vecs []struct{ Name, Input, Output string }, nums []struct {
	IeeeHex string `json:"ieee_hex"`
	Output  string
}) {
	t.Helper()
	b, err := os.ReadFile("../../../crates/pulse-core/testvectors/jcs.json")
	if err != nil {
		t.Fatalf("vectors: %v", err)
	}
	var f struct {
		Vectors []struct{ Name, Input, Output string }
		Numbers []struct {
			IeeeHex string `json:"ieee_hex"`
			Output  string
		}
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f.Vectors, f.Numbers
}

func TestSharedVectors(t *testing.T) {
	vecs, nums := loadVectors(t)
	if len(vecs) == 0 || len(nums) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vecs {
		got, err := Transform([]byte(v.Input))
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if string(got) != v.Output {
			t.Errorf("%s:\n got %s\nwant %s", v.Name, got, v.Output)
		}
	}
	for _, n := range nums {
		raw, _ := hex.DecodeString(n.IeeeHex)
		f := math.Float64frombits(binary.BigEndian.Uint64(raw))
		if got := FormatNumber(f); got != n.Output {
			t.Errorf("%s: got %s want %s", n.IeeeHex, got, n.Output)
		}
	}
}

func TestAssertionVectorsRoundTrip(t *testing.T) {
	b, err := os.ReadFile("../../../crates/pulse-core/testvectors/assertions.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Name    string
			JCS     string `json:"jcs"`
			Payload json.RawMessage
		}
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	for _, v := range f.Vectors {
		got, err := Transform(v.Payload)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if string(got) != v.JCS {
			t.Errorf("%s: mismatch\n got %s\nwant %s", v.Name, got, v.JCS)
		}
	}
}

func TestRejects(t *testing.T) {
	for _, in := range []string{`{"a":1,"a":2}`, `{"a":1} x`, "\"\xff\"", `{"a":}`, `1e999`, ``} {
		if _, err := Transform([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: want ErrInvalid, got %v", in, err)
		}
	}
}
