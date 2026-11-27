package ids

import (
	"strings"
	"testing"
	"time"
)

// Same vector as pulse-core ids::tests::known_mapping.
func TestKnownMappingMatchesRustCore(t *testing.T) {
	u, err := ParseUUID("0190a6c2-7e1b-7c3a-9d2e-5b1f0c9a4e77")
	if err != nil {
		t.Fatal(err)
	}
	if got := Wire(User, u); got != "usr_01J2KC4ZGVFGX9TBJV3W69MKKQ" {
		t.Fatalf("wire = %s", got)
	}
	back, err := ParseKind("usr_01J2KC4ZGVFGX9TBJV3W69MKKQ", User)
	if err != nil || back != u {
		t.Fatalf("parse back: %v %v", back, err)
	}
}

func TestRoundTrip(t *testing.T) {
	for k := range kinds {
		for i := 0; i < 50; i++ {
			w, u := New(k, time.Now())
			if !strings.HasPrefix(w, string(k)+"_") || len(w) != len(k)+27 {
				t.Fatalf("bad wire %s", w)
			}
			k2, u2, err := Parse(w)
			if err != nil || k2 != k || u2 != u {
				t.Fatalf("roundtrip %s: %v", w, err)
			}
			if _, err := ParseUUID(u.String()); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRejectsNonCanonical(t *testing.T) {
	w, _ := New(Post, time.Now())
	bad := []string{
		strings.ToLower(w),
		"pst_8ZZZZZZZZZZZZZZZZZZZZZZZZZ",
		"pst_01J2KC4ZGVFGX9TBJV3W69MKKI",
		"xyz_01J2KC4ZGVFGX9TBJV3W69MKKQ",
		"usr01J2KC4ZGVFGX9TBJV3W69MKKQ",
		"usr_01J2KC4ZGVFGX9TBJV3W69MKK",
	}
	for _, s := range bad {
		if _, _, err := Parse(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	if _, err := ParseKind(w, Comment); err == nil {
		t.Error("wrong kind accepted")
	}
	// UUIDv4 body refused.
	var v4 UUID
	copy(v4[:], []byte{0x01, 0x90, 0xa6, 0xc2, 0x7e, 0x1b, 0x4c, 0x3a, 0x9d, 0x2e, 0x5b, 0x1f, 0x0c, 0x9a, 0x4e, 0x77})
	if _, _, err := Parse(Wire(User, v4)); err == nil {
		t.Error("v4 accepted")
	}
	for _, s := range []string{"0190A6C2-7E1B-7C3A-9D2E-5B1F0C9A4E77", "0190a6c27e1b7c3a9d2e5b1f0c9a4e77", "0190a6c2-7e1b-4c3a-9d2e-5b1f0c9a4e77"} {
		if _, err := ParseUUID(s); err == nil {
			t.Errorf("ParseUUID accepted %q", s)
		}
	}
}
