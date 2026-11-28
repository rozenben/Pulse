// Package ids is the Go mirror of pulse-core's id mapping (digest D-28):
// UUIDv7 in storage, `<prefix>_<26 Crockford base32>` on the wire and in
// signed payloads. Decoding accepts only the canonical form so every entity
// has exactly one wire representation.
package ids

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Kind is an entity kind; its value is the wire prefix.
type Kind string

const (
	User         Kind = "usr"
	Credential   Kind = "cred"
	Device       Kind = "dev"
	Challenge    Kind = "chl"
	Assertion    Kind = "aa"
	Conversation Kind = "cnv"
	Post         Kind = "pst"
	Comment      Kind = "cmt"
	Call         Kind = "call"
	Group        Kind = "grp"
	Page         Kind = "page"
	Media        Kind = "med"
	Message      Kind = "msg"
	Onboarding   Kind = "onb"
	LinkSession  Kind = "lnk"
	// Session (token family) is Go-only: it never appears in a signed payload.
	Session Kind = "ses"
	// Contact is Go-only: address-book rows never appear in signed payloads.
	Contact Kind = "ctc"
)

var kinds = map[Kind]bool{
	User: true, Credential: true, Device: true, Challenge: true, Assertion: true,
	Conversation: true, Post: true, Comment: true, Call: true, Group: true,
	Page: true, Media: true, Message: true, Onboarding: true, LinkSession: true,
	Session: true, Contact: true,
}

// ErrInvalid is returned for any non-canonical or malformed id.
var ErrInvalid = errors.New("invalid id")

// UUID is a raw 16-byte UUID; pgx encodes [16]byte as the uuid type.
type UUID [16]byte

// NewV7 returns a fresh RFC 9562 UUIDv7 for the given instant.
func NewV7(t time.Time) UUID {
	var u UUID
	if _, err := rand.Read(u[6:]); err != nil {
		panic("ids: crypto/rand failed: " + err.Error())
	}
	ms := uint64(t.UnixMilli())
	for i := 0; i < 6; i++ {
		u[i] = byte(ms >> (8 * (5 - i)))
	}
	u[6] = 0x70 | (u[6] & 0x0f)
	u[8] = 0x80 | (u[8] & 0x3f)
	return u
}

// IsV7 reports whether u is version 7 with the RFC variant.
func (u UUID) IsV7() bool { return u[6]>>4 == 7 && u[8]>>6 == 2 }

// String is the canonical lowercase hyphenated form (client_action_id form).
func (u UUID) String() string {
	h := hex.EncodeToString(u[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// ParseUUID parses the canonical lowercase hyphenated form of a UUIDv7.
func ParseUUID(s string) (UUID, error) {
	var u UUID
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return u, fmt.Errorf("%w: %q", ErrInvalid, s)
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		return u, fmt.Errorf("%w: %q", ErrInvalid, s)
	}
	copy(u[:], b)
	if u.String() != s || !u.IsV7() {
		return u, fmt.Errorf("%w: %q not canonical UUIDv7", ErrInvalid, s)
	}
	return u, nil
}

// Wire encodes u with the kind's prefix.
func Wire(k Kind, u UUID) string {
	var out [26]byte
	// 128 bits in 26 groups of 5, most significant first (first group 3 bits).
	hi := uint64(u[0])<<56 | uint64(u[1])<<48 | uint64(u[2])<<40 | uint64(u[3])<<32 |
		uint64(u[4])<<24 | uint64(u[5])<<16 | uint64(u[6])<<8 | uint64(u[7])
	lo := uint64(u[8])<<56 | uint64(u[9])<<48 | uint64(u[10])<<40 | uint64(u[11])<<32 |
		uint64(u[12])<<24 | uint64(u[13])<<16 | uint64(u[14])<<8 | uint64(u[15])
	for i := 0; i < 26; i++ {
		shift := uint(5 * (25 - i))
		var v uint64
		switch {
		case shift >= 64:
			v = hi >> (shift - 64)
		case shift > 59:
			v = (lo >> shift) | (hi << (64 - shift))
		default:
			v = lo >> shift
		}
		out[i] = crockford[v&0x1f]
	}
	return string(k) + "_" + string(out[:])
}

// Parse decodes any prefixed id and returns its kind and UUID.
func Parse(s string) (Kind, UUID, error) {
	var u UUID
	p, body, ok := strings.Cut(s, "_")
	if !ok || !kinds[Kind(p)] || len(body) != 26 {
		return "", u, fmt.Errorf("%w: %q", ErrInvalid, s)
	}
	var hi, lo uint64
	for i := 0; i < 26; i++ {
		v := strings.IndexByte(crockford, body[i])
		if v < 0 || (i == 0 && v > 7) {
			return "", u, fmt.Errorf("%w: %q", ErrInvalid, s)
		}
		// shift (hi,lo) left by 5 and add v
		hi = hi<<5 | lo>>59
		lo = lo<<5 | uint64(v)
	}
	for i := 0; i < 8; i++ {
		u[i] = byte(hi >> (8 * (7 - i)))
		u[8+i] = byte(lo >> (8 * (7 - i)))
	}
	if !u.IsV7() {
		return "", u, fmt.Errorf("%w: %q not a UUIDv7", ErrInvalid, s)
	}
	return Kind(p), u, nil
}

// ParseKind decodes an id that must carry prefix k.
func ParseKind(s string, k Kind) (UUID, error) {
	got, u, err := Parse(s)
	if err != nil {
		return u, err
	}
	if got != k {
		return UUID{}, fmt.Errorf("%w: %q: expected prefix %s_", ErrInvalid, s, k)
	}
	return u, nil
}

// New returns a fresh wire id of kind k and its UUID.
func New(k Kind, t time.Time) (string, UUID) {
	u := NewV7(t)
	return Wire(k, u), u
}
