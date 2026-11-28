package graph_test

import (
	"fmt"
	"math/rand/v2"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"pulse/services/internal/stacktest"
)

func TestGeneratedUsernamesAndUnicodeLookup(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	alice := s.FirstDevice("android")
	dani := s.FirstDeviceNamed("ios", "  דני כהן ")
	me := s.Do(dani.Dev, "GET", "/v1/me", nil, dani.AT)
	s.Want(me, 200, "")
	u, _ := me.Body["username"].(string)
	if !regexp.MustCompile(`^דני_כהן_[a-z2-9]{4}$`).MatchString(u) || me.Body["display_name"] != "דני כהן" {
		t.Fatalf("generated profile: %s", me.Raw)
	}
	// Lookup by the Unicode username (URL-encoded), with and without '@'.
	for _, h := range []string{"@" + u, u} {
		r := s.Do(alice.Dev, "GET", "/v1/users/lookup?handle="+url.QueryEscape(h), nil, alice.AT)
		s.Want(r, 200, "")
		if r.Body["user_id"] != dani.UserID || r.Body["username"] != u {
			t.Fatalf("lookup %q: %s", h, r.Raw)
		}
	}
	// Exact match only.
	s.Want(s.Do(alice.Dev, "GET", "/v1/users/lookup?handle="+url.QueryEscape("@דני_כהן"), nil, alice.AT), 404, "NOT_FOUND")

	// Mixed-script spoof: the Cyrillic letters are dropped from a Latin name.
	spoof := s.FirstDeviceNamed("android", "pаypal")
	r := s.Do(spoof.Dev, "GET", "/v1/me", nil, spoof.AT)
	if su, _ := r.Body["username"].(string); !strings.HasPrefix(su, "p_ypal_") {
		t.Fatalf("mixed script username: %s", r.Raw)
	}
	// Emoji-only name.
	emo := s.FirstDeviceNamed("android", "🎉🎉")
	r = s.Do(emo.Dev, "GET", "/v1/me", nil, emo.AT)
	if su, _ := r.Body["username"].(string); !regexp.MustCompile(`^user_[a-z2-9]{4}$`).MatchString(su) || r.Body["display_name"] != "🎉🎉" {
		t.Fatalf("emoji username: %s", r.Raw)
	}

	// Display name is mandatory and validated at sign-up.
	for _, bad := range []map[string]any{{}, {"display_name": "   "}, {"display_name": "a\u202Eb"},
		{"display_name": strings.Repeat("x", 41)}} {
		r := s.TryFirstDevice("android", bad)
		if r.Status != 400 {
			t.Fatalf("account %v accepted: %d %s", bad, r.Status, r.Raw)
		}
	}

	// Settings edit: validated, explicit usernames never change.
	s.Want(s.Do(dani.Dev, "PATCH", "/v1/me", map[string]any{"display_name": "x\u200By"}, dani.AT), 400, "BAD_REQUEST")
	s.Want(s.Do(dani.Dev, "PATCH", "/v1/me", map[string]any{"display_name": strings.Repeat("ש", 41)}, dani.AT), 400, "BAD_REQUEST")
	p := s.Do(dani.Dev, "PATCH", "/v1/me", map[string]any{"display_name": "Dani K"}, dani.AT)
	s.Want(p, 200, "")
	if p.Body["username"] != u || p.Body["display_name"] != "Dani K" {
		t.Fatalf("rename changed username: %s", p.Raw)
	}

	// A placeholder (devprimary…) username is replaced on the first save.
	ph := s.FirstDeviceWith("android", map[string]any{"handle": fmt.Sprintf("devprimary%08x", rand.Uint32()), "display_name": "devprimaryx"})
	p = s.Do(ph.Dev, "PATCH", "/v1/me", map[string]any{"display_name": "Олег"}, ph.AT)
	s.Want(p, 200, "")
	if pu, _ := p.Body["username"].(string); !strings.HasPrefix(pu, "олег_") {
		t.Fatalf("placeholder not replaced: %s", p.Raw)
	}
}
