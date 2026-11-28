package graph

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"pulse/services/internal/profile"
)

var suffixRE = regexp.MustCompile(`_[a-z2-9]{4}$`)

func TestUsernameBaseScripts(t *testing.T) {
	cases := map[string]string{
		"Alice Smith":                "alice_smith",
		"  Bob   O'Neil!! ":          "bob_o_neil",
		"דני כהן":                    "דני_כהן",
		"محمد علي":                   "محمد_علي",
		"Иван Петров":                "иван_петров",
		"王小明":                        "王小明",
		"山田たろう":                      "山田たろう",
		"😀🎉":                         "",
		"Ⅻ Ｆｕｌｌ":                     "xii_full", // NFKC folds compatibility forms
		"Agent 007":                  "agent_007",
		"pаypal":                     "p_ypal", // Cyrillic 'а' in a Latin name is dropped (anti-spoof)
		"Аpple":                      "а",      // first script (Cyrillic) wins
		"दिनेश":                      "दिनेश",  // Devanagari vowel signs survive
		"abcdefghijklmnopqrstuvwxyz": "abcdefghijklmnopqrst",
	}
	for in, want := range cases {
		if got := profile.Base(in); got != want {
			t.Errorf("Base(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUsernameCandidate(t *testing.T) {
	for _, name := range []string{"דני כהן", "Alice", "😀", "", "محمد", "Иван", "李", "x y z 1 2 3 4 5 6 7 8 9 0 a b c d"} {
		c := profile.Candidate(name)
		if !suffixRE.MatchString(c) {
			t.Errorf("Candidate(%q) = %q: no 4-char suffix", name, c)
		}
		if n := utf8.RuneCountInString(c); n > profile.MaxBase+1+profile.SuffixLen {
			t.Errorf("Candidate(%q) too long: %d", name, n)
		}
		if !profile.ValidLookup(c) {
			t.Errorf("Candidate(%q) = %q not a valid lookup form", name, c)
		}
	}
	if c := profile.Candidate("😀🎉"); !strings.HasPrefix(c, "user_") {
		t.Errorf("emoji-only = %q, want user_xxxx", c)
	}
	if c := profile.Candidate("דני כהן"); !strings.HasPrefix(c, "דני_כהן_") {
		t.Errorf("hebrew = %q", c)
	}
}

func TestUsernameGenerateRetriesOnCollision(t *testing.T) {
	seen := 0
	taken := func(_ context.Context, u string) (bool, error) {
		seen++
		return seen < 3, nil
	}
	u, err := profile.Generate(context.Background(), "Dana", taken)
	if err != nil || seen != 3 || !strings.HasPrefix(u, "dana_") {
		t.Fatalf("Generate = %q, %v after %d tries", u, err, seen)
	}
	always := func(context.Context, string) (bool, error) { return true, nil }
	if _, err := profile.Generate(context.Background(), "Dana", always); err == nil {
		t.Fatal("Generate succeeded with every candidate taken")
	}
}

func TestDisplayNameValidation(t *testing.T) {
	ok := map[string]string{
		"  Dana  ":              "Dana",
		"דני כהן":               "דני כהן",
		"Ana   María":           "Ana María",
		"👩‍💻 Coder":             "👩‍💻 Coder",
		"Ⅻ":                     "Ⅻ",
		strings.Repeat("a", 40): strings.Repeat("a", 40),
	}
	for in, want := range ok {
		if got, err := profile.DisplayName(in); err != nil || got != want {
			t.Errorf("DisplayName(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "   ", strings.Repeat("a", 41), "evil\u202Eabc", "a\u200Bb", "x\u0000", "line\nbreak",
		"\u3164", "\u2066x\u2069", "\uFEFFbom", "\u200d", "a\u200e"} {
		if _, err := profile.DisplayName(bad); err == nil {
			t.Errorf("DisplayName(%q) accepted", bad)
		}
	}
}

func TestUsernameNormalizeLookup(t *testing.T) {
	if profile.Normalize("@ＤＡＮＡ_x2ab") != "dana_x2ab" {
		t.Error("NFKC+lower")
	}
	col, val, ok := normalizeHandle("@דני_כהן_ab2c")
	if !ok || col != "handle" || val != "דני_כהן_ab2c" {
		t.Errorf("unicode lookup: %q %q %v", col, val, ok)
	}
	if _, _, ok := normalizeHandle("@bad name"); ok {
		t.Error("space accepted")
	}
	if !profile.IsPlaceholder("devprimary1a2b") || profile.IsPlaceholder("dana_ab2c") {
		t.Error("placeholder detection")
	}
}
