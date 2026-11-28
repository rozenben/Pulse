// Package profile holds the display-name and @username rules (DESIGN.md
// "Display names and usernames"): display-name validation, username
// generation from a display name in any script, and the one normalisation
// (NFKC + lowercase) used for storage, uniqueness and lookup.
package profile

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	// MaxDisplayName is the display-name limit in characters (runes) after trimming.
	MaxDisplayName = 40
	// MaxBase is the generated username base length before the suffix.
	MaxBase = 20
	// SuffixLen is the random suffix length.
	SuffixLen = 4
	// MaxUsername bounds any username accepted for lookup.
	MaxUsername    = 32
	suffixAlphabet = "abcdefghijklmnopqrstuvwxyz23456789"
)

// ErrDisplayName is returned for an unusable display name.
var ErrDisplayName = errors.New("display name must be 1-40 characters with no control or invisible characters")

// invisible lists letters/spaces that render as nothing (filler characters
// abused for blank or spoofed names) in addition to the Cc/Cf categories.
var invisible = map[rune]bool{
	0x115F: true, 0x1160: true, 0x3164: true, 0xFFA0: true, 0x2800: true, 0x180E: true,
	0x034F: true, // combining grapheme joiner
}

// DisplayName validates and canonicalises a display name: trimmed, internal
// whitespace runs collapsed to one space, NFC, 1-40 runes, any script and
// emoji. Control, format (bidi overrides, zero-width space, BOM, ...) and
// invisible filler characters are rejected; ZWJ/ZWNJ are allowed between
// visible characters (emoji sequences, Persian and Indic orthography).
func DisplayName(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrDisplayName
	}
	var b strings.Builder
	space := false
	for _, r := range strings.TrimSpace(raw) {
		switch {
		case r == ' ' || r == '\t' || r == '\u00a0' || r == '\u3000':
			space = true
			continue
		case r == '\u200c' || r == '\u200d':
			// joiners: allowed, but only inside a name (checked below)
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r),
			unicode.Is(unicode.Zp, r), unicode.Is(unicode.Zs, r), unicode.Is(unicode.Co, r),
			invisible[r], r == utf8.RuneError, !unicode.IsPrint(r) && !unicode.Is(unicode.Mn, r) && !unicode.Is(unicode.Me, r) && !unicode.Is(unicode.Mc, r):
			return "", ErrDisplayName
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	s := norm.NFC.String(b.String())
	n := utf8.RuneCountInString(s)
	if n == 0 || n > MaxDisplayName {
		return "", ErrDisplayName
	}
	first, _ := utf8.DecodeRuneInString(s)
	last, _ := utf8.DecodeLastRuneInString(s)
	if first == '\u200c' || first == '\u200d' || last == '\u200c' || last == '\u200d' ||
		strings.Contains(s, "\u200d ") || strings.Contains(s, " \u200d") ||
		strings.Contains(s, "\u200c ") || strings.Contains(s, " \u200c") {
		return "", ErrDisplayName
	}
	// A name made only of marks/joiners renders as nothing.
	visible := false
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSymbol(r) || unicode.IsPunct(r) || unicode.IsNumber(r) {
			visible = true
			break
		}
	}
	if !visible {
		return "", ErrDisplayName
	}
	return s, nil
}

// Normalize is the username normalisation for storage, uniqueness and
// lookup: NFKC, then lowercase, without a leading '@'.
func Normalize(raw string) string {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "@")
	return strings.ToLower(norm.NFKC.String(s))
}

// ValidLookup reports whether a normalised username is well-formed for an
// exact lookup: 1-32 letters, digits, combining marks, '_' or '.'.
func ValidLookup(u string) bool {
	n := utf8.RuneCountInString(u)
	if n < 3 || n > MaxUsername {
		return false
	}
	for _, r := range u {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// cjk scripts are treated as one script so Japanese (Han + kana) and Korean
// (Hangul + Hanja) names survive; none of them is confusable with another.
var cjk = map[string]bool{"Han": true, "Hiragana": true, "Katakana": true, "Hangul": true, "Bopomofo": true}

// scriptOf returns the script name of r ("Common"/"Inherited" included).
func scriptOf(r rune) string {
	for name, t := range unicode.Scripts {
		if name == "Common" || name == "Inherited" {
			continue
		}
		if unicode.Is(t, r) {
			if cjk[name] {
				return "CJK"
			}
			return name
		}
	}
	if unicode.Is(unicode.Inherited, r) {
		return "Inherited"
	}
	return "Common"
}

// Base derives the username base from a display name: NFKC + lowercase,
// keep letters (and combining marks) of the first letter's script plus
// digits of that script or Common, replace every run of anything else with
// one '_', trim '_' and cut to 20 characters. "" when nothing usable remains.
func Base(display string) string {
	s := strings.ToLower(norm.NFKC.String(display))
	script := ""
	for _, r := range s {
		if unicode.IsLetter(r) {
			script = scriptOf(r)
			break
		}
	}
	var out []rune
	sep, kept := false, false
	for _, r := range s {
		keep := false
		switch {
		case unicode.IsLetter(r):
			keep = scriptOf(r) == script
		case unicode.Is(unicode.Nd, r):
			sc := scriptOf(r)
			keep = sc == "Common" || sc == script
		case unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r):
			sc := scriptOf(r)
			keep = kept && !sep && (sc == script || sc == "Inherited")
		}
		if !keep {
			sep = true
			continue
		}
		if sep && len(out) > 0 {
			out = append(out, '_')
		}
		sep = false
		kept = true
		out = append(out, r)
	}
	if len(out) > MaxBase {
		out = out[:MaxBase]
	}
	// never end on '_' or start with a dangling combining mark
	res := strings.Trim(string(out), "_")
	return res
}

// Suffix returns n random characters from [a-z2-9].
func Suffix(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = suffixAlphabet[int(b[i])%len(suffixAlphabet)]
	}
	return string(b)
}

// Candidate is one generated username: base (or "user") + "_" + suffix.
func Candidate(display string) string {
	base := Base(display)
	if base == "" {
		base = "user"
	}
	return base + "_" + Suffix(SuffixLen)
}

// Taken reports whether a normalised username already exists.
type Taken func(ctx context.Context, username string) (bool, error)

// Generate returns a free username for display, retrying on collision.
func Generate(ctx context.Context, display string, taken Taken) (string, error) {
	for i := 0; i < 16; i++ {
		c := Normalize(Candidate(display))
		t, err := taken(ctx, c)
		if err != nil {
			return "", err
		}
		if !t {
			return c, nil
		}
	}
	return "", fmt.Errorf("profile: could not allocate a username for %q", display)
}

var placeholderRE = regexp.MustCompile(`^devprimary[0-9a-f]+$`)

// IsPlaceholder reports whether a username is an auto-generated dev/review
// placeholder (pulse-devprimary without a display name) that is replaced by a
// name-based username on the first display-name save.
func IsPlaceholder(username string) bool { return placeholderRE.MatchString(strings.ToLower(username)) }
