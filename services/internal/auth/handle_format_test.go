package auth

import "testing"

func TestNormalizeHandleAcceptsPhoneFormatting(t *testing.T) {
	for in, want := range map[string]string{
		"+15550100123":      "+15550100123",
		" +1 555 010 0123 ": "+15550100123",
		"+1-555-010-0123":   "+15550100123",
		"+1 (555) 010.0123": "+15550100123",
		"+1 555 0100123":    "+15550100123",
	} {
		got, ch, ok := normalizeHandle(in)
		if !ok || got != want || ch != "SMS" {
			t.Errorf("normalizeHandle(%q) = %q, %q, %v; want %q, SMS, true", in, got, ch, ok, want)
		}
	}
	for _, bad := range []string{"+1 555", "+0 555 010 0123", "+1 555 010 0123 x", "+"} {
		if _, _, ok := normalizeHandle(bad); ok {
			t.Errorf("normalizeHandle(%q) accepted", bad)
		}
	}
}
