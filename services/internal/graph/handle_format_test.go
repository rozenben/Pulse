package graph

import "testing"

func TestLookupHandleAcceptsPhoneFormatting(t *testing.T) {
	for _, in := range []string{"+15550100123", "+1 555 010 0123", "+1-555-010-0123", "+1 (555) 010.0123"} {
		col, val, ok := normalizeHandle(in)
		if !ok || col != "phone_e164" || val != "+15550100123" {
			t.Errorf("normalizeHandle(%q) = %q, %q, %v", in, col, val, ok)
		}
	}
	for _, bad := range []string{"+1 555", "+1 555 010 0123 x", "+15550100123abc"} {
		if _, _, ok := normalizeHandle(bad); ok {
			t.Errorf("normalizeHandle(%q) accepted", bad)
		}
	}
	if col, val, ok := normalizeHandle("@alice_1"); ok && (col != "handle" || val != "alice_1") {
		t.Errorf("username lookup changed: %q %q", col, val)
	}
}
