package gated

// Test hooks for the external test package.

// TokenOf returns v's verification token.
func TokenOf(v *Verified) string { return v.token }

// SetToken replaces v's verification token.
func SetToken(v *Verified, tok string) { v.token = tok }
