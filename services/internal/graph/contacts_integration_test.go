package graph_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"pulse/services/internal/stacktest"
)

func contactsOf(t *testing.T, s *stacktest.Stack, a *stacktest.Account) []map[string]any {
	t.Helper()
	r := s.Do(a.Dev, "GET", "/v1/contacts", nil, a.AT)
	s.Want(r, 200, "")
	var out []map[string]any
	for _, c := range r.Body["contacts"].([]any) {
		out = append(out, c.(map[string]any))
	}
	return out
}

func TestContactsCRUDAndPrivacy(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	alice, bob := s.FirstDevice("android"), s.FirstDevice("ios")

	// Session required; onboarding-scope tokens are refused.
	s.Want(s.Do(nil, "GET", "/v1/contacts", nil, ""), 401, "SESSION_INVALID")
	pend := s.StartOnboarding(alice.Phone, s.Device("ios"))
	s.Want(s.Do(pend.Dev, "GET", "/v1/contacts", nil, pend.AT), 403, "ONBOARDING_SCOPE")
	s.Want(s.Do(pend.Dev, "POST", "/v1/contacts", map[string]any{"display_name": "X", "phone_e164": "+14155550100"}, pend.AT), 403, "ONBOARDING_SCOPE")

	// Create.
	c := s.Do(alice.Dev, "POST", "/v1/contacts", map[string]any{"display_name": "Zed", "phone_e164": "+14155550100", "note": "gym"}, alice.AT)
	s.Want(c, 201, "")
	id := c.Body["contact_id"].(string)
	if !strings.HasPrefix(id, "ctc_") || c.Body["on_pulse"] != false || c.Body["version"].(float64) != 1 {
		t.Fatalf("create: %s", c.Raw)
	}
	// Duplicate phone -> 409 with the existing id.
	d := s.Do(alice.Dev, "POST", "/v1/contacts", map[string]any{"display_name": "Zed2", "phone_e164": "+14155550100"}, alice.AT)
	s.Want(d, 409, "CONTACT_EXISTS")
	if d.Body["contact_id"] != id {
		t.Fatalf("duplicate: %s", d.Raw)
	}
	// Malformed input.
	for _, bad := range []map[string]any{
		{"display_name": "", "phone_e164": "+14155550101"},
		{"display_name": "No handle"},
		{"display_name": "Bad", "phone_e164": "4155550101"},
		{"display_name": "Bad", "phone_e164": "+1 415"},
		{"display_name": "Bad", "username": "a"},
		{"display_name": strings.Repeat("x", 101), "phone_e164": "+14155550101"},
		{"display_name": "Bad", "phone_e164": "+14155550101", "note": strings.Repeat("n", 501)},
		{"display_name": "Bad", "phone_e164": "+14155550101", "linked_user_id": bob.UserID},
	} {
		s.Want(s.Do(alice.Dev, "POST", "/v1/contacts", bad, alice.AT), 400, "BAD_REQUEST")
	}
	// Edit with version; stale version -> 409 CONTACT_CONFLICT.
	e := s.Do(alice.Dev, "PATCH", "/v1/contacts/"+id, map[string]any{"version": 1, "display_name": "Zed Z", "note": nil}, alice.AT)
	s.Want(e, 200, "")
	if e.Body["display_name"] != "Zed Z" || e.Body["note"] != nil || e.Body["version"].(float64) != 2 {
		t.Fatalf("edit: %s", e.Raw)
	}
	s.Want(s.Do(alice.Dev, "PATCH", "/v1/contacts/"+id, map[string]any{"version": 1, "display_name": "Old"}, alice.AT), 409, "CONTACT_CONFLICT")

	// Bob can neither see, edit nor delete Alice's contact (404, not 403).
	if len(contactsOf(t, s, bob)) != 0 {
		t.Fatal("bob sees alice's contacts")
	}
	s.Want(s.Do(bob.Dev, "PATCH", "/v1/contacts/"+id, map[string]any{"version": 2, "display_name": "Hijack"}, bob.AT), 404, "NOT_FOUND")
	s.Want(s.Do(bob.Dev, "DELETE", "/v1/contacts/"+id, nil, bob.AT), 404, "NOT_FOUND")
	s.Want(s.Do(alice.Dev, "DELETE", "/v1/contacts/ctc_garbage", nil, alice.AT), 404, "NOT_FOUND")

	// Save from chat: the peer of a DIRECT conversation; links the user and
	// never reveals the peer's phone.
	cv := s.Do(alice.Dev, "POST", "/v1/conversations", map[string]any{"kind": "DIRECT", "peer_user_id": bob.UserID}, alice.AT)
	if cv.Status >= 300 {
		t.Fatalf("conversation: %s", cv.Raw)
	}
	cid := cv.Body["conversation_id"].(string)
	fc := s.Do(alice.Dev, "POST", "/v1/contacts/from-conversation", map[string]any{"conversation_id": cid, "display_name": "Bobby"}, alice.AT)
	s.Want(fc, 201, "")
	if fc.Body["linked_user_id"] != bob.UserID || fc.Body["on_pulse"] != true || fc.Body["phone_e164"] != nil || fc.Body["source"] != "CHAT" {
		t.Fatalf("from-conversation: %s", fc.Raw)
	}
	s.Want(s.Do(alice.Dev, "POST", "/v1/contacts/from-conversation", map[string]any{"conversation_id": cid}, alice.AT), 200, "")
	// A third user who is not a member cannot save from that conversation.
	carol := s.FirstDevice("android")
	s.Want(s.Do(carol.Dev, "POST", "/v1/contacts/from-conversation", map[string]any{"conversation_id": cid}, carol.AT), 404, "NOT_FOUND")

	// A block hides the link but keeps the row.
	s.Want(s.Do(bob.Dev, "POST", "/v1/blocks", map[string]any{"user_id": alice.UserID}, bob.AT), 200, "")
	for _, c := range contactsOf(t, s, alice) {
		if c["display_name"] == "Bobby" && (c["on_pulse"] != false || c["linked_user_id"] != nil) {
			t.Fatalf("blocked contact still linked: %v", c)
		}
	}
	// Delete.
	s.Want(s.Do(alice.Dev, "DELETE", "/v1/contacts/"+id, nil, alice.AT), 204, "")
	if n := s.Count(`SELECT count(*) FROM contacts`); n != 1 {
		t.Fatalf("contacts after delete: %d", n)
	}
}

func TestContactsImportAndDiscover(t *testing.T) {
	s := stacktest.New(t, stacktest.Options{})
	alice, bob, carol := s.FirstDevice("android"), s.FirstDevice("ios"), s.FirstDevice("android")

	imp := s.Do(alice.Dev, "POST", "/v1/contacts/import", map[string]any{"source": "VCF", "entries": []map[string]any{
		{"display_name": "Bob", "phone_e164": bob.Phone},
		{"display_name": "Carol", "phone_e164": carol.Phone},
		{"display_name": "Nobody", "phone_e164": "+493012345678"},
		{"display_name": "Bob again", "phone_e164": bob.Phone, "note": "work"},
		{"display_name": "Broken", "phone_e164": "12"},
		{"display_name": "Dup", "phone_e164": carol.Phone},
	}}, alice.AT)
	s.Want(imp, 200, "")
	if imp.Body["created"].(float64) != 3 || imp.Body["updated"].(float64) != 1 || len(imp.Body["skipped"].([]any)) != 2 {
		t.Fatalf("import: %s", imp.Raw)
	}
	// Import validation.
	s.Want(s.Do(alice.Dev, "POST", "/v1/contacts/import", map[string]any{"source": "LDAP", "entries": []map[string]any{{"display_name": "x", "phone_e164": "+14155550100"}}}, alice.AT), 400, "BAD_REQUEST")
	big := make([]map[string]any, 501)
	for i := range big {
		big[i] = map[string]any{"display_name": "x", "phone_e164": fmt.Sprintf("+1415%07d", i*7)}
	}
	s.Want(s.Do(alice.Dev, "POST", "/v1/contacts/import", map[string]any{"source": "CSV", "entries": big}, alice.AT), 400, "BAD_REQUEST")

	// Carol blocks Alice: discovery omits her exactly like an unknown number.
	s.Want(s.Do(carol.Dev, "POST", "/v1/blocks", map[string]any{"user_id": alice.UserID}, carol.AT), 200, "")
	disc := s.Do(alice.Dev, "POST", "/v1/contacts/discover", map[string]any{
		"phones_e164": []string{bob.Phone, carol.Phone, "+493012345678"}}, alice.AT)
	s.Want(disc, 200, "")
	ms := disc.Body["matches"].([]any)
	if len(ms) != 1 {
		t.Fatalf("discover: %s", disc.Raw)
	}
	m := ms[0].(map[string]any)
	if m["user_id"] != bob.UserID || m["phone_e164"] != bob.Phone || len(m) != 4 {
		t.Fatalf("match reveals too much: %v", m)
	}
	onPulse := 0
	for _, c := range contactsOf(t, s, alice) {
		if c["on_pulse"] == true {
			onPulse++
		}
	}
	if onPulse != 1 {
		t.Fatalf("on_pulse contacts = %d", onPulse)
	}
	// Bob's contacts are untouched by Alice's import (no notification, no rows).
	if len(contactsOf(t, s, bob)) != 0 {
		t.Fatal("contact rows leaked to bob")
	}
	// Prefix / malformed / oversize inputs are refused.
	s.Want(s.Do(alice.Dev, "POST", "/v1/contacts/discover", map[string]any{"phones_e164": []string{"+1555"}}, alice.AT), 400, "BAD_REQUEST")
	s.Want(s.Do(alice.Dev, "POST", "/v1/contacts/discover", map[string]any{"phones_e164": []string{}}, alice.AT), 400, "BAD_REQUEST")
	many := make([]string, 101)
	for i := range many {
		many[i] = fmt.Sprintf("+4930%07d", i*13)
	}
	s.Want(s.Do(alice.Dev, "POST", "/v1/contacts/discover", map[string]any{"phones_e164": many}, alice.AT), 400, "BAD_REQUEST")

	// New accounts get 25%: 2 requests per minute.
	s.Want(s.Do(alice.Dev, "POST", "/v1/contacts/discover", map[string]any{"phones_e164": []string{bob.Phone}}, alice.AT), 200, "")
	s.Want(s.Do(alice.Dev, "POST", "/v1/contacts/discover", map[string]any{"phones_e164": []string{bob.Phone}}, alice.AT), 429, "RATE_LIMITED")

	// Daily cap: 250 numbers for a new account.
	s.Clk.Advance(time.Minute)
	hundred := func(base int) []string {
		out := make([]string, 100)
		for i := range out {
			out[i] = fmt.Sprintf("+4930%07d", base+i*17)
		}
		return out
	}
	s.Want(s.Do(bob.Dev, "POST", "/v1/contacts/discover", map[string]any{"phones_e164": hundred(0)}, bob.AT), 200, "")
	s.Want(s.Do(bob.Dev, "POST", "/v1/contacts/discover", map[string]any{"phones_e164": hundred(5000)}, bob.AT), 200, "")
	s.Clk.Advance(time.Minute)
	r := s.Do(bob.Dev, "POST", "/v1/contacts/discover", map[string]any{"phones_e164": hundred(9000)}, bob.AT)
	s.Want(r, 429, "RATE_LIMITED")

	// Sequential range scan: refused and locked out for the day.
	seq := []string{"+493055500001", "+493055500002", "+493055500003", "+493055500004", "+493055500005"}
	s.Want(s.Do(carol.Dev, "POST", "/v1/contacts/discover", map[string]any{"phones_e164": seq}, carol.AT), 429, "RATE_LIMITED")
	s.Clk.Advance(2 * time.Minute)
	s.Want(s.Do(carol.Dev, "POST", "/v1/contacts/discover", map[string]any{"phones_e164": []string{bob.Phone}}, carol.AT), 429, "RATE_LIMITED")
}
