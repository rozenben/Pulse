package graph

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
	"pulse/services/internal/session"
)

// MountContacts registers the Contacts API (§11.6a). All routes are
// session-only: HandleRead refuses onboarding-scope tokens.
func (s *Service) MountContacts(mux *http.ServeMux, gw *gateway.Gateway) {
	gw.HandleRead(mux, "GET /v1/contacts", s.httpListContacts)
	gw.HandleRead(mux, "POST /v1/contacts", s.httpCreateContact)
	gw.HandleRead(mux, "POST /v1/contacts/from-conversation", s.httpContactFromConversation)
	gw.HandleRead(mux, "POST /v1/contacts/import", s.httpImportContacts)
	gw.HandleRead(mux, "POST /v1/contacts/discover", s.httpDiscover)
	gw.HandleRead(mux, "PATCH /v1/contacts/{id}", s.httpEditContact)
	gw.HandleRead(mux, "DELETE /v1/contacts/{id}", s.httpDeleteContact)
}

func (s *Service) contactLimit(ctx context.Context, p session.Principal, cost int) error {
	if s.d.Limiter == nil {
		return nil
	}
	return s.d.Limiter.Check(ctx, ContactWrite, ids.Wire(ids.User, p.UserID), cost)
}

func (s *Service) httpListContacts(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	offset := 0
	if c := r.URL.Query().Get("cursor"); c != "" {
		n, err := strconv.Atoi(c)
		if err != nil || n < 0 || n > MaxContacts {
			fail(w, r, problem.New(problem.BadRequest, "malformed cursor"))
			return
		}
		offset = n
	}
	list, next, err := s.listContacts(r.Context(), p.UserID, offset)
	if err != nil {
		fail(w, r, err)
		return
	}
	body := map[string]any{"contacts": list, "next_cursor": nil}
	if next > 0 {
		body["next_cursor"] = strconv.Itoa(next)
	}
	gateway.WriteJSON(w, http.StatusOK, body)
}

func (s *Service) httpCreateContact(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	var rc rawContact
	if err := DecodeStrict(w, r, 8192, &rc); err != nil {
		fail(w, r, err)
		return
	}
	in, reason := validateContact(rc)
	if reason != "" {
		fail(w, r, problem.New(problem.BadRequest, "invalid contact: %s", reason))
		return
	}
	if err := s.contactLimit(r.Context(), p, 1); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	var c Contact
	err := pgx.BeginFunc(ctx, s.d.Pool, func(tx pgx.Tx) error {
		n, err := countContacts(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		if id, found, err := findExisting(ctx, tx, p.UserID, in); err != nil {
			return err
		} else if found {
			pr := problem.New(problem.ContactExists, "a contact with that phone or username exists")
			pr.Extra = map[string]any{"contact_id": ids.Wire(ids.Contact, id)}
			return pr
		}
		if n >= MaxContacts {
			return problem.New(problem.ContactLimit, "at most %d contacts", MaxContacts)
		}
		id, err := insertContact(ctx, tx, p.UserID, s.now(), in, "MANUAL", nil)
		if err != nil {
			return err
		}
		c, err = s.getContact(ctx, tx, p.UserID, id)
		return err
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusCreated, c)
}

// optString distinguishes an absent member from null or a value.
type optString struct {
	Set   bool
	Value *string
}

func (o *optString) UnmarshalJSON(b []byte) error {
	o.Set = true
	return json.Unmarshal(b, &o.Value)
}

func (s *Service) httpEditContact(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	id, err := ids.ParseKind(r.PathValue("id"), ids.Contact)
	if err != nil {
		fail(w, r, problem.New(problem.NotFound, "no such contact"))
		return
	}
	var b struct {
		Version     int       `json:"version"`
		DisplayName optString `json:"display_name"`
		Phone       optString `json:"phone_e164"`
		Username    optString `json:"username"`
		Note        optString `json:"note"`
	}
	if err := DecodeStrict(w, r, 8192, &b); err != nil {
		fail(w, r, err)
		return
	}
	if b.Version < 1 {
		fail(w, r, problem.New(problem.BadRequest, "version is required"))
		return
	}
	if err := s.contactLimit(r.Context(), p, 1); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	var out Contact
	err = pgx.BeginFunc(ctx, s.d.Pool, func(tx pgx.Tx) error {
		cur, err := s.getContact(ctx, tx, p.UserID, id)
		if err != nil {
			return err
		}
		if cur.Version != b.Version {
			return problem.New(problem.ContactConflict, "contact changed since version %d", b.Version)
		}
		rc := rawContact{DisplayName: cur.DisplayName, Phone: cur.Phone, Username: cur.Username, Note: cur.Note}
		if b.DisplayName.Set {
			rc.DisplayName = ""
			if b.DisplayName.Value != nil {
				rc.DisplayName = *b.DisplayName.Value
			}
		}
		if b.Phone.Set {
			rc.Phone = b.Phone.Value
		}
		if b.Username.Set {
			rc.Username = b.Username.Value
		}
		if b.Note.Set {
			rc.Note = b.Note.Value
		}
		in, reason := validateContact(rc)
		if reason != "" {
			return problem.New(problem.BadRequest, "invalid contact: %s", reason)
		}
		// A changed phone or username drops the server-set link; it is
		// re-established only by discovery or "save from chat".
		changed := !eqp(in.Phone, cur.Phone) || !eqp(in.Username, cur.Username)
		_, err = tx.Exec(ctx, `UPDATE contacts SET display_name = $3, phone_e164 = $4, username = $5, note = $6,
			linked_user_id = CASE WHEN $7 THEN NULL ELSE linked_user_id END,
			version = version + 1, updated_at = $8 WHERE owner_user_id = $1 AND id = $2`,
			p.UserID, id, in.DisplayName, in.Phone, in.Username, in.Note, changed, s.now())
		if isUniqueViolation(err) {
			return problem.New(problem.ContactExists, "another contact has that phone or username")
		}
		if err != nil {
			return err
		}
		out, err = s.getContact(ctx, tx, p.UserID, id)
		return err
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, out)
}

func eqp(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (s *Service) httpDeleteContact(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	id, err := ids.ParseKind(r.PathValue("id"), ids.Contact)
	if err != nil {
		fail(w, r, problem.New(problem.NotFound, "no such contact"))
		return
	}
	if err := s.contactLimit(r.Context(), p, 1); err != nil {
		fail(w, r, err)
		return
	}
	tag, err := s.d.Pool.Exec(r.Context(), `DELETE FROM contacts WHERE owner_user_id = $1 AND id = $2`, p.UserID, id)
	if err != nil {
		fail(w, r, err)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, r, problem.New(problem.NotFound, "no such contact"))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// accountLimit scales a limit to 25% for accounts younger than 7 days.
func (s *Service) accountLimit(ctx context.Context, user ids.UUID, l ratelimit.Limit) (ratelimit.Limit, error) {
	var created time.Time
	if err := s.d.Pool.QueryRow(ctx, `SELECT created_at FROM users WHERE id = $1`, user).Scan(&created); err != nil {
		return l, err
	}
	return ratelimit.ForAccount(l, created, s.now()), nil
}
