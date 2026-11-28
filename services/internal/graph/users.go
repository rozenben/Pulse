package graph

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
)

// UserLookup bounds exact-handle lookups per session user: enough to start a
// handful of chats, far too few to enumerate a phone-number space.
var UserLookup = ratelimit.Limit{Name: "USER_LOOKUP", Capacity: 30, Window: time.Hour}

// lookupFloor is the minimum time a lookup takes, hit or miss, so response
// latency does not reveal whether a handle exists.
const lookupFloor = 60 * time.Millisecond

var (
	e164RE     = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)
	usernameRE = regexp.MustCompile(`^[A-Za-z0-9_.]{3,32}$`)
)

// MountUsers registers the people-finding and profile routes (session-only).
func (s *Service) MountUsers(mux *http.ServeMux, gw *gateway.Gateway) {
	gw.HandleRead(mux, "GET /v1/users/lookup", s.httpLookup)
	gw.HandleRead(mux, "GET /v1/users/{id}", s.httpUser)
	gw.HandleRead(mux, "GET /v1/me", s.httpMe)
	gw.HandleRead(mux, "PATCH /v1/me", s.httpUpdateMe)
}

// normalizeHandle accepts an E.164 phone or @username (the @ is optional for
// usernames). Anything else is malformed; no partial forms are accepted.
func normalizeHandle(raw string) (col, val string, ok bool) {
	h := strings.TrimSpace(raw)
	if strings.HasPrefix(h, "+") {
		h = strings.NewReplacer(" ", "", "-", "", ".", "", "(", "", ")", "", "\u00a0", "").Replace(h)
		if e164RE.MatchString(h) {
			return "phone_e164", h, true
		}
		return "", "", false
	}
	h = strings.TrimPrefix(h, "@")
	if usernameRE.MatchString(h) {
		return "handle", h, true
	}
	return "", "", false
}

// httpLookup is GET /v1/users/lookup?handle=. Exact match only; unknown,
// blocked (either direction) and deleted users all yield the same 404.
func (s *Service) httpLookup(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	start := time.Now()
	if s.d.Limiter != nil {
		if err := s.d.Limiter.Check(ctx, UserLookup, ids.Wire(ids.User, p.UserID), 1); err != nil {
			fail(w, r, err)
			return
		}
	}
	col, val, valid := normalizeHandle(r.URL.Query().Get("handle"))
	if !valid {
		fail(w, r, problem.New(problem.BadRequest, "handle must be an E.164 phone number or @username"))
		return
	}
	// One query for every outcome: existence and block state are decided in
	// SQL, so hit/miss/blocked cost the same round trip.
	var id ids.UUID
	var handle, display string
	err := s.d.Pool.QueryRow(ctx, `SELECT u.id, u.handle, u.display_name FROM users u
		WHERE u.`+col+` = $1 AND u.deleted_at IS NULL AND u.status = 'ACTIVE'
		AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker_id = u.id AND b.blocked_id = $2)
		                                   OR (b.blocker_id = $2 AND b.blocked_id = u.id))`,
		val, p.UserID).Scan(&id, &handle, &display)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		fail(w, r, err)
		return
	}
	// A latency floor for both outcomes.
	if d := lookupFloor - time.Since(start); d > 0 {
		time.Sleep(d)
	}
	if !found {
		fail(w, r, problem.New(problem.NotFound, "no account with that handle"))
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{
		"user_id": ids.Wire(ids.User, id), "username": handle, "display_name": display})
}

// httpUser is GET /v1/users/{id}: public profile basics, hidden across blocks.
func (s *Service) httpUser(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	u, err := ids.ParseKind(r.PathValue("id"), ids.User)
	if err != nil {
		fail(w, r, problem.New(problem.NotFound, "no such user"))
		return
	}
	if u != p.UserID {
		if b, err := Blocked(ctx, s.d.Pool, u, p.UserID); err != nil || b {
			if err == nil {
				err = problem.New(problem.NotFound, "no such user")
			}
			fail(w, r, err)
			return
		}
	}
	var handle, display string
	err = s.d.Pool.QueryRow(ctx, `SELECT handle, display_name FROM users WHERE id = $1 AND deleted_at IS NULL`, u).
		Scan(&handle, &display)
	if errors.Is(err, pgx.ErrNoRows) {
		err = problem.New(problem.NotFound, "no such user")
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{
		"user_id": ids.Wire(ids.User, u), "username": handle, "display_name": display})
}

// httpMe is GET /v1/me: the caller's own profile.
func (s *Service) httpMe(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	var handle, display string
	var phone, email *string
	if err := s.d.Pool.QueryRow(r.Context(), `SELECT handle, display_name, phone_e164, email::text FROM users WHERE id = $1`,
		p.UserID).Scan(&handle, &display, &phone, &email); err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"user_id": ids.Wire(ids.User, p.UserID),
		"username": handle, "display_name": display, "phone": phone, "email": email})
}

// httpUpdateMe is PATCH /v1/me {display_name}: a session-only profile edit.
func (s *Service) httpUpdateMe(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	var b struct {
		DisplayName string `json:"display_name"`
	}
	if err := DecodeStrict(w, r, 4096, &b); err != nil {
		fail(w, r, err)
		return
	}
	name := strings.TrimSpace(b.DisplayName)
	if name == "" || utf8.RuneCountInString(name) > 64 || strings.ContainsAny(name, "\x00\n\r") {
		fail(w, r, problem.New(problem.BadRequest, "display_name must be 1-64 characters"))
		return
	}
	if err := s.limit(r.Context(), p); err != nil {
		fail(w, r, err)
		return
	}
	if _, err := s.d.Pool.Exec(r.Context(), `UPDATE users SET display_name = $2 WHERE id = $1`, p.UserID, name); err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"display_name": name})
}
