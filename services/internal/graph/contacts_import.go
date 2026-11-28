package graph

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/gateway"
	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

// httpContactFromConversation is POST /v1/contacts/from-conversation: save
// the peer of a DIRECT conversation the caller is a current member of. The
// peer's phone is never revealed; the row carries username + linked_user_id.
func (s *Service) httpContactFromConversation(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	var b struct {
		ConversationID string  `json:"conversation_id"`
		DisplayName    *string `json:"display_name"`
	}
	if err := DecodeStrict(w, r, 4096, &b); err != nil {
		fail(w, r, err)
		return
	}
	cid, err := ids.ParseKind(b.ConversationID, ids.Conversation)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "conversation_id is malformed"))
		return
	}
	if err := s.contactLimit(r.Context(), p, 1); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	var peer ids.UUID
	var handle, display string
	err = s.d.Pool.QueryRow(ctx, `SELECT u.id, lower(u.handle::text), u.display_name
		FROM conversations c
		JOIN conversation_members me ON me.conversation_id = c.id AND me.user_id = $2 AND me.left_at IS NULL
		JOIN conversation_members o ON o.conversation_id = c.id AND o.user_id <> $2
		JOIN users u ON u.id = o.user_id AND u.deleted_at IS NULL
		WHERE c.id = $1 AND c.kind = 'DIRECT'`, cid, p.UserID).Scan(&peer, &handle, &display)
	if errors.Is(err, pgx.ErrNoRows) {
		// Identical for unknown conversations and ones the caller is not in.
		err = problem.New(problem.NotFound, "no such conversation")
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	rc := rawContact{DisplayName: display, Username: &handle}
	if b.DisplayName != nil && strings.TrimSpace(*b.DisplayName) != "" {
		rc.DisplayName = *b.DisplayName
	}
	in, reason := validateContact(rc)
	if reason != "" {
		fail(w, r, problem.New(problem.BadRequest, "invalid contact: %s", reason))
		return
	}
	status := http.StatusCreated
	var c Contact
	err = pgx.BeginFunc(ctx, s.d.Pool, func(tx pgx.Tx) error {
		n, err := countContacts(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		var id ids.UUID
		err = tx.QueryRow(ctx, `SELECT id FROM contacts WHERE owner_user_id = $1
			AND (linked_user_id = $2 OR username = $3) ORDER BY created_at LIMIT 1`, p.UserID, peer, handle).Scan(&id)
		switch {
		case err == nil:
			status = http.StatusOK
			if _, err := tx.Exec(ctx, `UPDATE contacts SET linked_user_id = $3,
				username = COALESCE(username, $4), version = version + 1, updated_at = $5
				WHERE owner_user_id = $1 AND id = $2`, p.UserID, id, peer, handle, s.now()); err != nil {
				return err
			}
		case errors.Is(err, pgx.ErrNoRows):
			if n >= MaxContacts {
				return problem.New(problem.ContactLimit, "at most %d contacts", MaxContacts)
			}
			if id, err = insertContact(ctx, tx, p.UserID, s.now(), in, "CHAT", &peer); err != nil {
				return err
			}
		default:
			return err
		}
		c, err = s.getContact(ctx, tx, p.UserID, id)
		return err
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, status, c)
}

type skipped struct {
	Index  int    `json:"index"`
	Reason string `json:"reason"`
}

// httpImportContacts is POST /v1/contacts/import: merge-only batch import of
// entries the client already parsed (the raw file never reaches the server).
func (s *Service) httpImportContacts(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	var b struct {
		Source  string       `json:"source"`
		Entries []rawContact `json:"entries"`
	}
	if err := DecodeStrict(w, r, 512<<10, &b); err != nil {
		fail(w, r, err)
		return
	}
	switch b.Source {
	case "PICKER", "VCF", "CSV":
	default:
		fail(w, r, problem.New(problem.BadRequest, "source must be PICKER, VCF or CSV"))
		return
	}
	if len(b.Entries) == 0 || len(b.Entries) > MaxImportEntries {
		fail(w, r, problem.New(problem.BadRequest, "entries must hold 1-%d contacts", MaxImportEntries))
		return
	}
	if err := s.contactLimit(r.Context(), p, 1); err != nil {
		fail(w, r, err)
		return
	}
	ctx := r.Context()
	var created, updated int
	var skips []skipped
	err := pgx.BeginFunc(ctx, s.d.Pool, func(tx pgx.Tx) error {
		created, updated, skips = 0, 0, []skipped{}
		n, err := countContacts(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		now := s.now()
		for i, rc := range b.Entries {
			in, reason := validateContact(rc)
			if reason != "" {
				skips = append(skips, skipped{i, reason})
				continue
			}
			id, found, err := findExisting(ctx, tx, p.UserID, in)
			if err != nil {
				return err
			}
			if found {
				// Merge: fill missing fields only, never overwrite or delete.
				tag, err := tx.Exec(ctx, `UPDATE contacts SET
					phone_e164 = COALESCE(phone_e164, $3), username = COALESCE(username, $4),
					note = COALESCE(note, $5), version = version + 1, updated_at = $6
					WHERE owner_user_id = $1 AND id = $2 AND (
					  (phone_e164 IS NULL AND $3::text IS NOT NULL) OR (username IS NULL AND $4::text IS NOT NULL)
					  OR (note IS NULL AND $5::text IS NOT NULL))`,
					p.UserID, id, in.Phone, in.Username, in.Note, now)
				if isUniqueViolation(err) {
					skips = append(skips, skipped{i, "conflicting_duplicate"})
					continue
				}
				if err != nil {
					return err
				}
				if tag.RowsAffected() > 0 {
					updated++
				} else {
					skips = append(skips, skipped{i, "duplicate"})
				}
				continue
			}
			if n >= MaxContacts {
				skips = append(skips, skipped{i, "contact_limit"})
				continue
			}
			if _, err := insertContact(ctx, tx, p.UserID, now, in, b.Source, nil); err != nil {
				return err
			}
			n++
			created++
		}
		return nil
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"created": created, "updated": updated, "skipped": skips})
}

// httpDiscover is POST /v1/contacts/discover (§11.6a): exact E.164 matches
// only; unknown, blocked and non-discoverable accounts are indistinguishable.
// Submitted numbers are never stored or logged.
func (s *Service) httpDiscover(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	start := time.Now()
	var b struct {
		Phones []string `json:"phones_e164"`
	}
	if err := DecodeStrict(w, r, 16<<10, &b); err != nil {
		fail(w, r, err)
		return
	}
	if len(b.Phones) == 0 || len(b.Phones) > MaxDiscoverPhones {
		fail(w, r, problem.New(problem.BadRequest, "phones_e164 must hold 1-%d numbers", MaxDiscoverPhones))
		return
	}
	for _, ph := range b.Phones {
		if !e164RE.MatchString(ph) {
			fail(w, r, problem.New(problem.BadRequest, "every number must be E.164"))
			return
		}
	}
	ctx := r.Context()
	if err := s.discoverLimit(ctx, p.UserID, b.Phones); err != nil {
		fail(w, r, err)
		return
	}
	matches, err := s.discover(ctx, p.UserID, b.Phones)
	if err != nil {
		fail(w, r, err)
		return
	}
	if d := discoverFloor - time.Since(start); d > 0 {
		time.Sleep(d)
	}
	gateway.WriteJSON(w, http.StatusOK, map[string]any{"matches": matches})
}

func (s *Service) discoverLimit(ctx context.Context, user ids.UUID, phones []string) error {
	if s.d.Limiter == nil {
		return problem.New(problem.BAVUnavailable, "rate-limit store unavailable")
	}
	subj := ids.Wire(ids.User, user)
	minute, err := s.accountLimit(ctx, user, DiscoverMinute)
	if err != nil {
		return err
	}
	day, err := s.accountLimit(ctx, user, DiscoverDay)
	if err != nil {
		return err
	}
	if err := s.d.Limiter.Check(ctx, minute, subj, 1); err != nil {
		return err
	}
	if sequentialRun(phones) {
		// A range scan locks discovery out for the day: drain the bucket.
		if _, err := s.d.Limiter.Allow(ctx, day, subj, day.Capacity); err != nil {
			return problem.New(problem.BAVUnavailable, "rate-limit store unavailable")
		}
		pr := problem.New(problem.RateLimited, "sequential number ranges are refused")
		pr.RetryAfter = day.Window
		return pr
	}
	return s.d.Limiter.Check(ctx, day, subj, len(phones))
}

type match struct {
	Phone       string `json:"phone_e164"`
	UserID      string `json:"user_id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

func (s *Service) discover(ctx context.Context, me ids.UUID, phones []string) ([]match, error) {
	out := []match{}
	err := pgx.BeginFunc(ctx, s.d.Pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT u.id, u.phone_e164, u.handle::text, u.display_name FROM users u
			WHERE u.phone_e164 = ANY($1) AND u.id <> $2 AND u.deleted_at IS NULL AND u.status = 'ACTIVE'
			AND u.discoverable_by_phone
			AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker_id = u.id AND b.blocked_id = $2)
			                                   OR (b.blocker_id = $2 AND b.blocked_id = u.id))`, phones, me)
		if err != nil {
			return err
		}
		found := []ids.UUID{}
		for rows.Next() {
			var id ids.UUID
			var m match
			if err := rows.Scan(&id, &m.Phone, &m.Username, &m.DisplayName); err != nil {
				rows.Close()
				return err
			}
			m.UserID = ids.Wire(ids.User, id)
			out = append(out, m)
			found = append(found, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for i, m := range out {
			if _, err := tx.Exec(ctx, `UPDATE contacts SET linked_user_id = $3, updated_at = $4
				WHERE owner_user_id = $1 AND phone_e164 = $2 AND linked_user_id IS DISTINCT FROM $3`,
				me, m.Phone, found[i], s.now()); err != nil {
				return err
			}
		}
		// Numbers that no longer match (handle moved, block, opt-out) lose a
		// discovery-set link; "save from chat" links are kept.
		_, err = tx.Exec(ctx, `UPDATE contacts SET linked_user_id = NULL, updated_at = $3
			WHERE owner_user_id = $1 AND phone_e164 = ANY($2) AND source <> 'CHAT'
			AND linked_user_id IS NOT NULL AND NOT (linked_user_id = ANY($4))`, me, phones, s.now(), found)
		return err
	})
	return out, err
}
