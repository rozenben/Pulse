package graph

// Contacts (DESIGN Revision 3 §2.2a, §10.5a, §11.6a): a private, owner-only
// address book. Every query in this file is scoped by owner_user_id = the
// session user; there is no code path that reads another account's rows.
// Contacts grant nothing and are never shown or notified to the contact.

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
	"pulse/services/internal/ratelimit"
)

// Contact limits (§10.5a, §11.6a).
const (
	MaxContacts        = 5000
	MaxImportEntries   = 500
	MaxDiscoverPhones  = 100
	contactPageSize    = 500
	sequentialRunLimit = 5
	discoverFloor      = 40 * time.Millisecond
)

var (
	// ContactWrite bounds session-only address-book writes per account.
	ContactWrite = ratelimit.Limit{Name: "CONTACT_WRITE", Capacity: 600, Window: time.Hour}
	// DiscoverMinute: 10 discovery requests per minute per account.
	DiscoverMinute = ratelimit.Limit{Name: "disc:min", Capacity: 10, Window: time.Minute}
	// DiscoverDay: 1,000 numbers per account per rolling 24 h. Every
	// submitted number costs one token (duplicates included), so no number
	// has to be retained to count distinct values (stricter reading).
	DiscoverDay = ratelimit.Limit{Name: "disc:day", Capacity: 1000, Window: 24 * time.Hour}
)

var contactUsernameRE = regexp.MustCompile(`^[a-z0-9_.]{3,32}$`)

// Contact is one address-book row as returned to its owner.
type Contact struct {
	ID          string  `json:"contact_id"`
	DisplayName string  `json:"display_name"`
	Phone       *string `json:"phone_e164"`
	Username    *string `json:"username"`
	Note        *string `json:"note"`
	Source      string  `json:"source"`
	Version     int     `json:"version"`
	LinkedUser  *string `json:"linked_user_id"`
	OnPulse     bool    `json:"on_pulse"`
	Blocked     bool    `json:"blocked"`
	UpdatedAt   string  `json:"updated_at"`
}

// contactInput is a validated create/import entry.
type contactInput struct {
	DisplayName string
	Phone       *string
	Username    *string
	Note        *string
}

type rawContact struct {
	DisplayName string  `json:"display_name"`
	Phone       *string `json:"phone_e164"`
	Username    *string `json:"username"`
	Note        *string `json:"note"`
}

func strp(s string) *string { return &s }

// validateContact normalizes and checks one entry; it returns a stable
// reason string on failure (reported per index by import).
func validateContact(rc rawContact) (contactInput, string) {
	var in contactInput
	name := strings.TrimSpace(rc.DisplayName)
	if name == "" || utf8.RuneCountInString(name) > 100 || strings.ContainsAny(name, "\x00\r\n") {
		return in, "invalid_display_name"
	}
	in.DisplayName = name
	if rc.Phone != nil && strings.TrimSpace(*rc.Phone) != "" {
		p := strings.TrimSpace(*rc.Phone)
		if !e164RE.MatchString(p) {
			return in, "invalid_phone"
		}
		in.Phone = strp(p)
	}
	if rc.Username != nil && strings.TrimSpace(*rc.Username) != "" {
		u := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(*rc.Username), "@"))
		if !contactUsernameRE.MatchString(u) {
			return in, "invalid_username"
		}
		in.Username = strp(u)
	}
	if in.Phone == nil && in.Username == nil {
		return in, "phone_or_username_required"
	}
	if rc.Note != nil && *rc.Note != "" {
		if utf8.RuneCountInString(*rc.Note) > 500 || strings.ContainsRune(*rc.Note, 0) {
			return in, "invalid_note"
		}
		in.Note = strp(*rc.Note)
	}
	return in, ""
}

const contactCols = `c.id, c.display_name, c.phone_e164, c.username, c.note, c.source, c.version,
	c.linked_user_id, c.updated_at,
	EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id = c.owner_user_id AND b.blocked_id = c.linked_user_id),
	EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id = c.linked_user_id AND b.blocked_id = c.owner_user_id)`

func scanContact(row pgx.Row) (Contact, error) {
	var c Contact
	var id ids.UUID
	var linked *ids.UUID
	var upd time.Time
	var iBlocked, theyBlocked bool
	if err := row.Scan(&id, &c.DisplayName, &c.Phone, &c.Username, &c.Note, &c.Source, &c.Version,
		&linked, &upd, &iBlocked, &theyBlocked); err != nil {
		return c, err
	}
	c.ID = ids.Wire(ids.Contact, id)
	c.UpdatedAt = upd.UTC().Format(time.RFC3339Nano)
	c.Blocked = iBlocked
	// A block in either direction hides the link (§10.5a).
	if linked != nil && !iBlocked && !theyBlocked {
		w := ids.Wire(ids.User, *linked)
		c.LinkedUser, c.OnPulse = &w, true
	}
	return c, nil
}

// listContacts returns one page of the owner's contacts sorted by name.
func (s *Service) listContacts(ctx context.Context, owner ids.UUID, offset int) ([]Contact, int, error) {
	rows, err := s.d.Pool.Query(ctx, `SELECT `+contactCols+` FROM contacts c WHERE c.owner_user_id = $1
		ORDER BY lower(c.display_name), c.id LIMIT $2 OFFSET $3`, owner, contactPageSize+1, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Contact{}
	for rows.Next() {
		c, err := scanContact(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	next := 0
	if len(out) > contactPageSize {
		out, next = out[:contactPageSize], offset+contactPageSize
	}
	return out, next, nil
}

func (s *Service) getContact(ctx context.Context, q Querier, owner, id ids.UUID) (Contact, error) {
	c, err := scanContact(q.QueryRow(ctx, `SELECT `+contactCols+` FROM contacts c
		WHERE c.owner_user_id = $1 AND c.id = $2`, owner, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return c, problem.New(problem.NotFound, "no such contact")
	}
	return c, err
}

// findExisting returns the id of the owner's contact with the same phone or
// username, if any.
func findExisting(ctx context.Context, tx pgx.Tx, owner ids.UUID, in contactInput) (ids.UUID, bool, error) {
	var id ids.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM contacts WHERE owner_user_id = $1
		AND ((phone_e164 IS NOT NULL AND phone_e164 = $2) OR (username IS NOT NULL AND username = $3))
		ORDER BY created_at LIMIT 1`, owner, in.Phone, in.Username).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return id, false, nil
	}
	return id, err == nil, err
}

func countContacts(ctx context.Context, tx pgx.Tx, owner ids.UUID) (int, error) {
	var n int
	// Lock the owner's user row so concurrent creates cannot exceed the cap.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, owner); err != nil {
		return 0, err
	}
	err := tx.QueryRow(ctx, `SELECT count(*) FROM contacts WHERE owner_user_id = $1`, owner).Scan(&n)
	return n, err
}

func insertContact(ctx context.Context, tx pgx.Tx, owner ids.UUID, now time.Time, in contactInput,
	source string, linked *ids.UUID) (ids.UUID, error) {
	id := ids.NewV7(now)
	_, err := tx.Exec(ctx, `INSERT INTO contacts (id, owner_user_id, display_name, phone_e164, username,
		note, linked_user_id, source, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)`,
		id, owner, in.DisplayName, in.Phone, in.Username, in.Note, linked, source, now)
	return id, err
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// sequentialRun reports whether the numbers contain a run of at least
// sequentialRunLimit consecutive values (a range scan, §11.6a).
func sequentialRun(phones []string) bool {
	vals := make([]uint64, 0, len(phones))
	for _, p := range phones {
		if v, err := strconv.ParseUint(strings.TrimPrefix(p, "+"), 10, 64); err == nil {
			vals = append(vals, v)
		}
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	run := 1
	for i := 1; i < len(vals); i++ {
		switch {
		case vals[i] == vals[i-1]+1:
			run++
		case vals[i] == vals[i-1]:
			continue
		default:
			run = 1
		}
		if run >= sequentialRunLimit {
			return true
		}
	}
	return false
}
