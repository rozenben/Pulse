package messaging

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"

	"pulse/services/internal/ids"
	"pulse/services/internal/problem"
)

type createConversationBody struct {
	Kind       string `json:"kind"`
	PeerUserID string `json:"peer_user_id"`
}

// httpCreateConversation creates (or returns) the DIRECT conversation with
// a peer. Creating a conversation is session-only (routing metadata, no
// content); it starts as a message request until the peer accepts or
// replies. Group conversations arrive with MLS (M25).
func (s *Service) httpCreateConversation(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	raw, ok := readBody(w, r, maxReadBody)
	if !ok {
		return
	}
	var b createConversationBody
	if err := decodeStrict(raw, &b); err != nil {
		fail(w, r, err)
		return
	}
	if b.Kind != "DIRECT" {
		fail(w, r, problem.New(problem.BadRequest, "only kind DIRECT is supported"))
		return
	}
	peer, err := ids.ParseKind(b.PeerUserID, ids.User)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "peer_user_id is malformed"))
		return
	}
	if peer == p.UserID {
		fail(w, r, problem.New(problem.ForbiddenTarget, "cannot open a conversation with yourself"))
		return
	}
	lo, hi := p.UserID.String(), peer.String()
	if hi < lo {
		lo, hi = hi, lo
	}
	key := lo + ":" + hi
	var (
		convID  ids.UUID
		created bool
	)
	err = s.tx(r.Context(), func(tx pgx.Tx) error {
		var one int
		err := tx.QueryRow(r.Context(), `SELECT 1 FROM users WHERE id = $1 AND status = 'ACTIVE' AND deleted_at IS NULL`,
			peer).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return problem.New(problem.ForbiddenTarget, "no such user")
		}
		if err != nil {
			return err
		}
		now := s.now()
		id := ids.NewV7(now)
		err = tx.QueryRow(r.Context(), `INSERT INTO conversations (id, kind, e2ee_protocol, direct_key, created_by, created_at)
			VALUES ($1,'DIRECT','SIGNAL_DR',$2,$3,$4) ON CONFLICT (direct_key) DO NOTHING RETURNING id`,
			id, key, p.UserID, now).Scan(&convID)
		if errors.Is(err, pgx.ErrNoRows) {
			return tx.QueryRow(r.Context(), `SELECT id FROM conversations WHERE direct_key = $1`, key).Scan(&convID)
		}
		if err != nil {
			return err
		}
		created = true
		_, err = tx.Exec(r.Context(), `INSERT INTO conversation_members (conversation_id, user_id, role, joined_at)
			VALUES ($1,$2,'OWNER',$4), ($1,$3,'MEMBER',$4)`, convID, p.UserID, peer, now)
		return err
	})
	if err != nil {
		fail(w, r, err)
		return
	}
	views, err := s.listConversations(r, p.UserID, true, &convID)
	if err != nil {
		fail(w, r, err)
		return
	}
	if len(views) != 1 {
		fail(w, r, problem.New(problem.ForbiddenTarget, "not a member of this conversation"))
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, views[0])
}

// httpAccept accepts a message request (the non-creating member only).
func (s *Service) httpAccept(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	cid, err := ids.ParseKind(r.PathValue("id"), ids.Conversation)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "conversation id is malformed"))
		return
	}
	tag, err := s.d.Pool.Exec(r.Context(), `UPDATE conversations c SET accepted_at = COALESCE(c.accepted_at, $3)
		FROM conversation_members m
		WHERE c.id = $1 AND m.conversation_id = c.id AND m.user_id = $2 AND m.left_at IS NULL AND c.created_by <> $2`,
		cid, p.UserID, s.now())
	if err != nil {
		fail(w, r, err)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, r, problem.New(problem.ForbiddenTarget, "only the invited member can accept this conversation"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"conversation_id": ids.Wire(ids.Conversation, cid), "accepted": true})
}

// ConversationView is one GET /v1/conversations entry. The server keeps no
// last_message_at, kind of content or read state (§17.12).
type ConversationView struct {
	ConversationID string       `json:"conversation_id"`
	Kind           string       `json:"kind"`
	Accepted       bool         `json:"accepted"`
	CreatedBy      string       `json:"created_by"`
	LastSeq        int64        `json:"last_seq"`
	Left           bool         `json:"left"`
	Members        []MemberView `json:"members"`
}

// MemberView is a conversation member.
type MemberView struct {
	UserID string `json:"user_id"`
	Role   string `json:"role"`
	Left   bool   `json:"left"`
}

func (s *Service) listConversations(r *http.Request, user ids.UUID, includeLeft bool, only *ids.UUID) ([]ConversationView, error) {
	q := `SELECT c.id, c.kind, c.accepted_at IS NOT NULL, c.created_by, c.next_seq - 1, m.left_at IS NOT NULL
		FROM conversations c JOIN conversation_members m ON m.conversation_id = c.id AND m.user_id = $1
		WHERE ($2 OR m.left_at IS NULL) AND ($3::uuid IS NULL OR c.id = $3)
		ORDER BY c.id LIMIT 1000`
	var onlyArg any
	if only != nil {
		onlyArg = *only
	}
	rows, err := s.d.Pool.Query(r.Context(), q, user, includeLeft, onlyArg)
	if err != nil {
		return nil, err
	}
	var out []ConversationView
	idx := map[ids.UUID]int{}
	var convs []ids.UUID
	for rows.Next() {
		var (
			id, by ids.UUID
			v      ConversationView
		)
		if err := rows.Scan(&id, &v.Kind, &v.Accepted, &by, &v.LastSeq, &v.Left); err != nil {
			rows.Close()
			return nil, err
		}
		v.ConversationID, v.CreatedBy = ids.Wire(ids.Conversation, id), ids.Wire(ids.User, by)
		v.Members = []MemberView{}
		idx[id] = len(out)
		convs = append(convs, id)
		out = append(out, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(convs) == 0 {
		return out, nil
	}
	mrows, err := s.d.Pool.Query(r.Context(), `SELECT conversation_id, user_id, role, left_at IS NOT NULL
		FROM conversation_members WHERE conversation_id = ANY($1) ORDER BY joined_at, user_id`, convs)
	if err != nil {
		return nil, err
	}
	defer mrows.Close()
	for mrows.Next() {
		var c, u ids.UUID
		var m MemberView
		if err := mrows.Scan(&c, &u, &m.Role, &m.Left); err != nil {
			return nil, err
		}
		m.UserID = ids.Wire(ids.User, u)
		out[idx[c]].Members = append(out[idx[c]].Members, m)
	}
	return out, mrows.Err()
}

func (s *Service) httpListConversations(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	views, err := s.listConversations(r, p.UserID, r.URL.Query().Get("include") == "left", nil)
	if err != nil {
		fail(w, r, err)
		return
	}
	if views == nil {
		views = []ConversationView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"conversations": views})
}

// httpQueue returns only the caller device's own undelivered queue for one
// conversation (there is no server-side history, §17.7).
func (s *Service) httpQueue(w http.ResponseWriter, r *http.Request) {
	p, ok := principal(w, r)
	if !ok {
		return
	}
	cid, err := ids.ParseKind(r.PathValue("id"), ids.Conversation)
	if err != nil {
		fail(w, r, problem.New(problem.BadRequest, "conversation id is malformed"))
		return
	}
	after := int64(0)
	if v := r.URL.Query().Get("after_seq"); v != "" {
		if after, err = strconv.ParseInt(v, 10, 64); err != nil || after < 0 {
			fail(w, r, problem.New(problem.BadRequest, "after_seq must be a non-negative integer"))
			return
		}
	}
	var lastSeq int64
	err = s.d.Pool.QueryRow(r.Context(), `SELECT c.next_seq - 1 FROM conversations c
		JOIN conversation_members m ON m.conversation_id = c.id AND m.user_id = $2
		WHERE c.id = $1`, cid, p.UserID).Scan(&lastSeq)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, r, problem.New(problem.ForbiddenTarget, "not a member of this conversation"))
		return
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	items, err := s.inbox(r.Context(), s.d.Pool, p.DeviceID, ` AND q.conversation_id = $2 AND q.conversation_seq > $3`, cid, after)
	if err != nil {
		fail(w, r, err)
		return
	}
	if items == nil {
		items = []InboxItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"conversation_id": ids.Wire(ids.Conversation, cid),
		"last_seq": lastSeq, "messages": items, "server_time": s.now().UnixMilli()})
}
