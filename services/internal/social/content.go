package social

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"pulse/services/internal/ids"
	"pulse/services/internal/jcs"
	"pulse/services/internal/problem"
)

// Content limits.
const (
	MaxTextChars = 10000
	MaxMedia     = 10
	maxBody      = 1 << 20
)

// Media is one media reference as signed: {media_id, sha256}.
type Media struct {
	MediaID string `json:"media_id"`
	SHA256  string `json:"sha256"`
}

var hashRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// validateContent checks text and media shape. Empty text is allowed only
// with media.
func validateContent(text string, media []Media) error {
	if !utf8.ValidString(text) {
		return problem.New(problem.BadRequest, "text must be UTF-8")
	}
	if utf8.RuneCountInString(text) > MaxTextChars {
		return problem.New(problem.BadRequest, "text exceeds %d characters", MaxTextChars)
	}
	if len(media) > MaxMedia {
		return problem.New(problem.BadRequest, "at most %d media items", MaxMedia)
	}
	if strings.TrimSpace(text) == "" && len(media) == 0 {
		return problem.New(problem.BadRequest, "text or media is required")
	}
	seen := map[string]bool{}
	for _, m := range media {
		if _, err := ids.ParseKind(m.MediaID, ids.Media); err != nil {
			return problem.New(problem.BadRequest, "media_id is malformed")
		}
		if !hashRe.MatchString(m.SHA256) {
			return problem.New(problem.BadRequest, "media sha256 must be sha256:<64 lowercase hex>")
		}
		if seen[m.MediaID] {
			return problem.New(problem.BadRequest, "duplicate media_id")
		}
		seen[m.MediaID] = true
	}
	return nil
}

func normMedia(m []Media) []Media {
	if m == nil {
		return []Media{}
	}
	return m
}

// hashJCS returns ("sha256:<hex>", raw) of JCS(v).
func hashJCS(v any) (string, []byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", nil, err
	}
	c, err := jcs.Transform(raw)
	if err != nil {
		return "", nil, err
	}
	h := sha256.Sum256(c)
	return "sha256:" + hex.EncodeToString(h[:]), h[:], nil
}

// PostCreateHash is content_hash for POST_CREATE (digest §3.3):
// SHA-256(JCS({text, media:[{media_id, sha256}], audience})).
func PostCreateHash(text string, media []Media, audience string) (string, []byte, error) {
	return hashJCS(map[string]any{"text": text, "media": normMedia(media), "audience": audience})
}

// PostEditHash is content_hash for POST_EDIT: the POST_CREATE input plus
// base_version.
func PostEditHash(text string, media []Media, audience string, baseVersion int) (string, []byte, error) {
	return hashJCS(map[string]any{"text": text, "media": normMedia(media), "audience": audience,
		"base_version": baseVersion})
}

// CommentHash is content_hash for COMMENT_CREATE: SHA-256(JCS({text, media})).
func CommentHash(text string, media []Media) (string, []byte, error) {
	return hashJCS(map[string]any{"text": text, "media": normMedia(media)})
}

// decodeStrict decodes the request body (which also carries the
// action_assertion member) refusing unknown members.
func decodeStrict(raw []byte, v any) error {
	if len(raw) > maxBody {
		return problem.New(problem.PayloadTooLarge, "body too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return problem.New(problem.BadRequest, "malformed JSON body: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return problem.New(problem.BadRequest, "trailing data after JSON body")
	}
	return nil
}

func wireHash(b []byte) string { return "sha256:" + hex.EncodeToString(b) }

func mediaJSON(m []Media) []byte {
	b, _ := json.Marshal(normMedia(m))
	return b
}
