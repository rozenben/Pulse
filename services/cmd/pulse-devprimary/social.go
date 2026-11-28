package main

import (
	"fmt"

	"pulse/simdriver"
)

// friendRequest sends (or, if they already asked, accepts) a friend request.
func (c *client) friendRequest(user string) (map[string]any, error) {
	return c.do("POST", "/v1/friends/requests", map[string]any{"user_id": user}, c.st.AT, 200)
}

// friendAccept accepts a pending incoming friend request from user.
func (c *client) friendAccept(user string) (map[string]any, error) {
	return c.do("POST", "/v1/friends/requests/"+user+"/accept", map[string]any{}, c.st.AT, 200)
}

// post signs POST_CREATE on the simulated device (biometric ok) and creates
// a post on the user's own timeline.
func (c *client) post(text, audience string) (map[string]any, error) {
	ch, err := hashJCS(map[string]any{"text": text, "media": []any{}, "audience": audience})
	if err != nil {
		return nil, err
	}
	cr, err := c.do("POST", "/v1/actions/challenge", map[string]any{"action_type": "POST_CREATE", "count": 1}, c.st.AT, 201)
	if err != nil {
		return nil, err
	}
	chs, _ := cr["challenges"].([]any)
	if len(chs) != 1 {
		return nil, fmt.Errorf("no challenge issued")
	}
	chal := chs[0].(map[string]any)
	c.dev.NowMs = c.now()
	sa, err := c.dev.SignAction(simdriver.SingleRequest{ActionType: "POST_CREATE",
		Target: simdriver.Target{Type: "timeline", ID: c.st.UserID}, ContentHash: ch,
		ChallengeID: chal["challenge_id"].(string), Challenge: chal["challenge"].(string)}, true)
	if err != nil {
		return nil, err
	}
	return c.do("POST", "/v1/posts", map[string]any{"container_id": c.st.UserID, "text": text, "media": []any{},
		"audience": audience, "action_assertion": sa.Envelope}, c.st.AT, 201)
}
