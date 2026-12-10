package tap

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

// SessionHeader is the header Claude Code sends with every request of a
// conversation; the host reads it first.
const SessionHeader = "X-Claude-Code-Session-Id"

// AgentHeader marks a subagent's request (isClaudeSubagentRequestDoc in the
// host's Claude executor). It is read, never written.
const AgentHeader = "X-Claude-Code-Agent-Id"

var sessionSuffix = regexp.MustCompile(`_session_([a-f0-9-]+)$`)

// Session finds the conversation the way the host and the privacy filter
// do: the header, then the suffix of metadata.user_id after "_session_".
// Newer clients send user_id as a JSON object in a string; its session_id
// counts as well. Without any of them the result is empty.
func Session(headers http.Header, body []byte) string {
	if v := strings.TrimSpace(headers.Get(SessionHeader)); v != "" {
		return v
	}
	var req struct {
		Metadata struct {
			UserID json.RawMessage `json:"user_id"`
		} `json:"metadata"`
	}
	if json.Unmarshal(body, &req) != nil || len(req.Metadata.UserID) == 0 {
		return ""
	}
	var userID string
	if json.Unmarshal(req.Metadata.UserID, &userID) != nil {
		return sessionFromObject(req.Metadata.UserID)
	}
	if m := sessionSuffix.FindStringSubmatch(userID); m != nil {
		return m[1]
	}
	return sessionFromObject([]byte(userID))
}

func sessionFromObject(raw []byte) string {
	var obj struct {
		SessionID string `json:"session_id"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return strings.TrimSpace(obj.SessionID)
	}
	return ""
}
