package store

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/wire"
)

// A session's requests fall into strands, chains of requests that continue
// each other word for word; the prefix check needs them. To read, strands
// are too fine: a compaction, a changed tool list or a broken prefix starts
// a new one. So the side bar shows threads instead: the main conversation,
// each subagent, and of either its count_tokens and its side requests, each
// thread with all its strands in one timeline.

// ThreadView is one entry of a session's tree. Kind is "main", "agent",
// "count" or "side"; Agent names the subagent the entry belongs to, empty
// for the main conversation. Task is the first line of a subagent's
// assignment. Parts counts the strands merged. Parent is the entry it came
// from, At the request there and Call the block of the Agent call. Link
// tells how the origin was found: "call" by the Agent call with the
// assignment as prompt, "result" by the agent id in the call's result,
// "group" for count and side entries, which belong to their conversation,
// and empty when no evidence was found; such a subagent hangs below the
// main conversation for want of better.
type ThreadView struct {
	ID     string    `json:"id"`
	Kind   string    `json:"kind"`
	Agent  string    `json:"agent,omitempty"`
	Task   string    `json:"task,omitempty"`
	Model  string    `json:"model,omitempty"`
	Count  int       `json:"count"`
	Parts  int       `json:"parts"`
	Start  time.Time `json:"start"`
	Last   time.Time `json:"last"`
	Broken int       `json:"broken"`
	Live   bool      `json:"live"`
	Errors int       `json:"errors"`
	Parent string    `json:"parent,omitempty"`
	At     string    `json:"at,omitempty"`
	Call   string    `json:"call,omitempty"`
	Link   string    `json:"link,omitempty"`
}

// Link reasons.
const (
	byCall   = "call"
	byResult = "result"
	byGroup  = "group"
)

// threadKey sorts a strand into its thread: "main" or "agent:<id>", with
// ":count" or ":side" appended for count_tokens and side requests.
func (s *Store) threadKey(st *Strand) string {
	first := st.Requests[0]
	key := "main"
	if first.Agent != "" {
		key = "agent:" + first.Agent
	}
	switch {
	case first.Count:
		key += ":count"
	case s.isSide(st):
		key += ":side"
	}
	return key
}

func (s *Store) threadID(st *Strand) string { return st.session.ID + "/" + s.threadKey(st) }

func threadKind(key string) string {
	switch {
	case strings.HasSuffix(key, ":count"):
		return "count"
	case strings.HasSuffix(key, ":side"):
		return "side"
	case strings.HasPrefix(key, "agent:"):
		return "agent"
	}
	return "main"
}

func threadAgent(key string) string {
	if !strings.HasPrefix(key, "agent:") {
		return ""
	}
	id, _, _ := strings.Cut(strings.TrimPrefix(key, "agent:"), ":")
	return id
}

// threads builds the entries of a session, most recent activity first.
func (s *Store) threads(sess *Session) []ThreadView {
	byID := map[string]*ThreadView{}
	var order []string
	for _, st := range sess.Strands {
		id := s.threadID(st)
		t := byID[id]
		if t == nil {
			key := strings.TrimPrefix(id, sess.ID+"/")
			t = &ThreadView{ID: id, Kind: threadKind(key), Agent: threadAgent(key), Start: st.Requests[0].TS}
			byID[id] = t
			order = append(order, id)
		}
		t.Parts++
		for _, r := range st.Requests {
			t.Count++
			if r.TS.Before(t.Start) {
				t.Start = r.TS
			}
			if !r.TS.Before(t.Last) {
				t.Last, t.Model = r.TS, r.Model
			}
			if p := s.prefix(r); p != nil && p.Broken >= 0 {
				t.Broken++
			}
			if !r.Done {
				t.Live = true
			}
			if r.Outcome == "failed" || r.Outcome == "canceled" {
				t.Errors++
			}
		}
	}

	mainID := sess.ID + "/main"
	calls := agentCalls(sess)
	for agent, st := range s.agentMains(sess) {
		t := byID[sess.ID+"/agent:"+agent]
		if t == nil {
			continue
		}
		t.Task = s.task(st.Requests[0])
		l, ok := s.byCall(st, calls)
		if !ok {
			l, ok = s.byResult(sess, st)
		}
		if ok && s.threadID(l.parent) != t.ID {
			t.Parent, t.At, t.Call, t.Link = s.threadID(l.parent), l.at.ID, l.call, l.by
		}
	}
	for _, id := range order {
		t := byID[id]
		switch t.Kind {
		case "count", "side":
			owner := mainID
			if t.Agent != "" && byID[sess.ID+"/agent:"+t.Agent] != nil {
				owner = sess.ID + "/agent:" + t.Agent
			}
			if byID[owner] != nil {
				t.Parent, t.Link = owner, byGroup
			}
		case "agent":
			if t.Parent == "" && byID[mainID] != nil {
				t.Parent = mainID
			}
		}
	}
	for _, id := range order {
		if threadCircles(byID, id) {
			t := byID[id]
			t.Parent, t.At, t.Call, t.Link = "", "", "", ""
			if byID[mainID] != nil {
				t.Parent = mainID
			}
		}
	}

	out := make([]ThreadView, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out
}

// threadCircles reports whether walking up the parents from id comes back
// to id. A circle further up that id only leads into is left to its own
// members.
func threadCircles(byID map[string]*ThreadView, id string) bool {
	seen := map[string]bool{}
	for t := byID[id]; t != nil && t.Parent != ""; t = byID[t.Parent] {
		if t.Parent == id {
			return true
		}
		if seen[t.Parent] {
			return false
		}
		seen[t.Parent] = true
	}
	return false
}

// Thread returns all turns of a thread, oldest first.
func (s *Store) Thread(id string) []Turn {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sessID, _, _ := strings.Cut(id, "/")
	sess := s.sessions[sessID]
	if sess == nil {
		return nil
	}
	var out []Turn
	for _, r := range sess.Requests {
		if r.strand != nil && s.threadID(r.strand) == id {
			out = append(out, s.turn(r, true))
		}
	}
	return out
}

// agentResult is the line Claude Code puts into the result of an Agent
// call; the id is the one the subagent's requests carry in their header.
var agentResult = regexp.MustCompile(`agentId: ?([A-Za-z0-9_-]+)`)

// noteAgentIDs remembers which text names which agent id. A later text that
// merely quotes the line is kept as well; byResult takes the earliest
// request that holds one of them.
func (s *Store) noteAgentIDs(digest, text string) {
	if digest == "" || !strings.Contains(text, "agentId:") {
		return
	}
	for _, m := range agentResult.FindAllStringSubmatch(text, -1) {
		s.agentIDs[m[1]] = append(s.agentIDs[m[1]], digest)
	}
}

// link is where a subagent came from: the strand and the request in it, and
// for byCall the block of the call.
type link struct {
	parent *Strand
	at     *Request
	call   string
	by     string
}

type agentCall struct {
	r      *Request
	index  int
	prompt string
}

// agentMains picks per subagent the strand that is its own chain: the
// longest that is not a side request, else the longest. Its first request
// carries the assignment.
func (s *Store) agentMains(sess *Session) map[string]*Strand {
	out := map[string]*Strand{}
	better := func(a, b *Strand) bool {
		sa, sb := s.isSide(a), s.isSide(b)
		if sa != sb {
			return !sa
		}
		return len(a.Requests) > len(b.Requests)
	}
	for _, st := range sess.Strands {
		first := st.Requests[0]
		if first.Agent == "" || first.Count {
			continue
		}
		if cur := out[first.Agent]; cur == nil || better(st, cur) {
			out[first.Agent] = st
		}
	}
	return out
}

// agentCalls lists the Agent calls in the answers of the session.
func agentCalls(sess *Session) []agentCall {
	var out []agentCall
	for _, r := range sess.Requests {
		if r.Answer == nil {
			continue
		}
		for _, b := range r.Answer.Blocks {
			if b.Type != "tool_use" || (b.Name != "Agent" && b.Name != "Task") {
				continue
			}
			var in struct {
				Prompt string `json:"prompt"`
			}
			if json.Unmarshal([]byte(b.Text), &in) != nil {
				continue
			}
			if p := strings.TrimSpace(in.Prompt); p != "" {
				out = append(out, agentCall{r: r, index: b.Index, prompt: p})
			}
		}
	}
	return out
}

// byCall finds the Agent call that gave the subagent its assignment: one
// whose prompt is a text block of the subagent's first user message, or
// failing that the longest prompt the message contains word for word, as
// when the harness puts its attachments into the same block. Of equal
// candidates the latest that started before the subagent wins.
func (s *Store) byCall(st *Strand, calls []agentCall) (link, bool) {
	first := st.Requests[0]
	if len(first.Pos) <= wire.MessageBase || len(calls) == 0 {
		return link{}, false
	}
	views := buildViews("", []string{"null", "null", s.book[first.Pos[wire.MessageBase]]}, wire.MessageBase, false, func(int) string { return "" }, nil)
	blocks := map[string]bool{}
	var all strings.Builder
	for _, v := range views {
		blocks[strings.TrimSpace(v.Text)] = true
		all.WriteString(v.Text)
		all.WriteString("\n")
	}
	var best agentCall
	bestExact, found := false, false
	for _, c := range calls {
		if c.r.strand == nil || c.r.strand == st || c.r.TS.After(first.TS) {
			continue
		}
		exact := blocks[c.prompt]
		if !exact && !strings.Contains(all.String(), c.prompt) {
			continue
		}
		switch {
		case !found,
			exact && !bestExact,
			exact == bestExact && len(c.prompt) > len(best.prompt),
			exact == bestExact && len(c.prompt) == len(best.prompt) && c.r.TS.After(best.r.TS):
			best, bestExact, found = c, exact, true
		}
	}
	if !found {
		return link{}, false
	}
	return link{parent: best.r.strand, at: best.r, call: fmt.Sprintf("%s/a%d", best.r.ID, best.index), by: byCall}, true
}

// byResult finds the earliest request of another strand that carries a
// text naming the subagent's id. That text is the result of the call; the
// call itself was in the answer to the request before.
func (s *Store) byResult(sess *Session, st *Strand) (link, bool) {
	digests := s.agentIDs[st.Requests[0].Agent]
	if len(digests) == 0 {
		return link{}, false
	}
	want := map[string]bool{}
	for _, d := range digests {
		want[d] = true
	}
	for _, r := range sess.Requests {
		if r.strand == nil || r.strand == st || len(r.Pos) <= wire.MessageBase {
			continue
		}
		for _, p := range r.Pos[wire.MessageBase:] {
			if want[p] {
				at := r
				if r.prev != nil {
					at = r.prev
				}
				return link{parent: r.strand, at: at, by: byResult}, true
			}
		}
	}
	return link{}, false
}
