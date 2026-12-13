package store

import (
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ToS0/cpa-wiretap/internal/answer"
	"github.com/ToS0/cpa-wiretap/internal/hostlog"
	"github.com/ToS0/cpa-wiretap/internal/wire"
)

// SessionView is one session in the side bar, with the entries of its tree.
type SessionView struct {
	ID      string       `json:"id"`
	Color   int          `json:"color"`
	Project string       `json:"project"`
	Model   string       `json:"model"`
	Count   int          `json:"count"`
	Last    time.Time    `json:"last"`
	Threads []ThreadView `json:"threads"`
}

// Sessions lists the sessions, most recent activity first.
func (s *Store) Sessions() []SessionView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SessionView, 0, len(s.sessions))
	for _, sess := range s.sessions {
		v := SessionView{ID: sess.ID, Color: sess.Color, Project: sess.Project, Count: len(sess.Requests), Last: sess.Last}
		if n := len(sess.Requests); n > 0 {
			v.Model = sess.Requests[n-1].Model
		}
		v.Threads = s.threads(sess)
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out
}

// SessionLast is the time of the newest request of a session; ok is false
// for a session the store does not hold.
func (s *Store) SessionLast(id string) (last time.Time, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess := s.sessions[id]
	if sess == nil {
		return time.Time{}, false
	}
	return sess.Last, true
}

// SessionsOf maps each of reqs that the wire log knows to its session; the
// others are left out.
func (s *Store) SessionsOf(reqs []string) map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(reqs))
	for _, id := range reqs {
		if r := s.reqs[id]; r != nil && r.Session != "" {
			out[id] = r.Session
		}
	}
	return out
}

// isSide tells a side request: no tool list, or count_tokens.
func (s *Store) isSide(st *Strand) bool {
	first := st.Requests[0]
	return len(first.Pos) == 0 || s.book[first.Pos[wire.PosTools]] == "null" || first.Count
}

// task is the first line of the first user message of r, empty when the
// request has none.
func (s *Store) task(r *Request) string {
	if len(r.Pos) <= wire.MessageBase {
		return ""
	}
	return preview(firstLine(s.book[r.Pos[wire.MessageBase]]), 160)
}

func firstLine(messageText string) string {
	views := buildViews("", []string{"null", "null", messageText}, wire.MessageBase, false, func(int) string { return "" }, nil)
	for _, v := range views {
		if v.Kind == "user" {
			line, _, _ := strings.Cut(strings.TrimSpace(v.Text), "\n")
			return line
		}
	}
	return ""
}

// Hit is one search result.
type Hit struct {
	Req     string    `json:"req"`
	Thread  string    `json:"thread"`
	Session string    `json:"session"`
	Block   string    `json:"block"`
	Kind    string    `json:"kind"`
	Harness string    `json:"harness,omitempty"`
	Role    string    `json:"role,omitempty"`
	Tool    string    `json:"tool,omitempty"`
	TS      time.Time `json:"ts"`
	Snippet string    `json:"snippet"`
}

// Filter narrows a search; an empty field matches everything. Role matches
// the role of the block, user or assistant, or its kind, such as thinking or
// tool_result. Except leaves out the sessions it names, such as those the
// user hid.
type Filter struct {
	Session string
	Role    string
	Tool    string
	Except  map[string]bool
}

func (f Filter) match(r *Request, v View) bool {
	return (f.Session == "" || r.Session == f.Session) && !f.Except[r.Session] &&
		(f.Role == "" || v.Role == f.Role || v.Kind == f.Role) &&
		(f.Tool == "" || strings.EqualFold(v.Tool, f.Tool))
}

// Search finds q, case-insensitively, in every block of every request
// loaded that passes the filter, newest first, at most limit hits.
func (s *Store) Search(q string, f Filter, limit int) []Hit {
	return s.Places([]string{q}, f, limit)[q]
}

// Places does what Search does for each of tokens, in one pass over the
// requests, and keys the hits by token. A token with no hit is missing
// from the map.
func (s *Store) Places(tokens []string, f Filter, limit int) map[string][]Hit {
	type want struct{ token, lower string }
	out := map[string][]Hit{}
	var open []want
	for _, t := range tokens {
		lower := strings.ToLower(strings.TrimSpace(t))
		if lower == "" || slices.ContainsFunc(open, func(w want) bool { return w.token == t }) {
			continue
		}
		open = append(open, want{t, lower})
	}
	if len(open) == 0 || limit <= 0 {
		return out
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var reqs []*Request
	for _, sess := range s.sessions {
		reqs = append(reqs, sess.Requests...)
	}
	sort.Slice(reqs, func(i, j int) bool { return reqs[i].TS.After(reqs[j].TS) })
	for _, r := range reqs {
		if r.strand == nil || f.Except[r.Session] || (f.Session != "" && r.Session != f.Session) {
			continue
		}
		for _, v := range append(s.requestViews(r, false), s.answerViews(r, false)...) {
			if !f.match(r, v) {
				continue
			}
			lower := strings.ToLower(v.Text)
			for i := 0; i < len(open); {
				w := open[i]
				at := strings.Index(lower, w.lower)
				if at < 0 {
					i++
					continue
				}
				out[w.token] = append(out[w.token], Hit{Req: r.ID, Thread: s.threadID(r.strand), Session: r.Session, Block: v.ID, Kind: v.Kind,
					Harness: v.Harness, Role: v.Role, Tool: v.Tool, TS: r.TS, Snippet: snippetAround(v.Text, at, len(w.lower))})
				if len(out[w.token]) < limit {
					i++
					continue
				}
				open = slices.Delete(open, i, i+1)
				if len(open) == 0 {
					return out
				}
			}
		}
	}
	return out
}

func snippetAround(text string, at, n int) string {
	from, to := max(0, at-60), min(len(text), at+n+60)
	for from > 0 && !utf8.RuneStart(text[from]) {
		from--
	}
	for to < len(text) && !utf8.RuneStart(text[to]) {
		to++
	}
	out := strings.Join(strings.Fields(text[from:to]), " ")
	if from > 0 {
		out = "…" + out
	}
	if to < len(text) {
		out += "…"
	}
	return out
}

// Plain is the plain-text view of a request from the request log: what the
// client sent, from the same position on as the wire view, and what the
// client got back. Pseudo counts pseudonym forms in the answer to the
// client, where there should be none.
type Plain struct {
	File   string `json:"file"`
	Blocks []View `json:"blocks"`
	Answer []View `json:"answer"`
	Pseudo int    `json:"pseudo"`
	Status int    `json:"status"`
	Note   string `json:"note,omitempty"` // positions_differ: the whole client request is shown; client_unreadable
}

// Plain returns the plain-text view; ok is false when the request log has
// no file for the request or it is not loaded.
func (s *Store) Plain(req string) (Plain, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r := s.reqs[req]
	if r == nil {
		return Plain{}, false
	}
	f := s.plain[short(r.Trace)]
	if f == nil {
		return Plain{}, false
	}
	return s.plainView(r, f), true
}

func (s *Store) plainView(r *Request, f *hostlog.File) Plain {
	out := Plain{File: f.Name, Status: f.Status}
	if p, err := wire.Split(f.ClientBody); err == nil {
		start := s.start(r)
		if len(p.Texts) != len(r.Pos) {
			start = 0
			out.Note = "positions_differ"
		}
		out.Blocks = buildViews(r.ID+"-plain", p.Texts, start, false, func(int) string { return "" }, s.table())
	} else {
		out.Note = "client_unreadable"
	}
	if len(f.Response) > 0 {
		a := answer.Parse(f.Response)
		out.Answer = answerViews(r.ID+"-plain", a, false, false, s.table())
		for i := range out.Answer {
			if out.Answer[i].Kind != "thinking" {
				out.Pseudo += out.Answer[i].Pseudo
			}
		}
	}
	return out
}
