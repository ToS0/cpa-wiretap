// Package store is cpa-wiretap's index in memory: requests from the wire
// log, grouped into sessions and strands, with their answers, the prefix
// check against their predecessor, and the plain text of the request log
// where the host has it. Nothing is written to disk.
package store

import (
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/answer"
	"github.com/ToS0/cpa-wiretap/internal/hostlog"
	"github.com/ToS0/cpa-wiretap/internal/pseudonym"
	"github.com/ToS0/cpa-wiretap/internal/wire"
)

// chainLimit bounds the requests per session searched for a predecessor.
const chainLimit = 400

// Request is one execution as the wire log shows it.
type Request struct {
	ID      string
	Session string
	Agent   string
	Trace   string
	Model   string
	Src     string
	To      string
	Stream  bool
	TS      time.Time
	Size    int
	Pos     []string
	CC      []int
	Err     string

	Client    []string
	ClientRun string

	Answer  *answer.Answer
	Count   bool
	Status  int
	Outcome string
	DoneErr string
	Done    bool
	Started time.Time
	Ended   time.Time

	seq    int
	strand *Strand
	prev   *Request
	same   int
	seen   bool // the request event arrived, not only chunks or a client event
}

// Strand is a chain of requests that continue each other: the main
// conversation, a subagent, a side request.
type Strand struct {
	ID       string
	session  *Session
	Requests []*Request
}

// Session is one Claude Code conversation.
type Session struct {
	ID       string
	Color    int
	Requests []*Request
	Strands  []*Strand
	Last     time.Time
	Project  string
	plain    bool // Project comes from the request log in plain text
}

// Update tells the server what changed. A delta carries the answer's event
// count before and after the chunk, so a reader can tell a gap from a
// repetition; it is sent even when the chunk changed no block.
type Update struct {
	Kind    string          `json:"kind"` // "turn", "delta", "sessions", "status", "reset"
	Req     string          `json:"req,omitempty"`
	Session string          `json:"session,omitempty"`
	From    int             `json:"from,omitempty"`
	To      int             `json:"to,omitempty"`
	Changes []answer.Change `json:"changes,omitempty"`
}

// Store holds everything. All methods are safe for concurrent use.
type Store struct {
	mu       sync.RWMutex
	book     wire.Book
	reqs     map[string]*Request
	sessions map[string]*Session
	seq      int
	colors   int
	dropped  int
	starts   []wire.Event
	plain    map[string]*hostlog.File // by the short id in the file name
	names    map[string]string        // short id → file name
	agentIDs map[string][]string      // agent id → digests of the texts naming it as "agentId: …"
	notify   func([]Update)
	bulk     bool // inside ApplyAll: requests are sorted in at the end

	pseudonyms func() *pseudonym.Table // see SetPseudonyms
}

// New returns an empty store; notify receives every batch of updates
// outside the store's lock.
func New(notify func([]Update)) *Store {
	if notify == nil {
		notify = func([]Update) {}
	}
	return &Store{book: wire.Book{}, reqs: map[string]*Request{}, sessions: map[string]*Session{},
		plain: map[string]*hostlog.File{}, names: map[string]string{}, agentIDs: map[string][]string{}, notify: notify}
}

// SetPseudonyms gives the store the table of the pseudonyms the audit log
// names, which the blocks count besides the shapes; table may return nil.
// It must be called before the store is shared.
func (s *Store) SetPseudonyms(table func() *pseudonym.Table) { s.pseudonyms = table }

// table is the current table of the pseudonyms, nil without one.
func (s *Store) table() *pseudonym.Table {
	if s.pseudonyms == nil {
		return nil
	}
	return s.pseudonyms()
}

func (s *Store) request(id string) *Request {
	r := s.reqs[id]
	if r == nil {
		s.seq++
		r = &Request{ID: id, seq: s.seq}
		s.reqs[id] = r
	}
	return r
}

// Apply takes one event of the wire log.
func (s *Store) Apply(ev wire.Event) {
	s.mu.Lock()
	ups := s.apply(ev)
	s.mu.Unlock()
	if len(ups) > 0 {
		s.notify(ups)
	}
}

// ApplyAll takes the events of a whole file, for example a rotated one, and
// rebuilds the strands of every session it touched.
func (s *Store) ApplyAll(evs []wire.Event) {
	s.mu.Lock()
	touched := map[*Session]bool{}
	s.bulk = true
	for _, ev := range evs {
		s.apply(ev)
		if ev.Ev != wire.KindRequest {
			continue
		}
		if sess := s.sessions[s.reqs[ev.Req].Session]; sess != nil {
			touched[sess] = true
		}
	}
	s.bulk = false
	for sess := range touched {
		s.rebuild(sess)
	}
	s.mu.Unlock()
	s.notify([]Update{{Kind: "sessions"}})
}

func (s *Store) apply(ev wire.Event) []Update {
	switch ev.Ev {
	case wire.KindStart:
		s.starts = append(s.starts, ev)
	case wire.KindText:
		s.book.Add(&ev)
		s.noteAgentIDs(ev.D, ev.Text)
	case wire.KindDropped:
		s.dropped += ev.Count
		return []Update{{Kind: "status"}}
	case wire.KindClient:
		r := s.request(ev.Req)
		r.Client, r.ClientRun = ev.Pos, ev.Run
		fill(r, ev)
	case wire.KindRequest:
		r := s.request(ev.Req)
		fill(r, ev)
		r.Model, r.To, r.Stream, r.TS, r.Size, r.Pos, r.CC, r.Err = ev.Model, ev.To, ev.Stream, ev.TS, ev.Size, ev.Pos, ev.CC, ev.Error
		r.seen = true
		if r.Session == "" {
			return nil
		}
		sess := s.session(r.Session)
		s.add(sess, r)
		return []Update{{Kind: "turn", Req: r.ID, Session: sess.ID}, {Kind: "sessions"}}
	case wire.KindChunk:
		r := s.request(ev.Req)
		if r.Answer == nil {
			r.Answer = &answer.Answer{}
		}
		from := r.Answer.Events
		changes := r.Answer.Feed(ev.Data)
		if r.strand == nil || from == r.Answer.Events {
			return nil
		}
		return []Update{{Kind: "delta", Req: r.ID, Session: r.Session, From: from, To: r.Answer.Events, Changes: changes}}
	case wire.KindResponse:
		r := s.request(ev.Req)
		r.Answer, r.Count = answer.FromJSON([]byte(ev.Body))
		r.Status = ev.Status
		if r.strand == nil {
			return nil
		}
		return []Update{{Kind: "turn", Req: r.ID, Session: r.Session}}
	case wire.KindDone:
		r := s.request(ev.Req)
		r.Done, r.Outcome, r.Status, r.DoneErr, r.Ended = true, ev.Outcome, ev.Status, ev.Error, ev.TS
		if ev.Started != nil {
			r.Started = *ev.Started
		}
		if r.Answer == nil && ev.Outcome == "failed" {
			r.Answer = &answer.Answer{Error: ev.Error}
		}
		if r.strand == nil {
			return nil
		}
		return []Update{{Kind: "turn", Req: r.ID, Session: r.Session}, {Kind: "sessions"}}
	}
	return nil
}

func fill(r *Request, ev wire.Event) {
	if r.Session == "" {
		r.Session = ev.Session
	}
	if r.Agent == "" {
		r.Agent = ev.Agent
	}
	if r.Trace == "" {
		r.Trace = ev.Trace
	}
	if r.Src == "" {
		r.Src = ev.Src
	}
	if r.TS.IsZero() {
		r.TS = ev.TS
	}
}

func (s *Store) session(id string) *Session {
	sess := s.sessions[id]
	if sess == nil {
		sess = &Session{ID: id, Color: s.colors % 6}
		s.colors++
		s.sessions[id] = sess
	}
	return sess
}

// add puts r into its session. In time order it joins a strand directly;
// a request older than the newest one rebuilds the session.
func (s *Store) add(sess *Session, r *Request) {
	for _, x := range sess.Requests {
		if x == r {
			return
		}
	}
	if s.bulk {
		sess.Requests = append(sess.Requests, r)
		return
	}
	if n := len(sess.Requests); n > 0 && r.TS.Before(sess.Requests[n-1].TS) {
		sess.Requests = append(sess.Requests, r)
		s.rebuild(sess)
		return
	}
	sess.Requests = append(sess.Requests, r)
	s.assign(sess, r, len(sess.Requests)-1)
	if r.TS.After(sess.Last) {
		sess.Last = r.TS
	}
	s.setProject(sess, r)
}

func (s *Store) rebuild(sess *Session) {
	sort.SliceStable(sess.Requests, func(i, j int) bool { return sess.Requests[i].TS.Before(sess.Requests[j].TS) })
	sess.Strands = nil
	for i, r := range sess.Requests {
		r.strand, r.prev, r.same = nil, nil, 0
		s.assign(sess, r, i)
		if r.TS.After(sess.Last) {
			sess.Last = r.TS
		}
		s.setProject(sess, r)
	}
}

// setProject names the session after r unless it already has a name from
// plain text; a name from plain text replaces one from the wire. It reports
// whether the name changed.
func (s *Store) setProject(sess *Session, r *Request) bool {
	if sess.plain {
		return false
	}
	name, plain := s.project(r)
	if name == "" || (name == sess.Project && plain == sess.plain) || (!plain && sess.Project != "") {
		return false
	}
	sess.Project, sess.plain = name, plain
	return true
}

// digestsFor returns the digests that compare r with c: the client's when
// both come from the same run of the plugin, else the wire's.
func digestsFor(r, c *Request) ([]string, []string, bool) {
	if r.Client != nil && c.Client != nil && r.ClientRun != "" && r.ClientRun == c.ClientRun {
		return r.Client, c.Client, true
	}
	return r.Pos, c.Pos, false
}

func commonPrefix(a, b []string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

// assign finds the predecessor of the i-th request of the session: the one
// with the longest equal run of messages. A request whose head differs and that does not continue the
// whole predecessor starts a strand of its own, a side request.
func (s *Store) assign(sess *Session, r *Request, i int) {
	var best *Request
	bestCount := 0
	from := max(0, i-chainLimit)
	for j := i - 1; j >= from; j-- {
		c := sess.Requests[j]
		a, b, _ := digestsFor(r, c)
		if len(a) < wire.MessageBase || len(b) < wire.MessageBase {
			continue
		}
		if n := commonPrefix(a[wire.MessageBase:], b[wire.MessageBase:]); n > bestCount {
			best, bestCount = c, n
		}
	}
	if best != nil {
		a, b, _ := digestsFor(r, best)
		previous := len(b) - wire.MessageBase
		sameHead := a[wire.PosTools] == b[wire.PosTools] && a[wire.PosSystem] == b[wire.PosSystem]
		if bestCount < previous && !sameHead {
			best = nil
		}
	}
	if best == nil || best.strand == nil {
		st := &Strand{ID: sess.ID + "/" + r.ID, session: sess}
		sess.Strands = append(sess.Strands, st)
		r.strand = st
		st.Requests = append(st.Requests, r)
		return
	}
	r.prev, r.same, r.strand = best, bestCount, best.strand
	best.strand.Requests = append(best.strand.Requests, r)
}

var workdir = regexp.MustCompile(`(?m)(?:Primary working directory|Working directory|cwd):\s*(\S+)`)

// project names a session after the working directory in its system
// prompt: from the request log in plain text when there is one, otherwise
// as it went over the wire, which may be a pseudonym. plain tells which.
func (s *Store) project(r *Request) (name string, plain bool) {
	if f := s.plain[short(r.Trace)]; f != nil {
		if p, err := wire.Split(f.ClientBody); err == nil {
			if m := workdir.FindStringSubmatch(systemText(p.Texts[wire.PosSystem])); m != nil {
				return base(m[1]), true
			}
		}
	}
	if len(r.Pos) > wire.PosSystem {
		if m := workdir.FindStringSubmatch(systemText(s.book[r.Pos[wire.PosSystem]])); m != nil {
			return base(m[1]), false
		}
	}
	return "", false
}

func base(path string) string {
	path = strings.TrimRight(strings.Trim(path, `"'\`), "/")
	if i := strings.LastIndex(path, "/"); i >= 0 {
		return path[i+1:]
	}
	return path
}

func short(trace string) string {
	if len(trace) > 8 {
		return trace[len(trace)-8:]
	}
	return trace
}

// Dropped is the number of events the plugin had to drop.
func (s *Store) Dropped() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dropped
}

// Plugin returns version, run and thinking mode from the latest start
// event, empty before the first.
func (s *Store) Plugin() (version, run, thinking string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if n := len(s.starts); n > 0 {
		ev := s.starts[n-1]
		return ev.Plugin, ev.Run, ev.Thinking
	}
	return "", "", ""
}

// WantedLogs names, for each session without a project name from plain
// text, the request-log file of its newest request that has one and is not
// loaded yet, so the caller can fetch it.
func (s *Store) WantedLogs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for _, sess := range s.sessions {
		if sess.plain {
			continue
		}
		for i := len(sess.Requests) - 1; i >= 0; i-- {
			id := short(sess.Requests[i].Trace)
			if name := s.names[id]; name != "" && s.plain[id] == nil {
				out = append(out, name)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// AddLogName registers a request-log file name; the content is fetched
// only when needed.
func (s *Store) AddLogName(name string) {
	if _, id, ok := hostlog.NameInfo(name); ok {
		s.mu.Lock()
		if old, exists := s.names[id]; !exists || strings.HasPrefix(old, "error-") {
			s.names[id] = name
		}
		s.mu.Unlock()
	}
}

// ForgetLogs drops all request-log names and contents, after a purge.
func (s *Store) ForgetLogs() {
	s.mu.Lock()
	s.names = map[string]string{}
	s.plain = map[string]*hostlog.File{}
	s.mu.Unlock()
	s.notify([]Update{{Kind: "sessions"}})
}

// AddLog stores a parsed request-log file.
func (s *Store) AddLog(f *hostlog.File) {
	s.mu.Lock()
	s.names[f.Short] = f.Name
	s.plain[f.Short] = f
	var ups []Update
	for _, sess := range s.sessions {
		for _, r := range sess.Requests {
			if short(r.Trace) == f.Short {
				if s.setProject(sess, r) {
					ups = append(ups, Update{Kind: "sessions"})
				}
				ups = append(ups, Update{Kind: "turn", Req: r.ID, Session: sess.ID})
			}
		}
	}
	s.mu.Unlock()
	if len(ups) > 0 {
		s.notify(ups)
	}
}

// LogName returns the request-log file of a request and whether its
// content is loaded.
func (s *Store) LogName(req string) (name string, loaded bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r := s.reqs[req]
	if r == nil {
		return "", false
	}
	id := short(r.Trace)
	return s.names[id], s.plain[id] != nil
}
