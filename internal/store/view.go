package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ToS0/cpa-wiretap/internal/answer"
	"github.com/ToS0/cpa-wiretap/internal/pseudonym"
	"github.com/ToS0/cpa-wiretap/internal/wire"
)

// LazyLimit is the size above which a block's text is fetched on demand.
const LazyLimit = 32 << 10

// View is one block on screen. It carries data, not sentences: the tab
// words a block in the user's language from Kind, Count, Chars, Redacted,
// NoText and Note. Title is text taken from the request itself.
type View struct {
	ID        string `json:"id"`
	Pos       int    `json:"pos"` // position in the request, -1 for the answer
	Kind      string `json:"kind"`
	Harness   string `json:"harness,omitempty"` // for kind reminder: what Claude Code wrote, see harnessMarks
	Role      string `json:"role,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Title     string `json:"title,omitempty"`
	Text      string `json:"text,omitempty"`
	Len       int    `json:"len"`
	Lazy      bool   `json:"lazy,omitempty"`
	Collapsed bool   `json:"collapsed,omitempty"`
	Error     bool   `json:"error,omitempty"`
	Pseudo    int    `json:"pseudo,omitempty"`
	Note      string `json:"note,omitempty"` // tools and system prompt: same or changed, see headNote
	Live      bool   `json:"live,omitempty"`
	Count     int    `json:"count,omitempty"`    // kind tools: how many tools
	Chars     int    `json:"chars,omitempty"`    // kind thinking: its length, when the log holds no more
	Tokens    int    `json:"tokens,omitempty"`   // kind thinking: the provider's estimate of its length
	Redacted  bool   `json:"redacted,omitempty"` // kind thinking: encrypted by the provider
	NoText    bool   `json:"no_text,omitempty"`  // kind json: a position that is no message
}

// Position names a position of a request: the tool list, the system
// prompt, or message N, counted from 1, with its role.
type Position struct {
	Kind string `json:"kind"` // tools, system, message
	N    int    `json:"n,omitempty"`
	Role string `json:"role,omitempty"`
}

// Prefix is the comparison with the predecessor in the strand.
type Prefix struct {
	Prev          string     `json:"prev"`
	Same          int        `json:"same"`
	Compared      bool       `json:"compared"`
	Broken        int        `json:"broken"`
	BrokenAt      *Position  `json:"broken_at,omitempty"`
	By            string     `json:"by,omitempty"` // filter, client, unknown
	ClientChanged []Position `json:"client_changed,omitempty"`
	ModelChanged  string     `json:"model_changed,omitempty"`
	Before        string     `json:"before,omitempty"`
	Old           string     `json:"old,omitempty"`
	New           string     `json:"new,omitempty"`
	After         string     `json:"after,omitempty"`
	OnlyThen      []string   `json:"only_then,omitempty"`
	OnlyNow       []string   `json:"only_now,omitempty"`
}

// Turn is one request with its answer, as the browser gets it.
type Turn struct {
	Req      string        `json:"req"`
	Session  string        `json:"session"`
	Thread   string        `json:"thread"`
	Trace    string        `json:"trace"`
	Model    string        `json:"model"`
	TS       time.Time     `json:"ts"`
	Stream   bool          `json:"stream"`
	Kind     string        `json:"kind"`
	Size     int           `json:"size"`
	Status   int           `json:"status,omitempty"`
	Outcome  string        `json:"outcome,omitempty"`
	Error    string        `json:"error,omitempty"`
	Done     bool          `json:"done"`
	Seconds  float64       `json:"seconds,omitempty"`
	Prefix   *Prefix       `json:"prefix,omitempty"`
	Usage    *answer.Usage `json:"usage,omitempty"`
	Share    int           `json:"share"`
	First    bool          `json:"first"`
	Stop     string        `json:"stop,omitempty"`
	Blocks   []View        `json:"blocks"`
	Answer   []View        `json:"answer"`
	Events   int           `json:"events"` // answer events applied, see Update
	PlainLog string        `json:"plain_log,omitempty"`
	Pseudo   int           `json:"pseudo"`
}

// Turn returns the view of one request; ok is false for an unknown one.
func (s *Store) Turn(req string) (Turn, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r := s.reqs[req]
	if r == nil || r.strand == nil {
		return Turn{}, false
	}
	return s.turn(r, true), true
}

// Strand returns all turns of a strand, oldest first.
func (s *Store) Strand(id string) []Turn {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sessID, _, _ := strings.Cut(id, "/")
	sess := s.sessions[sessID]
	if sess == nil {
		return nil
	}
	for _, st := range sess.Strands {
		if st.ID == id {
			out := make([]Turn, 0, len(st.Requests))
			for _, r := range st.Requests {
				out = append(out, s.turn(r, true))
			}
			return out
		}
	}
	return nil
}

// Block returns the full text of one block, for blocks sent lazily.
func (s *Store) Block(id string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	req, _, _ := strings.Cut(id, "/")
	r := s.reqs[req]
	if r == nil {
		return "", false
	}
	for _, v := range append(s.requestViews(r, false), s.answerViews(r, false)...) {
		if v.ID == id {
			return v.Text, true
		}
	}
	return "", false
}

func (s *Store) turn(r *Request, lazy bool) Turn {
	t := Turn{Req: r.ID, Session: r.Session, Trace: r.Trace, Model: r.Model, TS: r.TS, Stream: r.Stream,
		Kind: "messages", Size: r.Size, Status: r.Status, Outcome: r.Outcome, Error: r.DoneErr, Done: r.Done,
		First: r.prev == nil}
	if r.strand != nil {
		t.Thread = s.threadID(r.strand)
	}
	if r.Count {
		t.Kind = "count"
	}
	if r.Err != "" {
		t.Error = r.Err
	}
	if !r.Started.IsZero() && !r.Ended.IsZero() {
		t.Seconds = r.Ended.Sub(r.Started).Seconds()
	}
	if r.Answer != nil {
		t.Usage, t.Stop, t.Events = r.Answer.Usage, r.Answer.StopReason, r.Answer.Events
		if t.Error == "" {
			t.Error = r.Answer.Error
		}
		if u := r.Answer.Usage; u != nil && u.Total() > 0 {
			t.Share = (u.CacheRead*100 + u.Total()/2) / u.Total()
		}
	}
	t.Prefix = s.prefix(r)
	t.Blocks = s.requestViews(r, lazy)
	t.Answer = s.answerViews(r, lazy)
	for _, v := range t.Blocks {
		t.Pseudo += v.Pseudo
	}
	t.PlainLog = s.names[short(r.Trace)]
	return t
}

// start is the first position shown: everything for the first request of
// a strand; after that what came since the predecessor, without the
// predecessor's answer, which its own turn already shows.
func (s *Store) start(r *Request) int {
	if r.prev == nil {
		return 0
	}
	start := wire.MessageBase + r.same
	_, b, _ := digestsFor(r, r.prev)
	if r.same == len(b)-wire.MessageBase && start < len(r.Pos) {
		if role(s.book[r.Pos[start]]) == "assistant" {
			start++
		}
	}
	return start
}

func role(text string) string {
	var m struct {
		Role string `json:"role"`
	}
	_ = json.Unmarshal([]byte(text), &m)
	return m.Role
}

type message struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type block struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Thinking  string          `json:"thinking"`
	Chars     int             `json:"thinking_chars"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

func (s *Store) requestViews(r *Request, lazy bool) []View {
	texts := make([]string, len(r.Pos))
	for i, d := range r.Pos {
		texts[i] = s.book[d]
	}
	start := s.start(r)
	return buildViews(r.ID, texts, start, lazy, s.headNote(r), s.table())
}

// headNote says for tools and system prompt whether the session saw them
// before in this form: same when an earlier fresh start had them alike,
// changed when earlier fresh starts had them only otherwise.
func (s *Store) headNote(r *Request) func(pos int) string {
	return func(pos int) string {
		if len(r.Pos) <= pos || r.strand == nil {
			return ""
		}
		seenOther := false
		for _, x := range r.strand.session.Requests {
			if x == r {
				break
			}
			if len(x.Pos) > pos && x.prev == nil {
				if x.Pos[pos] == r.Pos[pos] {
					return "same"
				}
				seenOther = true
			}
		}
		if seenOther {
			return "changed"
		}
		return ""
	}
}

// buildViews turns the position texts from start on into blocks. It is
// shared by the wire view and the plain-text view. tab is the table the
// pseudonyms are counted with; nil counts the shapes alone.
func buildViews(req string, texts []string, start int, lazy bool, note func(int) string, tab *pseudonym.Table) []View {
	var out []View
	n, pos := 0, 0
	add := func(v View) {
		v.ID = fmt.Sprintf("%s/q%d", req, n)
		v.Pos = pos
		n++
		v.Len = utf8.RuneCountInString(v.Text)
		v.Pseudo = tab.Count(v.Text)
		if lazy && len(v.Text) > LazyLimit {
			v.Text, v.Lazy = "", true
		}
		out = append(out, v)
	}
	tools := map[string]string{}
	for i := max(start-1, wire.MessageBase); i < len(texts); i++ {
		var m message
		if json.Unmarshal([]byte(texts[i]), &m) != nil || m.Role != "assistant" {
			continue
		}
		var blocks []block
		_ = json.Unmarshal(m.Content, &blocks)
		for _, b := range blocks {
			if b.Type == "tool_use" {
				tools[b.ID] = b.Name
			}
		}
	}
	for i := start; i < len(texts); i++ {
		text := texts[i]
		pos = i
		switch i {
		case wire.PosTools:
			if text == "null" || text == "" {
				continue
			}
			var list []map[string]any
			_ = json.Unmarshal([]byte(text), &list)
			add(View{Kind: "tools", Count: len(list), Text: pretty(text), Collapsed: true, Note: note(i)})
			continue
		case wire.PosSystem:
			if text == "null" || text == "" {
				continue
			}
			add(View{Kind: "system", Text: systemText(text), Collapsed: true, Note: note(i)})
			continue
		}
		var m message
		if json.Unmarshal([]byte(text), &m) != nil {
			add(View{Kind: "json", NoText: true, Text: text, Collapsed: true})
			continue
		}
		var plain string
		if json.Unmarshal(m.Content, &plain) == nil {
			add(textView(m.Role, plain))
			continue
		}
		var blocks []block
		if json.Unmarshal(m.Content, &blocks) != nil {
			add(View{Kind: "json", Role: m.Role, Text: string(m.Content), Collapsed: true})
			continue
		}
		for _, b := range blocks {
			switch b.Type {
			case "text":
				add(textView(m.Role, b.Text))
			case "thinking":
				add(thinkingView(b.Thinking, b.Chars))
			case "redacted_thinking":
				add(View{Kind: "thinking", Redacted: true, Collapsed: true})
			case "tool_use":
				add(View{Kind: "tool_use", Role: m.Role, Tool: b.Name, Text: pretty(string(b.Input))})
			case "tool_result":
				res := resultText(b.Content)
				add(View{Kind: "tool_result", Role: m.Role, Tool: tools[b.ToolUseID], Text: res, Error: b.IsError,
					Collapsed: strings.Count(res, "\n") > 12 || len(res) > 2000})
			case "image", "document":
				add(View{Kind: "media", Role: m.Role, Title: b.Type})
			default:
				raw, _ := json.Marshal(b)
				add(View{Kind: "json", Role: m.Role, Title: b.Type, Text: string(raw), Collapsed: true})
			}
		}
	}
	return out
}

// harnessMarks are the starts of the text blocks Claude Code itself writes
// into a user turn, as they stood on the wire in December 2026. The user typed
// none of them, the model reads all of them. A slash command the user typed
// comes as its own block starting with <command-name> and stays a user block;
// the caveat before it and the output after it are harness text.
var harnessMarks = []struct{ prefix, kind string }{
	{"<system-reminder>", "reminder"},
	{"[SYSTEM NOTIFICATION", "notification"},
	{"<task-notification>", "notification"},
	{"This session is being continued from a previous conversation", "summary"},
	{"CRITICAL: Respond with TEXT ONLY", "compact"},
	{"[Request interrupted by user", "interrupt"},
	{"<local-command-caveat>", "caveat"},
	{"<local-command-stdout>", "stdout"},
}

// harnessKind tells which harness text a trimmed user block is, or "" when
// the user wrote it.
func harnessKind(text string) string {
	for _, m := range harnessMarks {
		if strings.HasPrefix(text, m.prefix) {
			return m.kind
		}
	}
	// "Note: <path> changed on disk since you last read it." brings the new
	// state of a file the model read before.
	if first, _, _ := strings.Cut(text, "\n"); strings.HasPrefix(first, "Note: ") && strings.Contains(first, " changed on disk") {
		return "file"
	}
	return ""
}

var markupTag = regexp.MustCompile(`</?[a-z][a-z-]*>`)

// harnessTitle is the line a closed harness block shows: the summary of a
// notification, otherwise the first line with text once the tags are gone.
func harnessTitle(kind, text string) string {
	if kind == "notification" {
		if _, rest, ok := strings.Cut(text, "<summary>"); ok {
			if s, _, ok := strings.Cut(rest, "</summary>"); ok && strings.TrimSpace(s) != "" {
				return preview(strings.TrimSpace(s), 140)
			}
		}
	}
	for line := range strings.SplitSeq(markupTag.ReplaceAllString(text, ""), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return preview(line, 140)
		}
	}
	return ""
}

func textView(role, text string) View {
	if role == "user" {
		trimmed := strings.TrimSpace(text)
		if kind := harnessKind(trimmed); kind != "" {
			return View{Kind: "reminder", Harness: kind, Role: role, Title: harnessTitle(kind, trimmed), Text: text, Collapsed: true}
		}
	}
	kind := "user"
	if role == "assistant" {
		kind = "assistant"
	}
	return View{Kind: kind, Role: role, Text: text}
}

func thinkingView(text string, chars int) View {
	v := View{Kind: "thinking", Text: text, Collapsed: true}
	if text == "" && chars > 0 {
		v.Chars = chars
	}
	return v
}

func preview(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + " …"
}

func pretty(raw string) string {
	var buf bytes.Buffer
	if json.Indent(&buf, []byte(raw), "", "  ") != nil {
		return raw
	}
	return buf.String()
}

func systemText(raw string) string {
	var s string
	if json.Unmarshal([]byte(raw), &s) == nil {
		return s
	}
	var blocks []block
	if json.Unmarshal([]byte(raw), &blocks) != nil {
		return raw
	}
	var parts []string
	for _, b := range blocks {
		parts = append(parts, b.Text)
	}
	return strings.Join(parts, "\n\n")
}

func resultText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var blocks []block
	if json.Unmarshal(raw, &blocks) != nil {
		return string(raw)
	}
	var parts []string
	for _, b := range blocks {
		if b.Type == "text" {
			parts = append(parts, b.Text)
		} else {
			parts = append(parts, "["+b.Type+"]")
		}
	}
	return strings.Join(parts, "\n")
}

func (s *Store) answerViews(r *Request, lazy bool) []View {
	if r.Answer == nil {
		return nil
	}
	return answerViews(r.ID, r.Answer, lazy, !r.Done && !r.Answer.Finished, s.table())
}

func answerViews(req string, a *answer.Answer, lazy, live bool, tab *pseudonym.Table) []View {
	var out []View
	for _, b := range a.Blocks {
		var v View
		switch b.Type {
		case "thinking":
			v = thinkingView(b.Text, b.ThinkingChars)
			v.Tokens = b.ThinkingTokens
		case "tool_use":
			v = View{Kind: "tool_use", Role: "assistant", Tool: b.Name, Text: pretty(b.Text)}
		case "text":
			v = View{Kind: "assistant", Role: "assistant", Text: b.Text}
		default:
			v = View{Kind: "json", Role: "assistant", Title: b.Type, Text: b.Text, Collapsed: true}
		}
		v.ID = fmt.Sprintf("%s/a%d", req, b.Index)
		v.Pos = -1
		v.Len = utf8.RuneCountInString(v.Text)
		v.Pseudo = tab.Count(v.Text)
		v.Live = live && !b.Done
		if lazy && len(v.Text) > LazyLimit {
			v.Text, v.Lazy = "", true
		}
		out = append(out, v)
	}
	return out
}

func positionAt(index int, texts []string) Position {
	switch index {
	case wire.PosTools:
		return Position{Kind: "tools"}
	case wire.PosSystem:
		return Position{Kind: "system"}
	}
	p := Position{Kind: "message", N: index - wire.MessageBase + 1}
	if index < len(texts) {
		p.Role = role(texts[index])
	}
	return p
}

// prefix compares r with its predecessor in the order in which the
// provider's cache reads the prefix. With
// client digests of the same run it tells whether a break came from the
// client or from the way between client and wire; without them it can only
// say where the wire broke.
func (s *Store) prefix(r *Request) *Prefix {
	p := r.prev
	if p == nil {
		return nil
	}
	out := &Prefix{Prev: p.ID, Same: r.same, Broken: -1, Compared: len(r.Pos) > 0 && len(p.Pos) > 0}
	if p.Model != r.Model {
		out.ModelChanged = p.Model + " → " + r.Model
	}
	texts := make([]string, len(r.Pos))
	for i, d := range r.Pos {
		texts[i] = s.book[d]
	}
	a, b, byClient := digestsFor(r, p)
	byClient = byClient && len(r.Client) == len(r.Pos) && len(p.Client) == len(p.Pos)
	previous := len(b) - wire.MessageBase
	idx := []int{wire.PosTools, wire.PosSystem}
	for i := 0; i < r.same; i++ {
		idx = append(idx, wire.MessageBase+i)
	}
	if byClient {
		for _, i := range []int{wire.PosTools, wire.PosSystem} {
			if a[i] != b[i] {
				out.ClientChanged = append(out.ClientChanged, positionAt(i, texts))
			}
		}
		if r.same < previous {
			out.ClientChanged = append(out.ClientChanged, positionAt(wire.MessageBase+r.same, texts))
		}
	}
	if !out.Compared {
		return out
	}
	for _, i := range idx {
		if i >= len(r.Pos) || i >= len(p.Pos) {
			break
		}
		clientSame := byClient && r.Client[i] == p.Client[i]
		if r.Pos[i] != p.Pos[i] && (clientSame || !byClient) {
			if !byClient && i < wire.MessageBase {
				// Tools or system prompt differ, and nobody can tell who
				// changed them.
				out.Broken, out.By = i, "unknown"
			} else if clientSame {
				out.Broken, out.By = i, "filter"
			} else {
				out.Broken, out.By = i, "unknown"
			}
			break
		}
	}
	if out.Broken < 0 && !byClient && r.same < previous && wire.MessageBase+r.same < len(r.Pos) {
		// Only the wire to compare: the predecessor went on further, and
		// whether the client or the filter changed this message is unknown.
		out.Broken, out.By = wire.MessageBase+r.same, "unknown"
	}
	if out.Broken >= 0 {
		at := positionAt(out.Broken, texts)
		out.BrokenAt = &at
		old, now := s.book[p.Pos[out.Broken]], s.book[r.Pos[out.Broken]]
		out.Before, out.Old, out.New, out.After = changeSnippet(old, now, 70, 300)
		tab := s.table()
		then, nowSet := set(tab.Find(old)), set(tab.Find(now))
		for k := range then {
			if !nowSet[k] {
				out.OnlyThen = append(out.OnlyThen, k)
			}
		}
		for k := range nowSet {
			if !then[k] {
				out.OnlyNow = append(out.OnlyNow, k)
			}
		}
		sort.Strings(out.OnlyThen)
		sort.Strings(out.OnlyNow)
	}
	return out
}

func set(items []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range items {
		m[x] = true
	}
	return m
}

// changeSnippet returns the place where two texts part, widened to whole
// words, with some context.
func changeSnippet(old, now string, context, limit int) (before, oldMid, newMid, after string) {
	o, n := []rune(old), []rune(now)
	head := 0
	for head < len(o) && head < len(n) && o[head] == n[head] {
		head++
	}
	tail := 0
	for tail < len(o)-head && tail < len(n)-head && o[len(o)-1-tail] == n[len(n)-1-tail] {
		tail++
	}
	word := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' }
	for head > 0 && word(o[head-1]) {
		head--
	}
	for tail > 0 && word(o[len(o)-tail]) {
		tail--
	}
	mid := func(r []rune) string {
		m := r[head : len(r)-tail]
		if len(m) > limit {
			return string(m[:limit/2]) + " … " + string(m[len(m)-limit/2:])
		}
		return string(m)
	}
	b := o[max(0, head-context):head]
	before = string(b)
	if head > context {
		before = "…" + before
	}
	a := o[len(o)-tail : min(len(o), len(o)-tail+context)]
	after = string(a)
	if tail > context {
		after += "…"
	}
	return before, mid(o), mid(n), after
}
