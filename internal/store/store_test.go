package store

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/answer"
	"github.com/ToS0/cpa-wiretap/internal/pseudonym"
	"github.com/ToS0/cpa-wiretap/internal/wire"
)

// Pseudonym stand-ins are assembled at run time, so no file of this
// repository carries a token in pseudonym form.
var (
	pseudoA = "h-" + strings.Repeat("a1", 6)
	pseudoB = "h-" + strings.Repeat("b2", 6)
)

type fixture struct {
	t     *testing.T
	s     *Store
	ts    time.Time
	keyed map[string]*wire.Keyed
}

func newFixture(t *testing.T) *fixture {
	return &fixture{t: t, s: New(nil), ts: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC), keyed: map[string]*wire.Keyed{}}
}

func msg(role, text string) string {
	raw, _ := json.Marshal(map[string]any{"role": role, "content": []map[string]any{{"type": "text", "text": text}}})
	return string(raw)
}

const tools = `[{"name":"Bash"}]`
const system = `[{"text":"Working directory: /home/user/work","type":"text"}]`

// send applies one request: the client side as run and texts, the wire
// side as texts. A nil client leaves the client event out.
func (f *fixture) send(id, session, agent, run string, client, onWire []string) {
	f.t.Helper()
	f.ts = f.ts.Add(time.Second)
	if client != nil {
		k := f.keyed[run]
		if k == nil {
			k = wire.NewKeyed([]byte("schluessel-" + run))
			f.keyed[run] = k
		}
		f.s.Apply(wire.Event{TS: f.ts, Ev: wire.KindClient, Req: id, Session: session, Agent: agent, Trace: "trace-" + id, Run: run, Pos: k.Digests(client)})
	}
	for _, text := range onWire {
		f.s.Apply(wire.Event{TS: f.ts, Ev: wire.KindText, D: wire.Digest(text), Text: text})
	}
	f.s.Apply(wire.Event{TS: f.ts, Ev: wire.KindRequest, Req: id, Session: session, Agent: agent, Trace: "trace-" + id,
		Model: "claude-x", To: "claude", Stream: true, Pos: wire.Digests(onWire)})
}

func (f *fixture) answer(id, text string) {
	chunks := []string{
		`data: {"type":"message_start","message":{"usage":{"input_tokens":10,"cache_read_input_tokens":80,"cache_creation_input_tokens":10}}}`,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		fmt.Sprintf(`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":%q}}`, text),
		`data: {"type":"content_block_stop","index":0}`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}`,
		`data: {"type":"message_stop"}`,
	}
	for i, c := range chunks {
		f.s.Apply(wire.Event{TS: f.ts, Ev: wire.KindChunk, Req: id, I: wire.Index(i), Data: c})
	}
	f.s.Apply(wire.Event{TS: f.ts, Ev: wire.KindDone, Req: id, Outcome: "succeeded", Status: 200})
}

func head(more ...string) []string { return append([]string{tools, system}, more...) }

// answerTool streams an answer that is one tool call with the given input.
func (f *fixture) answerTool(id, name, input string) {
	chunks := []string{
		`data: {"type":"message_start","message":{"usage":{"input_tokens":10}}}`,
		fmt.Sprintf(`data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu-%s","name":%q,"input":{}}}`, id, name),
		fmt.Sprintf(`data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":%q}}`, input),
		`data: {"type":"content_block_stop","index":0}`,
		`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":5}}`,
		`data: {"type":"message_stop"}`,
	}
	for i, c := range chunks {
		f.s.Apply(wire.Event{TS: f.ts, Ev: wire.KindChunk, Req: id, I: wire.Index(i), Data: c})
	}
	f.s.Apply(wire.Event{TS: f.ts, Ev: wire.KindDone, Req: id, Outcome: "succeeded", Status: 200})
}

func msgBlocks(role string, texts ...string) string {
	content := []map[string]any{}
	for _, t := range texts {
		content = append(content, map[string]any{"type": "text", "text": t})
	}
	raw, _ := json.Marshal(map[string]any{"role": role, "content": content})
	return string(raw)
}

func TestThreadTree(t *testing.T) {
	f := newFixture(t)
	send := func(id, agent string, texts ...string) { f.send(id, "s1", agent, "lauf", texts, texts) }
	const subTools, subSystem = `[{"name":"Read"}]`, `"Du bist ein Subagent."`
	u1 := msg("user", "Frage eins")
	task := msgBlocks("user", "<system-reminder>\nKontext\n</system-reminder>", "Suche etwas")

	send("r1", "", head(u1)...)
	f.answerTool("r1", "Agent", `{"description":"Suche","prompt":"Suche etwas"}`)
	send("sub1", "agent-7", subTools, subSystem, task)
	send("sub2", "agent-7", subTools, subSystem, task, msg("assistant", "ok"), msg("user", "weiter"))
	f.answerTool("sub2", "Agent", `{"prompt":"Unteraufgabe"}`)
	send("aside", "agent-7", "null", `"Fasse zusammen"`, msg("user", "Seiteninhalt"))
	// The harness put its attachment into the same block as the assignment.
	send("nested", "agent-8", subTools, subSystem, msg("user", "<system-reminder>\nKontext\n</system-reminder>\n\nUnteraufgabe"))
	send("sub9", "agent-9", subTools, subSystem, msg("user", "Was anderes"))
	send("sub5", "agent-5", subTools, subSystem, msg("user", "Ohne Herkunft"))
	call9 := `{"role":"assistant","content":[{"type":"tool_use","id":"tu9","name":"Agent","input":{"prompt":"Was anderes"}}]}`
	result9 := `{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu9","content":"fertig\nagentId: agent-9 (for resuming)"}]}`
	send("r2", "", head(u1, call9, result9)...)
	send("side", "", "null", `"Titel bitte"`, u1)
	send("cnt", "", head(msg("user", "foo"))...)
	f.s.Apply(wire.Event{TS: f.ts, Ev: wire.KindResponse, Req: "cnt", Body: `{"input_tokens":42}`, Status: 200})
	// A compaction: same head, history replaced; it stays in the main conversation.
	send("cont", "", head(msg("user", "Zusammenfassung des Bisherigen"))...)

	threads := map[string]ThreadView{}
	for _, th := range f.s.Sessions()[0].Threads {
		threads[strings.TrimPrefix(th.ID, "s1/")] = th
	}
	if len(threads) != 8 {
		t.Fatalf("threads %v", threads)
	}
	if m := threads["main"]; m.Kind != "main" || m.Parent != "" || m.Count != 3 || m.Parts != 2 {
		t.Fatalf("main %+v", m)
	}
	want := map[string][5]string{ // thread → kind, parent, link, at, call
		"agent:agent-7":      {"agent", "s1/main", byCall, "r1", "r1/a0"},
		"agent:agent-7:side": {"side", "s1/agent:agent-7", byGroup, "", ""},
		"agent:agent-8":      {"agent", "s1/agent:agent-7", byCall, "sub2", "sub2/a0"},
		"agent:agent-9":      {"agent", "s1/main", byResult, "r1", ""},
		"agent:agent-5":      {"agent", "s1/main", "", "", ""},
		"main:side":          {"side", "s1/main", byGroup, "", ""},
		"main:count":         {"count", "s1/main", byGroup, "", ""},
	}
	for id, w := range want {
		th := threads[id]
		if got := [5]string{th.Kind, th.Parent, th.Link, th.At, th.Call}; got != w {
			t.Errorf("%s: got %v, want %v", id, got, w)
		}
	}
	if a := threads["agent:agent-7"]; a.Count != 2 || a.Parts != 1 || a.Task != "Suche etwas" || a.Agent != "agent-7" {
		t.Errorf("agent-7 %+v", a)
	}

	turns := f.s.Thread("s1/main")
	var reqs []string
	for _, turn := range turns {
		reqs = append(reqs, turn.Req)
		if turn.Thread != "s1/main" {
			t.Errorf("turn %s in thread %q", turn.Req, turn.Thread)
		}
	}
	if strings.Join(reqs, ",") != "r1,r2,cont" {
		t.Errorf("main timeline %v", reqs)
	}
	if hits := f.s.Search("Zusammenfassung", Filter{}, 10); len(hits) != 1 || hits[0].Thread != "s1/main" {
		t.Errorf("search %+v", hits)
	}
}

func TestThreadCirclesOnlyBreaksItsOwn(t *testing.T) {
	byID := map[string]*ThreadView{"a": {Parent: "b"}, "b": {Parent: "c"}, "c": {Parent: "b"}, "d": {Parent: "a"}}
	if threadCircles(byID, "a") || threadCircles(byID, "d") || !threadCircles(byID, "b") || !threadCircles(byID, "c") {
		t.Fatal("threadCircles breaks a link outside the circle or misses one inside")
	}
}

func TestThreadsAndTurns(t *testing.T) {
	f := newFixture(t)
	u1, a1, u2 := msg("user", "Frage eins"), msg("assistant", "Antwort eins"), msg("user", "Frage zwei")
	f.send("r1", "s1", "", "lauf", head(u1), head(u1))
	f.answer("r1", "Antwort eins")
	f.send("r2", "s1", "", "lauf", head(u1, a1, u2), head(u1, a1, u2))
	f.send("sub", "s1", "agent-7", "lauf", []string{tools, `"Du bist ein Subagent."`, msg("user", "Suche etwas")}, []string{tools, `"Du bist ein Subagent."`, msg("user", "Suche etwas")})
	f.send("side", "s1", "", "lauf", []string{"null", `"Titel bitte"`, msg("user", "Frage eins")}, []string{"null", `"Titel bitte"`, msg("user", "Frage eins")})

	sessions := f.s.Sessions()
	if len(sessions) != 1 || sessions[0].Project != "work" || sessions[0].Count != 4 {
		t.Fatalf("sessions %+v", sessions)
	}
	kinds := map[string]ThreadView{}
	for _, th := range sessions[0].Threads {
		kinds[th.Kind] = th
	}
	if len(kinds) != 3 || kinds["main"].Count != 2 || kinds["main"].ID != "s1/main" || kinds["main"].Task != "" {
		t.Fatalf("threads %+v", kinds)
	}
	if sub := kinds["agent"]; sub.ID != "s1/agent:agent-7" || sub.Agent != "agent-7" || sub.Task != "Suche etwas" || sub.Model != "claude-x" || sub.Parent != "s1/main" {
		t.Fatalf("agent thread %+v", sub)
	}
	if side := kinds["side"]; side.ID != "s1/main:side" || side.Agent != "" || side.Parent != "s1/main" || side.Link != byGroup {
		t.Fatalf("side thread %+v", side)
	}

	turn, ok := f.s.Turn("r2")
	if !ok || turn.Prefix == nil || turn.Prefix.Prev != "r1" || turn.Prefix.Same != 1 || turn.Prefix.Broken != -1 || len(turn.Prefix.ClientChanged) != 0 {
		t.Fatalf("prefix %+v", turn.Prefix)
	}
	if len(turn.Blocks) != 1 || turn.Blocks[0].Text != "Frage zwei" {
		t.Fatalf("second turn shows %+v", turn.Blocks)
	}
	first, _ := f.s.Turn("r1")
	if first.Blocks[0].Kind != "tools" || first.Blocks[1].Kind != "system" || !first.Blocks[0].Collapsed {
		t.Fatalf("first turn head %+v", first.Blocks[:2])
	}
	if len(first.Answer) != 1 || first.Answer[0].Text != "Antwort eins" || first.Share != 80 || first.Stop != "end_turn" || !first.Done {
		t.Fatalf("answer %+v share %d", first.Answer, first.Share)
	}
	if hits := f.s.Search("ANTWORT eins", Filter{}, 10); len(hits) == 0 || hits[len(hits)-1].Req != "r1" {
		t.Fatalf("search %+v", hits)
	}
	if hits := f.s.Search("frage", Filter{Role: "user"}, 10); len(hits) != 3 {
		t.Fatalf("search for user blocks %+v", hits)
	}
	if hits := f.s.Search("eins", Filter{Role: "assistant"}, 10); len(hits) != 1 || hits[0].Req != "r1" || hits[0].Block != "r1/a0" {
		t.Fatalf("search for assistant blocks %+v", hits)
	}
	if hits := f.s.Search("frage", Filter{Session: "anders"}, 10); len(hits) != 0 {
		t.Fatalf("search in other session %+v", hits)
	}
	places := f.s.Places([]string{"Frage", "zwei", "zwei", "fehlt", " "}, Filter{}, 2)
	if len(places) != 2 || len(places["Frage"]) != 2 || places["Frage"][0].TS.Before(places["Frage"][1].TS) {
		t.Fatalf("places %+v", places)
	}
	if z := places["zwei"]; len(z) != 1 || z[0].Req != "r2" || !strings.Contains(z[0].Snippet, "Frage zwei") {
		t.Fatalf("places of a token named twice %+v", z)
	}
}

func TestDeltaCarriesEventCount(t *testing.T) {
	var got []Update
	f := newFixture(t)
	f.s = New(func(ups []Update) { got = append(got, ups...) })
	u1 := msg("user", "los")
	f.send("r1", "s", "", "lauf", head(u1), head(u1))
	got = nil
	f.answer("r1", "Hallo")
	var deltas []Update
	for _, u := range got {
		if u.Kind == "delta" {
			deltas = append(deltas, u)
		}
	}
	if len(deltas) != 6 || deltas[0].From != 0 || deltas[0].To != 1 || len(deltas[0].Changes) != 0 || deltas[5].To != 6 {
		t.Fatalf("deltas %+v", deltas)
	}
	if turn, _ := f.s.Turn("r1"); turn.Events != 6 {
		t.Fatalf("turn events %d", turn.Events)
	}
}

func TestApplyAllOutOfOrder(t *testing.T) {
	f := newFixture(t)
	u1, a1, u2 := msg("user", "eins"), msg("assistant", "zwei"), msg("user", "drei")
	var evs []wire.Event
	ts := f.ts
	for i, texts := range [][]string{head(u1, a1, u2), head(u1)} {
		for _, text := range texts {
			evs = append(evs, wire.Event{Ev: wire.KindText, D: wire.Digest(text), Text: text})
		}
		evs = append(evs, wire.Event{TS: ts.Add(time.Duration(-i) * time.Minute), Ev: wire.KindRequest, Req: fmt.Sprintf("r%d", 2-i),
			Session: "s", Trace: "t", Model: "m", Pos: wire.Digests(texts)})
	}
	f.s.ApplyAll(evs)
	if turn, ok := f.s.Turn("r2"); !ok || turn.Prefix == nil || turn.Prefix.Prev != "r1" {
		t.Fatalf("turn %+v", turn.Prefix)
	}
	if sv := f.s.Sessions(); len(sv) != 1 || sv[0].Project != "work" || len(sv[0].Threads) != 1 || sv[0].Threads[0].Parts != 1 {
		t.Fatalf("sessions %+v", sv)
	}
}

// The blocks count the pseudonyms of the audit log's table besides the
// shapes; a name has no shape of its own.
func TestPseudonymCountWithTable(t *testing.T) {
	name := "Wilh" + "elmina"
	f := newFixture(t)
	f.send("r1", "s", "", "lauf", nil, head(msg("user", "Grüße an "+name+" auf "+pseudoA)))
	f.answer("r1", "Erledigt, "+name+".")
	turn, _ := f.s.Turn("r1")
	if turn.Pseudo != 1 || len(turn.Answer) != 1 || turn.Answer[0].Pseudo != 0 {
		t.Fatalf("without table: turn %d, answer %+v", turn.Pseudo, turn.Answer)
	}
	f.s.SetPseudonyms(func() *pseudonym.Table { return pseudonym.NewTable([]string{name}) })
	turn, _ = f.s.Turn("r1")
	if turn.Pseudo != 2 || turn.Answer[0].Pseudo != 1 {
		t.Fatalf("with table: turn %d, answer %d", turn.Pseudo, turn.Answer[0].Pseudo)
	}
}

func TestPrefixBrokenByFilter(t *testing.T) {
	f := newFixture(t)
	u1, a1, u2 := msg("user", "Was liegt auf meinrechner?"), msg("assistant", "Nichts."), msg("user", "Sicher?")
	w1 := msg("user", "Was liegt auf "+pseudoA+"?")
	w1changed := msg("user", "Was liegt auf "+pseudoB+"?")
	f.send("r1", "s", "", "lauf", head(u1), head(w1))
	f.send("r2", "s", "", "lauf", head(u1, a1, u2), head(w1changed, a1, u2))
	turn, _ := f.s.Turn("r2")
	p := turn.Prefix
	if p == nil || p.Broken != wire.MessageBase || p.By != "filter" || p.BrokenAt == nil || *p.BrokenAt != (Position{Kind: "message", N: 1, Role: "user"}) {
		t.Fatalf("prefix %+v", p)
	}
	if strings.Join(p.OnlyThen, ",") != pseudoA || strings.Join(p.OnlyNow, ",") != pseudoB || p.Old != pseudoA || p.New != pseudoB {
		t.Fatalf("snippet %+v", p)
	}
	if sv := f.s.Sessions()[0].Threads[0]; sv.Broken != 1 {
		t.Fatalf("thread %+v", sv)
	}
}

func TestPrefixClientChangedSystem(t *testing.T) {
	f := newFixture(t)
	u1, a1, u2 := msg("user", "eins"), msg("assistant", "zwei"), msg("user", "drei")
	other := `[{"text":"Working directory: /home/user/work\nneu","type":"text"}]`
	f.send("r1", "s", "", "lauf", head(u1), head(u1))
	f.send("r2", "s", "", "lauf", []string{tools, other, u1, a1, u2}, []string{tools, other, u1, a1, u2})
	p, _ := f.s.Turn("r2")
	if p.Prefix.Broken != -1 || len(p.Prefix.ClientChanged) != 1 || p.Prefix.ClientChanged[0] != (Position{Kind: "system"}) {
		t.Fatalf("prefix %+v", p.Prefix)
	}
}

func TestPrefixAcrossRuns(t *testing.T) {
	f := newFixture(t)
	u1, a1, u2 := msg("user", "eins"), msg("assistant", "zwei"), msg("user", "drei")
	f.send("r1", "s", "", "lauf-1", head(u1), head(u1))
	f.send("r2", "s", "", "lauf-2", []string{tools, `"anders"`, u1, a1, u2}, []string{tools, `"anders"`, u1, a1, u2})
	p, _ := f.s.Turn("r2")
	if p.Prefix == nil || p.Prefix.Broken != wire.PosSystem || p.Prefix.By != "unknown" || len(p.Prefix.ClientChanged) != 0 {
		t.Fatalf("prefix %+v", p.Prefix)
	}
}

func TestLateRequestRebuilds(t *testing.T) {
	f := newFixture(t)
	u1, a1, u2 := msg("user", "eins"), msg("assistant", "zwei"), msg("user", "drei")
	f.send("r2", "s", "", "lauf", head(u1, a1, u2), head(u1, a1, u2))
	f.ts = f.ts.Add(-time.Hour)
	f.send("r1", "s", "", "lauf", head(u1), head(u1))
	turn, _ := f.s.Turn("r2")
	if turn.Prefix == nil || turn.Prefix.Prev != "r1" {
		t.Fatalf("after rebuild %+v", turn.Prefix)
	}
	if th := f.s.Sessions()[0].Threads; len(th) != 1 || th[0].Count != 2 || th[0].Parts != 1 {
		t.Fatalf("threads %+v", th)
	}
}

func TestReminderAndToolResult(t *testing.T) {
	f := newFixture(t)
	use, _ := json.Marshal(map[string]any{"role": "assistant", "content": []map[string]any{{"type": "tool_use", "id": "t1", "name": "Bash", "input": map[string]string{"command": "ls"}}}})
	res, _ := json.Marshal(map[string]any{"role": "user", "content": []map[string]any{
		{"type": "tool_result", "tool_use_id": "t1", "content": "a\nb"},
		{"type": "text", "text": "<system-reminder>\nKontext für heute\nmehr\n</system-reminder>"},
	}})
	u1 := msg("user", "los")
	f.send("r1", "s", "", "lauf", head(u1), head(u1))
	f.send("r2", "s", "", "lauf", head(u1, string(use), string(res)), head(u1, string(use), string(res)))
	turn, _ := f.s.Turn("r2")
	if len(turn.Blocks) != 2 {
		t.Fatalf("blocks %+v", turn.Blocks)
	}
	if b := turn.Blocks[0]; b.Kind != "tool_result" || b.Tool != "Bash" || b.Text != "a\nb" {
		t.Fatalf("result %+v", b)
	}
	if b := turn.Blocks[1]; b.Kind != "reminder" || b.Title != "Kontext für heute" || !b.Collapsed {
		t.Fatalf("reminder %+v", b)
	}
}

func TestHarnessBlocks(t *testing.T) {
	cases := []struct {
		role, text, harness, title string
	}{
		{"user", "<system-reminder>\nKontext für heute\n</system-reminder>", "reminder", "Kontext für heute"},
		{"user", "[SYSTEM NOTIFICATION - NOT USER INPUT]\nThis is an automated background-task event, NOT a message from the user.\n<task-notification>\n<task-id>b1</task-id>\n<status>failed</status>\n<summary>Background command \"Tests\" failed with exit code 144</summary>\n</task-notification>",
			"notification", `Background command "Tests" failed with exit code 144`},
		{"user", "<task-notification>\n<task-id>b2</task-id>\n<status>completed</status>\n</task-notification>", "notification", "b2"},
		{"user", "Note: /tmp/x/app.log changed on disk since you last read it. The new contents:\nzeile", "file", "Note: /tmp/x/app.log changed on disk since you last read it. The new contents:"},
		{"user", "This session is being continued from a previous conversation that ran out of context.", "summary", "This session is being continued from a previous conversation that ran out of context."},
		{"user", "CRITICAL: Respond with TEXT ONLY. Do NOT call any tools.\n", "compact", "CRITICAL: Respond with TEXT ONLY. Do NOT call any tools."},
		{"user", "[Request interrupted by user]\n", "interrupt", "[Request interrupted by user]"},
		{"user", "<local-command-caveat>The command below was run directly in Claude Code.</local-command-caveat>\n", "caveat", "The command below was run directly in Claude Code."},
		{"user", "<local-command-stdout>Compacted </local-command-stdout>\n", "stdout", "Compacted"},
		// typed by the user
		{"user", "<command-name>/compact</command-name>\n<command-message>compact</command-message>", "", ""},
		{"user", "Note: das ist meine eigene Notiz", "", ""},
		{"user", "Bitte lies [Request interrupted by user] nicht als Unterbrechung", "", ""},
		// only the harness writes into user turns
		{"assistant", "[Request interrupted by user]", "", ""},
	}
	for _, c := range cases {
		v := textView(c.role, c.text)
		if c.harness == "" {
			if v.Kind == "reminder" || v.Harness != "" {
				t.Errorf("%q taken for harness text: %+v", c.text, v)
			}
			continue
		}
		if v.Kind != "reminder" || v.Harness != c.harness || v.Title != c.title || !v.Collapsed || v.Text != c.text {
			t.Errorf("%q: kind %q harness %q title %q collapsed %v", c.text, v.Kind, v.Harness, v.Title, v.Collapsed)
		}
	}
}

func TestChangeSnippet(t *testing.T) {
	before, old, now, after := changeSnippet("Pfad /srv/alt-name/x bleibt", "Pfad /srv/neu-name/x bleibt", 5, 300)
	if old != "alt-name" || now != "neu-name" || before != "…/srv/" || after != "/x bl…" {
		t.Fatalf("%q %q %q %q", before, old, now, after)
	}
}

func TestThinkingEstimateInView(t *testing.T) {
	a := &answer.Answer{}
	a.Feed(`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`)
	a.Feed(`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"","estimated_tokens":50}}`)
	v := answerViews("r", a, true, true, nil)
	if len(v) != 1 || v[0].Kind != "thinking" || v[0].Tokens != 50 || !v[0].Live || v[0].Text != "" {
		t.Fatalf("running %+v", v)
	}
}
