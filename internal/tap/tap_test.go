package tap

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/hostapi"
	"github.com/ToS0/cpa-wiretap/internal/wire"
)

// The plain-text word the client sends and the stand-in for its pseudonym.
// The stand-in is assembled at run time so that no file of this repository
// carries a token in pseudonym form.
var (
	plainWord  = "geheimrechner7"
	pseudoWord = "h-" + strings.Repeat("0a", 6)
)

func body(t *testing.T, word string, turns ...string) []byte {
	t.Helper()
	var msgs []map[string]any
	for i, turn := range turns {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		content := []map[string]any{{"type": "text", "text": strings.ReplaceAll(turn, "WORT", word)}}
		if i == len(turns)-1 {
			content[0]["cache_control"] = map[string]any{"type": "ephemeral"}
		}
		msgs = append(msgs, map[string]any{"role": role, "content": content})
	}
	raw, err := json.Marshal(map[string]any{
		"model":    "claude-x",
		"system":   []map[string]any{{"type": "text", "text": "Du bist ein Werkzeug.", "cache_control": map[string]any{"type": "ephemeral"}}},
		"tools":    []map[string]any{{"name": "Bash"}},
		"messages": msgs,
		"metadata": map[string]any{"user_id": "user_ab_account_cd_session_1234abcd-0000"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func payload(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func intercept(req, src string, b []byte, headers http.Header) hostapi.RequestInterceptRequest {
	return hostapi.RequestInterceptRequest{RequestID: req, TraceID: "trace-" + req, SourceFormat: src, ToFormat: "claude",
		Model: "claude-x", Stream: true, Headers: headers, Body: b, HostCallbackID: "cb"}
}

func chunk(req string, i int, data string) hostapi.StreamChunkInterceptRequest {
	return hostapi.StreamChunkInterceptRequest{RequestID: req, SourceFormat: "claude", Model: "claude-x", ChunkIndex: i, Body: []byte(data)}
}

func newTap(t *testing.T, mutate func(*Config)) (*Tap, string) {
	t.Helper()
	cfg := Defaults()
	cfg.Priority = 200
	cfg.File = filepath.Join(t.TempDir(), "wiretap", "wire.jsonl")
	if mutate != nil {
		mutate(&cfg)
	}
	tp := New("test", nil)
	tp.Configure(cfg)
	t.Cleanup(func() { tp.Close(time.Second) })
	return tp, cfg.File
}

func events(t *testing.T, path string) []wire.Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []wire.Event
	d := wire.NewDecoder(f)
	for {
		ev, err := d.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
}

func kinds(evs []wire.Event) string {
	var k []string
	for _, e := range evs {
		k = append(k, e.Ev)
	}
	return strings.Join(k, " ")
}

func TestRequestCycle(t *testing.T) {
	tp, path := newTap(t, nil)
	headers := http.Header{SessionHeader: {"sitzung-1"}, AgentHeader: {"agent-1"}, "Authorization": {"Bearer geheim"}}
	clientBody := body(t, plainWord, "Wo liegt WORT?")
	wireBody := body(t, pseudoWord, "Wo liegt WORT?")

	tp.Accept(hostapi.MethodRequestInterceptBefore, payload(t, intercept("r1", "claude", clientBody, headers)))
	tp.Accept(hostapi.MethodRequestInterceptAfter, payload(t, intercept("r1", "claude", wireBody, headers)))
	tp.Accept(hostapi.MethodResponseInterceptStreamChunk, payload(t, chunk("r1", -1, "")))
	tp.Accept(hostapi.MethodResponseInterceptStreamChunk, payload(t, chunk("r1", 0, "event: message_start\ndata: {}\n\n")))
	tp.Accept(hostapi.MethodResponseInterceptStreamChunk, payload(t, chunk("r1", 1, "event: content_block_delta\ndata: {\"delta\":{\"text\":\""+pseudoWord+"\"}}\n\n")))
	started := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	tp.Accept(hostapi.MethodRequestComplete, payload(t, hostapi.RequestCompletion{RequestID: "r1", TraceID: "trace-r1", SourceFormat: "claude",
		Outcome: "succeeded", StatusCode: 200, StartedAt: started, CompletedAt: started.Add(2 * time.Second)}))
	tp.Flush()

	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), plainWord) {
		t.Fatal("the client's plain text reached the file")
	}
	if strings.Contains(string(raw), "geheim\"") || strings.Contains(string(raw), "Authorization") {
		t.Fatal("headers reached the file")
	}
	evs := events(t, path)
	if got := kinds(evs); got != "start client text text text request chunk chunk done" {
		t.Fatalf("kinds %q", got)
	}
	start, client, request, done := evs[0], evs[1], evs[5], evs[8]
	if start.Run == "" || start.Run != client.Run || start.Thinking != ThinkingText {
		t.Fatalf("start %+v client run %q", start, client.Run)
	}
	if client.Session != "sitzung-1" || client.Agent != "agent-1" || client.Trace != "trace-r1" || len(client.Pos) != 3 || client.Text != "" {
		t.Fatalf("client %+v", client)
	}
	if request.Session != "sitzung-1" || request.To != "claude" || !request.Stream || len(request.Pos) != 3 {
		t.Fatalf("request %+v", request)
	}
	if strings.Join(intsToStrings(request.CC), ",") != "1,2" {
		t.Fatalf("marks %v", request.CC)
	}
	for i := range client.Pos {
		if client.Pos[i] == request.Pos[i] {
			t.Fatalf("position %d: keyed and plain digest coincide", i)
		}
	}
	book := wire.Book{}
	for i := range evs {
		book.Add(&evs[i])
	}
	texts, ok := book.Resolve(request.Pos)
	if !ok || !strings.Contains(texts[2], pseudoWord) {
		t.Fatalf("texts %q ok %v", texts, ok)
	}
	if *evs[6].I != 0 || !strings.Contains(evs[7].Data, pseudoWord) {
		t.Fatalf("chunks %+v %+v", evs[6], evs[7])
	}
	if done.Outcome != "succeeded" || done.Status != 200 || !done.TS.Equal(started.Add(2*time.Second)) || !done.Started.Equal(started) {
		t.Fatalf("done %+v", done)
	}

	// The next round names the same positions and two new ones; only the
	// new texts are written, and the client digests of the old ones repeat.
	next := body(t, pseudoWord, "Wo liegt WORT?", "Hier.", "Danke.")
	tp.Accept(hostapi.MethodRequestInterceptBefore, payload(t, intercept("r2", "claude", body(t, plainWord, "Wo liegt WORT?", "Hier.", "Danke."), headers)))
	tp.Accept(hostapi.MethodRequestInterceptAfter, payload(t, intercept("r2", "claude", next, headers)))
	tp.Flush()
	evs = events(t, path)
	if got := kinds(evs[9:]); got != "client text text request" {
		t.Fatalf("second round kinds %q", got)
	}
	if evs[9].Pos[2] != client.Pos[2] {
		t.Fatal("client digest of an unchanged message changed")
	}
}

func intsToStrings(v []int) []string {
	out := make([]string, len(v))
	for i, n := range v {
		out[i] = string(rune('0' + n))
	}
	return out
}

func TestOtherFormatsAreSkipped(t *testing.T) {
	tp, path := newTap(t, nil)
	tp.Accept(hostapi.MethodResponseInterceptAfter, payload(t, hostapi.ResponseInterceptRequest{RequestID: "m", SourceFormat: "openai", Body: []byte(`{"data":[]}`)}))
	tp.Accept(hostapi.MethodResponseInterceptAfter, payload(t, hostapi.ResponseInterceptRequest{RequestID: "c", SourceFormat: "claude", StatusCode: 200, Body: []byte(`{"input_tokens":7}`)}))
	tp.Flush()
	evs := events(t, path)
	if got := kinds(evs); got != "start response" || evs[1].Req != "c" || evs[1].Body != `{"input_tokens":7}` {
		t.Fatalf("got %q %+v", got, evs)
	}
}

func TestThinkingLength(t *testing.T) {
	tp, path := newTap(t, func(c *Config) { c.Thinking = ThinkingLength })
	b, _ := json.Marshal(map[string]any{"messages": []any{
		map[string]any{"role": "user", "content": "Frage"},
		map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "thinking", "thinking": "Längeres Nachdenken", "signature": "c2ln"}}},
	}})
	tp.Accept(hostapi.MethodRequestInterceptAfter, payload(t, intercept("r", "claude", b, http.Header{})))
	tp.Accept(hostapi.MethodResponseInterceptStreamChunk, payload(t, chunk("r", 0, "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"abc\"}}\n\n")))
	tp.Flush()
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "Nachdenken") || strings.Contains(string(raw), `"abc"`) {
		t.Fatal("thinking text written in length mode")
	}
	if !strings.Contains(string(raw), `thinking_chars\":19`) || !strings.Contains(string(raw), `thinking_chars\":3`) {
		t.Fatalf("lengths missing:\n%s", raw)
	}
	if evs := events(t, path); evs[0].Thinking != ThinkingLength {
		t.Fatalf("start %+v", evs[0])
	}
}

func TestDroppedWhenBufferFull(t *testing.T) {
	tp, path := newTap(t, func(c *Config) { c.Buffer = 10 })
	tp.Accept(hostapi.MethodRequestInterceptAfter, payload(t, intercept("voll-1", "claude", body(t, "x", "y"), http.Header{})))
	tp.Accept(hostapi.MethodRequestInterceptAfter, payload(t, intercept("voll-2", "claude", body(t, "x", "y"), http.Header{})))
	deadline := time.Now().Add(2 * time.Second)
	count, reqs := 0, ""
	for time.Now().Before(deadline) {
		count, reqs = 0, ""
		if _, err := os.Stat(path); err == nil {
			for _, ev := range events(t, path) {
				if ev.Ev == wire.KindDropped {
					count += ev.Count
					reqs += strings.Join(ev.Reqs, ",") + ","
				}
			}
		}
		if count == 2 {
			if reqs != "voll-1,voll-2," {
				t.Fatalf("dropped requests %q", reqs)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("dropped count %d, requests %q", count, reqs)
}

func TestPurgeFromOutside(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not delete a file somebody holds open")
	}
	tp, path := newTap(t, nil)
	b := body(t, pseudoWord, "eins")
	tp.Accept(hostapi.MethodRequestInterceptAfter, payload(t, intercept("r1", "claude", b, http.Header{})))
	tp.Flush()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	tp.Accept(hostapi.MethodRequestInterceptAfter, payload(t, intercept("r2", "claude", b, http.Header{})))
	tp.Flush()
	if got := kinds(events(t, path)); got != "start text text text request" {
		t.Fatalf("after purge %q", got)
	}
}

func TestSession(t *testing.T) {
	cases := []struct {
		headers http.Header
		body    string
		want    string
	}{
		{http.Header{SessionHeader: {" kopf "}}, `{"metadata":{"user_id":"user_a_session_ab-12"}}`, "kopf"},
		{http.Header{}, `{"metadata":{"user_id":"user_a_account_b_session_ab-12"}}`, "ab-12"},
		{http.Header{}, `{"metadata":{"user_id":"{\"device_id\":\"x\",\"session_id\":\"cd-34\"}"}}`, "cd-34"},
		{http.Header{}, `{"metadata":{"user_id":{"session_id":"ef-56"}}}`, "ef-56"},
		{http.Header{}, `{"messages":[]}`, ""},
		{http.Header{}, `kein json`, ""},
	}
	for _, c := range cases {
		if got := Session(c.headers, []byte(c.body)); got != c.want {
			t.Errorf("%s: got %q want %q", c.body, got, c.want)
		}
	}
}

func TestParseConfig(t *testing.T) {
	cfg, err := ParseConfig([]byte("enabled: true\npriority: 100\nfile: /x/w.jsonl\nmax_size_mb: 2\nmax_files: 3\nmax_age_days: 1\nthinking: length\nformats:\n    - claude\n    - openai\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Priority != 100 || cfg.Paused() || cfg.File != "/x/w.jsonl" || cfg.MaxSize != 2<<20 || cfg.MaxFiles != 3 || cfg.MaxAge != 24*time.Hour ||
		cfg.Thinking != ThinkingLength || strings.Join(cfg.Formats, ",") != "claude,openai" {
		t.Fatalf("cfg %+v", cfg)
	}
	if d, _ := ParseConfig([]byte("enabled: true\n")); !d.Equal(Defaults()) {
		t.Fatalf("defaults %+v", d)
	}
	for _, bad := range []string{"thinking: alles\n", "max_files: 0\n", "max_size_mb: viel\n", "priority: hoch\n"} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPeekRequestID(t *testing.T) {
	p := payload(t, hostapi.StreamChunkInterceptRequest{RequestID: "abc-123", ChunkIndex: 3})
	if got := peekRequestID(p); got != "abc-123" {
		t.Fatalf("got %q", got)
	}
	if peekRequestID([]byte(`{"x":1}`)) != "" {
		t.Fatal("found an id in nothing")
	}
}

// Without a priority of its own the plugin writes nothing, not even an empty
// file, and it stops and starts again with the configuration.
func TestPausedWithoutPriority(t *testing.T) {
	for _, block := range []string{"enabled: true\n", "enabled: true\npriority: 0\n", "enabled: true\npriority: -1\n"} {
		if cfg, err := ParseConfig([]byte(block)); err != nil || !cfg.Paused() {
			t.Errorf("%q: paused=%v err=%v, want paused", block, cfg.Paused(), err)
		}
	}
	tp, path := newTap(t, func(c *Config) { c.Priority = 0 })
	send := func(req string) {
		tp.Accept(hostapi.MethodRequestInterceptAfter, payload(t, intercept(req, "claude", body(t, "x", "hello"), nil)))
		tp.Flush()
	}
	send("r1")
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("a paused plugin created %s (err=%v)", filepath.Dir(path), err)
	}
	cfg := Defaults()
	cfg.File, cfg.Priority = path, 200
	if !tp.Configure(cfg) {
		t.Fatal("setting the priority changed nothing")
	}
	send("r2")
	cfg.Priority = 0
	tp.Configure(cfg)
	send("r3")
	var got []string
	for _, ev := range events(t, path) {
		if ev.Ev == wire.KindRequest {
			got = append(got, ev.Req)
		}
	}
	if strings.Join(got, " ") != "r2" {
		t.Fatalf("recorded %q, want r2 alone", got)
	}
}

func TestResolveKeepsAConfiguredFile(t *testing.T) {
	cfg := Defaults()
	cfg.Resolve("/plugins/wiretap/wire.jsonl")
	if cfg.File != "/plugins/wiretap/wire.jsonl" {
		t.Fatalf("file %q", cfg.File)
	}
	cfg.Resolve("/other")
	if cfg.File != "/plugins/wiretap/wire.jsonl" {
		t.Fatalf("a configured file was replaced by %q", cfg.File)
	}
}
