package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/labels"
	"github.com/ToS0/cpa-wiretap/internal/source"
	"github.com/ToS0/cpa-wiretap/internal/store"
	"github.com/ToS0/cpa-wiretap/internal/wire"
)

var static = fstest.MapFS{
	"index.html":      {Data: []byte("<!doctype html><title>t</title>")},
	"app.js":          {Data: []byte("'use strict';")},
	"vendor/x.min.js": {Data: []byte("x")},
	"i18n/en.json":    {Data: []byte(`{"_meta": {"name": "English"}}`)},
	"i18n/de.json":    {Data: []byte(`{"_meta": {"name": "Deutsch"}, "a.b": "c"}`)},
	"i18n/xx.json":    {Data: []byte(`{"a.b": "no name, not offered"}`)},
}

// lab is a directory laid out like the stack, with a wire log the test
// writes event by event.
type lab struct {
	t    *testing.T
	dir  string
	wire string
}

func newLab(t *testing.T) *lab {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"logs", "wiretap"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("observability:\n  logs:\n    request-log: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &lab{t: t, dir: dir, wire: filepath.Join(dir, "wiretap", "wire.jsonl")}
}

func (l *lab) write(evs ...wire.Event) {
	l.t.Helper()
	f, err := os.OpenFile(l.wire, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		l.t.Fatal(err)
	}
	defer f.Close()
	for _, ev := range evs {
		ev.V = wire.Version
		raw, err := json.Marshal(ev)
		if err != nil {
			l.t.Fatal(err)
		}
		if _, err := f.Write(append(raw, '\n')); err != nil {
			l.t.Fatal(err)
		}
	}
}

func (l *lab) source() *source.Local {
	l.t.Helper()
	src, err := source.NewLocal(l.dir, "wiretap/wire.jsonl")
	if err != nil {
		l.t.Fatal(err)
	}
	return src
}

func request(id string, ts time.Time, texts ...string) []wire.Event {
	var evs []wire.Event
	for _, text := range texts {
		evs = append(evs, wire.Event{TS: ts, Ev: wire.KindText, D: wire.Digest(text), Text: text})
	}
	return append(evs, wire.Event{TS: ts, Ev: wire.KindRequest, Req: id, Session: "session-1", Trace: "trace-" + id,
		Model: "claude-x", To: "claude", Stream: true, Pos: wire.Digests(texts)})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newServer(t *testing.T, app *App, hub *Hub) (*Server, string) {
	t.Helper()
	book, err := labels.Open(filepath.Join(t.TempDir(), "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(app, hub, static, book)
	if err != nil {
		t.Fatal(err)
	}
	ln, url, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = s.Serve(ctx, ln) }()
	return s, url
}

func TestGuard(t *testing.T) {
	hub := NewHub()
	app := NewApp(context.Background(), newLab(t).source(), hub, nil)
	s, _ := newServer(t, app, hub)
	host := "127.0.0.1:" + s.port
	do := func(method, target string, mutate func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(`{"on":false}`))
		r.Host = host
		if mutate != nil {
			mutate(r)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	withCookie := func(r *http.Request) { r.AddCookie(&http.Cookie{Name: s.cookie, Value: s.token}) }

	if w := do("GET", "/", func(r *http.Request) { r.Host = "evil.example:" + s.port }); w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("foreign host: %d", w.Code)
	}
	if w := do("GET", "/?t=falsch", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", w.Code)
	}
	w := do("GET", "/?t="+s.token, nil)
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Set-Cookie"), "HttpOnly") || !strings.Contains(w.Header().Get("Set-Cookie"), "SameSite=Strict") {
		t.Fatalf("token login: %d %q", w.Code, w.Header().Get("Set-Cookie"))
	}
	if w := do("GET", "/api/status", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("no cookie: %d", w.Code)
	}
	w = do("GET", "/api/status", withCookie)
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status: %d %v", w.Code, w.Header())
	}
	if w := do("GET", "/static/vendor/", withCookie); w.Code != http.StatusNotFound {
		t.Fatalf("directory listing: %d", w.Code)
	}
	if w := do("GET", "/static/vendor/x.min.js", withCookie); w.Code != http.StatusOK {
		t.Fatalf("static file: %d", w.Code)
	}
	if w := do("POST", "/api/switch", func(r *http.Request) { withCookie(r); r.Header.Set("Content-Type", "application/json") }); w.Code != http.StatusForbidden {
		t.Fatalf("post without origin: %d", w.Code)
	}
	if w := do("POST", "/api/switch", func(r *http.Request) {
		withCookie(r)
		r.Header.Set("Origin", "http://"+host)
		r.Header.Set("Content-Type", "text/plain")
	}); w.Code != http.StatusForbidden {
		t.Fatalf("post as text/plain: %d", w.Code)
	}
	if _, _, err := s.Listen("0.0.0.0:0"); err == nil {
		t.Fatal("listening on all interfaces accepted")
	}
}

func TestHubFlushesBeforeDelta(t *testing.T) {
	hub := NewHub()
	ch := hub.Subscribe()
	hub.Publish([]store.Update{{Kind: "turn", Req: "a"}, {Kind: "sessions"}, {Kind: "turn", Req: "a"}})
	hub.Publish([]store.Update{{Kind: "delta", Req: "a", From: 0, To: 1}})
	var kinds []string
	for len(kinds) < 3 {
		select {
		case msg := <-ch:
			var u store.Update
			_ = json.Unmarshal(msg, &u)
			kinds = append(kinds, u.Kind)
		case <-time.After(time.Second):
			t.Fatalf("got only %v", kinds)
		}
	}
	if strings.Join(kinds, ",") != "turn,sessions,delta" {
		t.Fatalf("order %v", kinds)
	}
	select {
	case msg := <-ch:
		t.Fatalf("extra message %s", msg)
	case <-time.After(2 * coalesce):
	}
}

// TestReplayIsQuiet: the events a connection finds in the file reach the
// store without one notification each, which would overrun a tab's buffer;
// one reset follows, and new events go out as before.
func TestReplayIsQuiet(t *testing.T) {
	l := newLab(t)
	ts := time.Date(2026, 12, 5, 20, 33, 0, 0, time.UTC)
	l.write(request("r1", ts, "Hallo")...)
	l.write(wire.Event{TS: ts, Ev: wire.KindChunk, Req: "r1", I: wire.Index(0),
		Data: `data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":"x"}}`})
	for i := 1; i < 2*clientBuffer; i++ {
		l.write(wire.Event{TS: ts, Ev: wire.KindChunk, Req: "r1", I: wire.Index(i),
			Data: `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"x"}}`})
	}
	hub := NewHub()
	ch := hub.Subscribe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app := NewApp(ctx, l.source(), hub, nil)
	go app.Run(ctx)

	var kinds []string
	next := func() string {
		select {
		case msg, ok := <-ch:
			if !ok {
				t.Fatalf("tab dropped after %v", kinds)
			}
			var u store.Update
			_ = json.Unmarshal(msg, &u)
			kinds = append(kinds, u.Kind)
			return u.Kind
		case <-time.After(5 * time.Second):
			t.Fatalf("got only %v", kinds)
			return ""
		}
	}
	for next() != "reset" {
		if k := kinds[len(kinds)-1]; k == "delta" || k == "turn" {
			t.Fatalf("%s during the replay", k)
		}
	}
	l.write(wire.Event{TS: ts, Ev: wire.KindChunk, Req: "r1", I: wire.Index(2 * clientBuffer),
		Data: `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"y"}}`})
	for next() != "delta" {
	}
}

func TestEndToEnd(t *testing.T) {
	l := newLab(t)
	ts := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	l.write(wire.Event{TS: ts, Ev: wire.KindStart, Plugin: "0.1.0", Run: "lauf"})
	l.write(request("r1", ts, `[{"name":"Bash"}]`, `"Working directory: /home/user/project"`, `{"role":"user","content":"Hallo"}`)...)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hub := NewHub()
	app := NewApp(ctx, l.source(), hub, nil)
	go app.Run(ctx)
	_, url := newServer(t, app, hub)

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	res, err := client.Get(url)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("login: %v %v", err, res)
	}
	res.Body.Close()
	base := strings.SplitN(url, "/?", 2)[0]

	events, err := client.Get(base + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer events.Body.Close()
	lines := make(chan string, 256)
	go func() {
		sc := bufio.NewScanner(events.Body)
		for sc.Scan() {
			if data, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				lines <- data
			}
		}
	}()
	expect := func(kind string) store.Update {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case data := <-lines:
				var u store.Update
				_ = json.Unmarshal([]byte(data), &u)
				if u.Kind == kind {
					return u
				}
			case <-deadline:
				t.Fatalf("no %s event", kind)
			}
		}
	}
	expect("hello")

	waitFor(t, "first session", func() bool { return len(app.Store().Sessions()) == 1 })
	var sessions []store.SessionView
	res, err = client.Get(base + "/api/sessions")
	if err != nil {
		t.Fatal(err)
	}
	_ = json.NewDecoder(res.Body).Decode(&sessions)
	res.Body.Close()
	if len(sessions) != 1 || sessions[0].Project != "project" || sessions[0].Threads[0].Kind != "main" {
		t.Fatalf("sessions %+v", sessions)
	}

	l.write(wire.Event{TS: ts, Ev: wire.KindChunk, Req: "r1", I: wire.Index(0),
		Data: `data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":"Ser"}}`})
	if u := expect("delta"); u.Req != "r1" || u.From != 0 || u.To != 1 || len(u.Changes) != 1 || u.Changes[0].Append != "Ser" {
		t.Fatalf("delta %+v", u)
	}
	l.write(wire.Event{TS: ts, Ev: wire.KindDone, Req: "r1", Outcome: "succeeded", Status: 200})
	expect("turn")

	waitFor(t, "file counts", func() bool { return app.Status().WireLog.Files == 1 })
	if st := app.Status(); st.Plugin != "0.1.0" || !st.Wire.Up {
		t.Fatalf("status %+v", st)
	}
	req, _ := http.NewRequest("POST", base+"/api/purge", strings.NewReader(`{"logs":true,"wire":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", base)
	res, err = client.Do(req)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("purge: %v %v", err, res)
	}
	res.Body.Close()
	expect("reset")
	if _, err := os.Stat(l.wire); !os.IsNotExist(err) {
		t.Fatalf("wire log still there: %v", err)
	}
	if n := len(app.Store().Sessions()); n != 0 {
		t.Fatalf("%d sessions after purge", n)
	}
	l.write(request("r2", ts.Add(time.Minute), `null`, `"Titel"`, `{"role":"user","content":"neu"}`)...)
	waitFor(t, "session after purge", func() bool { return len(app.Store().Sessions()) == 1 })
}

func TestLanguage(t *testing.T) {
	hub := NewHub()
	app := NewApp(context.Background(), newLab(t).source(), hub, nil)
	s, url := newServer(t, app, hub)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	res, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	base := strings.SplitN(url, "/?", 2)[0]

	type answer struct {
		Available []locale `json:"available"`
		Chosen    string   `json:"chosen"`
	}
	get := func() answer {
		t.Helper()
		res, err := client.Get(base + "/api/locales")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var a answer
		if err := json.NewDecoder(res.Body).Decode(&a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	post := func(body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest("POST", base+"/api/language", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}

	a := get()
	want := []locale{{Tag: "de", Name: "Deutsch"}, {Tag: "en", Name: "English"}}
	if len(a.Available) != 2 || a.Available[0] != want[0] || a.Available[1] != want[1] || a.Chosen != "" {
		t.Fatalf("locales %+v", a)
	}
	if code, _ := post(`{"language":"de"}`); code != http.StatusOK {
		t.Fatalf("choose de: %d", code)
	}
	if got := get().Chosen; got != "de" || s.labels.Language() != "de" {
		t.Fatalf("chosen %q, saved %q", got, s.labels.Language())
	}
	code, body := post(`{"language":"xx"}`)
	args, _ := body["args"].(map[string]any)
	if code != http.StatusBadRequest || body["key"] != "error.language_unknown" || args["available"] != "de, en" {
		t.Fatalf("language without a name: %d %v", code, body)
	}
	if !strings.HasPrefix(body["error"].(string), "No language file for xx") {
		t.Fatalf("English fallback %q", body["error"])
	}
	if err := s.OverrideLanguage("en"); err != nil {
		t.Fatal(err)
	}
	if got := get().Chosen; got != "en" {
		t.Fatalf("override: chosen %q", got)
	}
	if err := s.OverrideLanguage("fr"); err == nil {
		t.Fatal("override with a language that has no file accepted")
	}
	if code, _ := post(`{"language":""}`); code != http.StatusOK {
		t.Fatalf("back to the browser's language: %d", code)
	}
	if got := get().Chosen; got != "" || s.labels.Language() != "" {
		t.Fatalf("after choosing in the tab the override should end: chosen %q, saved %q", got, s.labels.Language())
	}
}

func TestColumns(t *testing.T) {
	hub := NewHub()
	app := NewApp(context.Background(), newLab(t).source(), hub, nil)
	s, url := newServer(t, app, hub)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	res, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	base := strings.SplitN(url, "/?", 2)[0]

	get := func() labels.Columns {
		t.Helper()
		res, err := client.Get(base + "/api/columns")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var c labels.Columns
		if err := json.NewDecoder(res.Body).Decode(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	post := func(body string) (int, labels.Columns) {
		t.Helper()
		req, _ := http.NewRequest("POST", base+"/api/columns", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var c labels.Columns
		_ = json.NewDecoder(res.Body).Decode(&c)
		return res.StatusCode, c
	}

	if got := get(); got != (labels.Columns{}) {
		t.Fatalf("columns of a new state file: %+v", got)
	}
	if code, kept := post(`{"sessions":310,"tree":-1}`); code != http.StatusOK || kept != (labels.Columns{Sessions: 310}) {
		t.Fatalf("save: %d %+v", code, kept)
	}
	if got := get(); got != (labels.Columns{Sessions: 310}) || s.labels.Columns() != got {
		t.Fatalf("answered %+v, saved %+v", got, s.labels.Columns())
	}
	if code, _ := post(`{"sessions":200,"width":5}`); code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d", code)
	}
	if got := s.labels.Columns(); got != (labels.Columns{Sessions: 310}) {
		t.Fatalf("refused request changed the columns: %+v", got)
	}
}

func TestSessionLabels(t *testing.T) {
	l := newLab(t)
	ts := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	l.write(request("r1", ts, `[{"name":"Bash"}]`, `"System"`, `{"role":"user","content":"Hallo Welt"}`)...)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hub := NewHub()
	app := NewApp(ctx, l.source(), hub, nil)
	go app.Run(ctx)
	s, url := newServer(t, app, hub)
	waitFor(t, "session", func() bool { return len(app.Store().Sessions()) == 1 })

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	res, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	base := strings.SplitN(url, "/?", 2)[0]
	post := func(body string) int {
		t.Helper()
		req, _ := http.NewRequest("POST", base+"/api/session", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	list := func() sessionItem {
		t.Helper()
		var items []sessionItem
		res, err := client.Get(base + "/api/sessions")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if err := json.NewDecoder(res.Body).Decode(&items); err != nil || len(items) != 1 {
			t.Fatalf("sessions %v %+v", err, items)
		}
		return items[0]
	}
	hits := func(session string) int {
		t.Helper()
		var hs []store.Hit
		res, err := client.Get(base + "/api/search?q=welt&session=" + session)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		_ = json.NewDecoder(res.Body).Decode(&hs)
		return len(hs)
	}

	if code := post(`{"id":"unbekannt","name":"x"}`); code != http.StatusNotFound {
		t.Fatalf("unknown session: %d", code)
	}
	if code := post(`{"id":"session-1","name":"  Umbau  "}`); code != http.StatusOK {
		t.Fatalf("rename: %d", code)
	}
	if it := list(); it.Name != "Umbau" || it.Hidden {
		t.Fatalf("after rename %+v", it)
	}
	if hits("") != 1 {
		t.Fatal("no hit before hiding")
	}
	if code := post(`{"id":"session-1","hidden":true}`); code != http.StatusOK {
		t.Fatalf("hide: %d", code)
	}
	if it := list(); it.Name != "Umbau" || !it.Hidden {
		t.Fatalf("after hide %+v", it)
	}
	if hits("") != 0 || hits("session-1") != 1 {
		t.Fatal("hidden session in the search for all sessions, or missing when chosen")
	}
	if got := s.labels.Get("session-1"); !got.Hidden.Equal(ts) {
		t.Fatalf("hidden at %v, want the newest request %v", got.Hidden, ts)
	}

	l.write(request("r2", ts.Add(time.Minute), `[{"name":"Bash"}]`, `"System"`, `{"role":"user","content":"weiter"}`)...)
	waitFor(t, "second request", func() bool { last, _ := app.Store().SessionLast("session-1"); return last.After(ts) })
	if it := list(); it.Hidden {
		t.Fatal("session still hidden after a newer request")
	}

	if code := post(`{"id":"session-1","name":"","hidden":false}`); code != http.StatusOK {
		t.Fatalf("reset: %d", code)
	}
	if it := list(); it.Name != "" || it.Hidden {
		t.Fatalf("after reset %+v", it)
	}
	if len(s.labels.All()) != 0 {
		t.Fatalf("labels left: %v", s.labels.All())
	}
}
