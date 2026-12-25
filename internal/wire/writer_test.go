package wire

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newWriter(t *testing.T, opt Options) (*Writer, string, *clock) {
	t.Helper()
	dir := t.TempDir()
	c := &clock{t: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)}
	opt.Path = filepath.Join(dir, "wiretap", "wire.jsonl")
	opt.Now = c.now
	if opt.MaxSize == 0 {
		opt.MaxSize = 1 << 20
	}
	if opt.MaxFiles == 0 {
		opt.MaxFiles = 5
	}
	opt.Start = func() Event { return Event{TS: c.t, Ev: KindStart, Run: "lauf", Plugin: "test"} }
	w, err := Open(opt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w, opt.Path, c
}

func readEvents(t *testing.T, path string) []Event {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Event
	d := NewDecoder(f)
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

func kinds(evs []Event) string {
	var k []string
	for _, e := range evs {
		k = append(k, e.Ev)
	}
	return strings.Join(k, " ")
}

func request(w *Writer, c *clock, req string, texts ...string) error {
	ev := &Event{TS: c.t, Ev: KindRequest, Req: req, Pos: Digests(texts)}
	return w.WriteRequest(ev, texts, Digests(texts))
}

// resolvable checks that every request of a file finds all its texts in
// the same file, before the request.
func resolvable(t *testing.T, evs []Event) {
	t.Helper()
	book := Book{}
	for _, ev := range evs {
		book.Add(&ev)
		if ev.Ev == KindRequest {
			if _, ok := book.Resolve(ev.Pos); !ok {
				t.Fatalf("request %s not resolvable", ev.Req)
			}
		}
	}
}

func TestTextsOncePerFile(t *testing.T) {
	w, path, c := newWriter(t, Options{})
	if err := request(w, c, "r1", "werkzeuge", "system", "eins"); err != nil {
		t.Fatal(err)
	}
	if err := request(w, c, "r2", "werkzeuge", "system", "eins", "zwei", "eins"); err != nil {
		t.Fatal(err)
	}
	evs := readEvents(t, path)
	if got := kinds(evs); got != "start text text text request text request" {
		t.Fatalf("kinds %q", got)
	}
	if evs[5].Text != "zwei" {
		t.Fatalf("new text %q", evs[5].Text)
	}
	resolvable(t, evs)
	info, _ := os.Stat(path)
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
}

func TestRotationBySizeRewritesTexts(t *testing.T) {
	w, path, c := newWriter(t, Options{MaxSize: 400})
	long := strings.Repeat("x", 150)
	for i := 0; i < 4; i++ {
		c.t = c.t.Add(time.Second)
		if err := request(w, c, fmt.Sprint("r", i), long, fmt.Sprint("nachricht ", i)); err != nil {
			t.Fatal(err)
		}
	}
	rotated, err := Rotated(path)
	if err != nil || len(rotated) == 0 {
		t.Fatalf("rotated %v %v", rotated, err)
	}
	for _, f := range append(rotated, path) {
		evs := readEvents(t, f)
		if evs[0].Ev != KindStart {
			t.Fatalf("%s starts with %s", f, evs[0].Ev)
		}
		resolvable(t, evs)
	}
}

func TestRotationByAge(t *testing.T) {
	w, path, c := newWriter(t, Options{})
	request(w, c, "r1", "a")
	c.t = c.t.Add(25 * time.Hour)
	request(w, c, "r2", "a")
	rotated, _ := Rotated(path)
	if len(rotated) != 1 {
		t.Fatalf("rotated %v", rotated)
	}
	if got := kinds(readEvents(t, path)); got != "start text request" {
		t.Fatalf("kinds %q", got)
	}
}

func TestReopenAfterDelete(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not delete a file somebody holds open")
	}
	w, path, c := newWriter(t, Options{})
	request(w, c, "r1", "a", "b")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	request(w, c, "r2", "a", "b", "c")
	evs := readEvents(t, path)
	if got := kinds(evs); got != "start text text text request" {
		t.Fatalf("kinds %q", got)
	}
	resolvable(t, evs)
}

func TestReopenAfterTruncate(t *testing.T) {
	w, path, c := newWriter(t, Options{})
	request(w, c, "r1", "a", "b")
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	request(w, c, "r2", "a", "b")
	evs := readEvents(t, path)
	if got := kinds(evs); got != "start text text request" {
		t.Fatalf("kinds %q", got)
	}
}

func TestPrune(t *testing.T) {
	w, path, c := newWriter(t, Options{MaxSize: 120, MaxFiles: 3, MaxAge: 48 * time.Hour})
	for i := 0; i < 8; i++ {
		c.t = c.t.Add(time.Minute)
		request(w, c, fmt.Sprint("r", i), fmt.Sprint("text ", i))
	}
	rotated, _ := Rotated(path)
	if len(rotated) != 2 {
		t.Fatalf("want 2 rotated files besides the current one, got %v", rotated)
	}
	old := time.Now().Add(-72 * time.Hour)
	for _, f := range rotated {
		os.Chtimes(f, old, old)
	}
	c.t = time.Now()
	w.prune()
	if rotated, _ = Rotated(path); len(rotated) != 0 {
		t.Fatalf("aged files survive: %v", rotated)
	}
}

func TestOtherEventsRoundTrip(t *testing.T) {
	w, path, c := newWriter(t, Options{})
	started := c.t.Add(-time.Second)
	events := []Event{
		{TS: c.t, Ev: KindClient, Req: "r1", Session: "s", Trace: "t", Run: "lauf", Pos: []string{"aa", "bb"}},
		{TS: c.t, Ev: KindChunk, Req: "r1", I: Index(0), Data: "event: ping\ndata: {\"type\":\"ping\"}\n\n"},
		{TS: c.t, Ev: KindResponse, Req: "r2", Status: 200, Body: `{"input_tokens":3}`},
		{TS: c.t, Ev: KindDone, Req: "r1", Trace: "t", Outcome: "canceled", Started: &started},
		{TS: c.t, Ev: KindDropped, Count: 3, Reqs: []string{"r3"}},
	}
	for i := range events {
		if err := w.Write(&events[i]); err != nil {
			t.Fatal(err)
		}
	}
	got := readEvents(t, path)[1:]
	for i := range events {
		events[i].V = Version
	}
	if !reflect.DeepEqual(got, events) {
		t.Fatalf("got  %+v\nwant %+v", got, events)
	}
	if *got[1].I != 0 {
		t.Fatal("chunk index 0 lost")
	}
}
