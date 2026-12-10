package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/audit"
	"github.com/ToS0/cpa-wiretap/internal/labels"
	"github.com/ToS0/cpa-wiretap/internal/store"
	"github.com/ToS0/cpa-wiretap/internal/words"
)

func TestReplacements(t *testing.T) {
	l := newLab(t)
	ts := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	l.write(request("r1", ts, `[{"name":"Bash"}]`, `"System"`, `{"role":"user","content":"Starte den Dienst auf h-testatlas neu."}`)...)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hub := NewHub()
	app := NewApp(ctx, l.source(), hub, nil)
	go app.Run(ctx)
	waitFor(t, "session", func() bool { return len(app.Store().Sessions()) == 1 })

	dic := filepath.Join(t.TempDir(), "en_US.dic")
	if err := os.WriteFile(dic, []byte("1\nAtlas/M\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	book, err := labels.Open(filepath.Join(t.TempDir(), "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(app, hub, static, book)
	if err != nil {
		t.Fatal(err)
	}
	s.SetWords(words.New(dic))
	ln, url, err := s.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(ctx, ln) }()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	res, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	base := strings.SplitN(url, "/?", 2)[0]
	get := func(path string, v any) (int, string) {
		t.Helper()
		res, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if v != nil && res.StatusCode == http.StatusOK {
			if err := json.Unmarshal(raw, v); err != nil {
				t.Fatalf("%s: %v", path, err)
			}
		}
		return res.StatusCode, string(raw)
	}

	var off audit.Overview
	if code, _ := get("/api/replacements", &off); code != http.StatusOK || off.On || off.Rows == nil {
		t.Fatalf("without audit log: %d %+v", code, off)
	}

	// the book alone, as runAudit fills it; nothing touches config.yaml
	app.EnableAudit()
	for _, line := range []string{
		"2026-12-06T10:00:00Z\trequest\tr1\tformat=claude\tsession=metadata\tbody=1\tout=1\tdistinct=2\ttable=3\tkept=0",
		"2026-12-06T10:00:00Z\tmap\tr1\thost\tatlas\th-testatlas",
		"2026-12-06T10:00:00Z\tmap\tr1\tsecret\tsk-test-geheim\tPF_testkey",
	} {
		if err := app.Audit().Add(line); err != nil {
			t.Fatal(err)
		}
	}
	var ov audit.Overview
	code, raw := get("/api/replacements", &ov)
	if code != http.StatusOK || !ov.On || len(ov.Rows) != 2 || ov.Missing != 1 || ov.Counted != 1 {
		t.Fatalf("overview %d %+v", code, ov)
	}
	if r := ov.Rows[0]; r.Original != "atlas" || !r.Word || len(r.Sessions) != 1 || r.Sessions[0] != "session-1" {
		t.Fatalf("atlas %+v", r)
	}
	if r := ov.Rows[1]; r.Original != "" || r.Secret != len("sk-test-geheim") {
		t.Fatalf("secret %+v", r)
	}
	if strings.Contains(raw, "geheim") {
		t.Fatalf("the secret reached the tab: %s", raw)
	}
	if len(ov.Words) != 1 || ov.Words[0] != "en_US" {
		t.Fatalf("words %v", ov.Words)
	}
	var other audit.Overview
	if get("/api/replacements?session=andere", &other); len(other.Rows) != 0 {
		t.Fatalf("other session %+v", other.Rows)
	}

	var hits []store.Hit
	if code, _ := get("/api/replacements/places?p=h-testatlas&p=h-testatlas", &hits); code != http.StatusOK || len(hits) != 1 ||
		hits[0].Req != "r1" || !strings.Contains(hits[0].Snippet, "h-testatlas") {
		t.Fatalf("places %d %+v", code, hits)
	}
	if code, _ := get("/api/replacements/places", nil); code != http.StatusBadRequest {
		t.Fatalf("places without p: %d", code)
	}

	download := func(path string) (exportFile, string, string) {
		t.Helper()
		res, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", path, res.StatusCode, raw)
		}
		var f exportFile
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return f, res.Header.Get("Content-Disposition"), string(raw)
	}
	f, disp, raw := download("/api/replacements/export")
	if !strings.HasPrefix(disp, `attachment; filename="replacements-all-`) || strings.Contains(disp, "originals") {
		t.Fatalf("disposition %q", disp)
	}
	if f.Format != exportFormat || f.Originals || f.PlacesEach != exportPlaces || len(f.Rows) != 2 || f.Sessions != nil ||
		!f.Audit.On || f.Audit.Missing != 1 || len(f.Notes) == 0 {
		t.Fatalf("export %+v", f)
	}
	if strings.Contains(raw, `"original"`) || strings.Contains(raw, "sk-test-geheim") {
		t.Fatalf("export without originals carries them: %s", raw)
	}
	if p := f.Rows[0].Places; len(p) != 1 || p[0].Req != "r1" || p[0].Session != "session-1" || !strings.Contains(p[0].Snippet, "h-testatlas") {
		t.Fatalf("export places %+v", p)
	}
	if r := f.Rows[1]; r.Secret != len("sk-test-geheim") || r.Places == nil {
		t.Fatalf("export secret %+v", r)
	}

	if _, err := book.Update("session-1", func(l *labels.Label) { l.Name = "labor" }); err != nil {
		t.Fatal(err)
	}
	f, disp, raw = download("/api/replacements/export?session=session-1&originals=1&words=1&places=0")
	if !strings.HasPrefix(disp, `attachment; filename="replacements-session--`) || !strings.HasSuffix(disp, `-originals.json"`) {
		t.Fatalf("disposition %q", disp)
	}
	if !f.Originals || !f.WordsOnly || f.Session != "session-1" || len(f.Rows) != 1 || f.Rows[0].Original != "atlas" ||
		f.Rows[0].Places == nil || len(f.Rows[0].Places) != 0 || f.Sessions["session-1"] != "labor" {
		t.Fatalf("export with originals %+v", f)
	}
	if strings.Contains(raw, "sk-test-geheim") {
		t.Fatalf("the secret reached the file: %s", raw)
	}
	if code, _ := get("/api/replacements/export?places=101", nil); code != http.StatusBadRequest {
		t.Fatalf("export with too many places: %d", code)
	}
}
