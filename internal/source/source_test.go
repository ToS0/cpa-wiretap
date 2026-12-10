package source

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const logName = "v1-messages-2026-12-04T101500-abcdef12.log"

func newLab(t *testing.T) (*Local, string) {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{"logs", "wiretap"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	l, err := NewLocal(dir, "wiretap/wire.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	l.poll = 10 * time.Millisecond
	return l, dir
}

func appendLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatal(err)
	}
}

func TestFollowerAcrossRotationTruncationAndDeletion(t *testing.T) {
	l, dir := newLab(t)
	path := filepath.Join(dir, "wiretap", "wire.jsonl")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rc, err := l.Wire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(rc)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	next := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("timeout waiting for %q", want)
		}
	}

	appendLine(t, path, "eins") // created after the follower started
	next("eins")
	appendLine(t, path, "zwei")
	next("zwei")

	appendLine(t, path, "drei, noch in der alten Datei")
	if err := os.Rename(path, filepath.Join(dir, "wiretap", "wire-20261204T101500.jsonl")); err != nil {
		t.Fatal(err)
	}
	appendLine(t, path, "vier, in der neuen")
	next("drei, noch in der alten Datei")
	next("vier, in der neuen")

	// A truncation shows only as a file shorter than what was read, as for
	// tail -F; the new content must stay below the old offset.
	if err := os.WriteFile(path, []byte("fünf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	next("fünf")

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	appendLine(t, path, "sechs nach dem Purge")
	next("sechs nach dem Purge")

	rc.Close()
	select {
	case _, open := <-lines:
		if open {
			t.Fatal("line after close")
		}
	case <-ctx.Done():
		t.Fatal("reader did not end after close")
	}
}

func TestWireNames(t *testing.T) {
	n, err := NewWireNames("wiretap/wire.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"wire.jsonl": true, "wire-20261204T101500.jsonl": true,
		"wire-2026.jsonl": false, "wire.jsonl.tmp": false, "../wire.jsonl": false, "x-wire.jsonl": false,
	} {
		if n.Valid(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
	if n.Glob() != "wire*.jsonl" || n.Current() != "wire.jsonl" {
		t.Fatalf("glob %q current %q", n.Glob(), n.Current())
	}
	if _, err := NewWireNames("wiretap/wire log.jsonl"); err == nil {
		t.Fatal("space accepted")
	}
}

func TestSwitchInPlace(t *testing.T) {
	l, dir := newLab(t)
	config := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(config, []byte("observability:\n  logs:\n    request-log: true\nport: 8317\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(config)
	sw, err := l.SetSwitch(context.Background(), false)
	if err != nil || sw.Container || sw.Host {
		t.Fatalf("switch %+v %v", sw, err)
	}
	after, _ := os.Stat(config)
	text, _ := os.ReadFile(config)
	if !os.SameFile(before, after) || string(text) != "observability:\n  logs:\n    request-log: false\nport: 8317\n" {
		t.Fatalf("same inode %v, text %q", os.SameFile(before, after), text)
	}
	if _, err := toggle([]byte("request-log: true\nx:\n  request-log: true\n"), false); err == nil {
		t.Fatal("two lines accepted")
	}
}

func TestWatchLogsReportsNewFinishedFiles(t *testing.T) {
	l, dir := newLab(t)
	old := "v1-messages-2026-12-04T090000-00000001.log"
	if err := os.WriteFile(filepath.Join(dir, "logs", old), []byte("alt"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got := make(chan string, 4)
	go func() { _ = l.WatchLogs(ctx, func(name string) { got <- name }) }()
	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(dir, "logs", "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "logs", logName), []byte("neu"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case name := <-got:
		if name != logName {
			t.Fatalf("reported %q", name)
		}
	case <-ctx.Done():
		t.Fatal("new file not reported")
	}
}

func TestLocalPurgeKeepsOtherFiles(t *testing.T) {
	l, dir := newLab(t)
	files := map[string]bool{
		"logs/" + logName: false, "logs/error-" + logName: false, "logs/main.log": true,
		"wiretap/wire.jsonl": false, "wiretap/wire-20261204T101500.jsonl": false, "wiretap/notes.txt": true,
	}
	for name := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st, err := l.Stats(context.Background())
	if err != nil || len(st.Logs) != 2 || len(st.Wire) != 2 {
		t.Fatalf("stats %+v %v", st, err)
	}
	if err := l.Purge(context.Background(), true, true); err != nil {
		t.Fatal(err)
	}
	for name, kept := range files {
		if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != kept {
			t.Errorf("%s: kept %v", name, err == nil)
		}
	}
	if _, err := l.ReadLog(context.Background(), "../config.yaml"); err == nil {
		t.Fatal("path outside logs/ accepted")
	}
}

func TestSSHCommandLines(t *testing.T) {
	if quote(`a'b`) != `'a'\''b'` {
		t.Fatalf("quote %s", quote(`a'b`))
	}
	cfg := SSHConfig{Server: "admin@proxy", Stack: "/srv/stack", Service: "cliproxyapi", ContainerConfig: "/app/config.yaml", WireFile: "wiretap/wire.jsonl"}
	s, err := NewSSH(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.control = ""
	args := s.args("true")
	if i := slices.Index(args, "--"); i < 0 || args[i+1] != "admin@proxy" || args[i+2] != "cd '/srv/stack' && true" {
		t.Fatalf("args %q", args)
	}
	for _, bad := range []SSHConfig{
		{Server: "-oProxyCommand=x", Stack: "/s", Service: "c", ContainerConfig: "/c", WireFile: "w.jsonl"},
		{Server: "a@b", Stack: "relative", Service: "c", ContainerConfig: "/c", WireFile: "w.jsonl"},
		{Server: "a@b", Stack: "/s", Service: "c; rm", ContainerConfig: "/c", WireFile: "w.jsonl"},
		{Server: "a@b", Stack: "/s\nx", Service: "c", ContainerConfig: "/c", WireFile: "w.jsonl"},
	} {
		if _, err := NewSSH(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if _, err := s.ReadLog(context.Background(), "x; rm -rf /"); err == nil || !strings.Contains(err.Error(), "not a request-log") {
		t.Fatalf("bad name: %v", err)
	}
}

// The folder of the wire log on the server belongs to root with mode 0700;
// a glob there stays unexpanded in the remote shell, so Purge must name
// every file.
func TestSSHPurgeCommands(t *testing.T) {
	st := Stats{
		Logs: []File{{Name: logName}, {Name: "error-" + logName}},
		Wire: []File{{Name: "wire.jsonl"}, {Name: "wire-20261204T101500.jsonl"}},
	}
	if got := purgeCommands(st, false, true, "plugins/x/wiretap"); len(got) != 1 ||
		got[0] != "sudo -n rm -f -- 'plugins/x/wiretap/wire.jsonl' 'plugins/x/wiretap/wire-20261204T101500.jsonl'" {
		t.Fatalf("wire %q", got)
	}
	if got := purgeCommands(st, true, false, "wiretap"); len(got) != 1 || got[0] != "sudo -n rm -f -- 'logs/"+logName+"' 'logs/error-"+logName+"'" {
		t.Fatalf("logs %q", got)
	}
	if got := purgeCommands(st, false, false, "wiretap"); got != nil {
		t.Fatalf("nothing chosen %q", got)
	}
	if got := purgeCommands(Stats{}, true, true, "wiretap"); got != nil {
		t.Fatalf("no files %q", got)
	}

	var many Stats
	for i := range 3000 {
		many.Logs = append(many.Logs, File{Name: fmt.Sprintf("v1-messages-2026-12-04T%06d-abcdef12.log", i)})
	}
	cmds := purgeCommands(many, true, true, "wiretap")
	paths := 0
	for _, c := range cmds {
		if len(c) > purgeChunk || !strings.HasPrefix(c, "sudo -n rm -f -- 'logs/") || strings.Contains(c, "*") {
			t.Fatalf("chunk of %d bytes: %.80s", len(c), c)
		}
		paths += strings.Count(c, "'logs/")
	}
	if len(cmds) < 2 || paths != 3000 {
		t.Fatalf("%d commands with %d paths", len(cmds), paths)
	}

	after := Stats{Logs: st.Logs[:1], Wire: st.Wire}
	if left := leftover(st, after, true, true, "wire.jsonl"); !slices.Equal(left, []string{logName, "wire-20261204T101500.jsonl"}) {
		t.Fatalf("leftover %q", left)
	}
	if left := leftover(st, Stats{Wire: st.Wire[:1]}, false, true, "wire.jsonl"); len(left) != 0 {
		t.Fatalf("the current file opened anew counts as left: %q", left)
	}
}

func TestParseList(t *testing.T) {
	files := parseList([]byte(logName + "\t1234\t1764842100.5\nkaputt\n"))
	if len(files) != 1 || files[0].Size != 1234 || files[0].Mod.Unix() != 1764842100 {
		t.Fatalf("files %+v", files)
	}
}
