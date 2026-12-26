package source

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const hostConfig = `config-version: 8
observability:
  logs:
    request-log: false
plugins:
  enabled: true
  configs:
    privacyfilter:   # filter first
      enabled: true
      # terms come from a file
      terms_file: terms.txt
      path:
        enabled: true
    wiretap:
      enabled: true
      audit: nicht unseres
`

const testPath = "/app/plugins/linux/amd64/audit.log"

var testLine = AuditLine(testPath)

func TestSetAuditRoundTrip(t *testing.T) {
	on, changed, err := setAudit([]byte(hostConfig), true, testPath)
	if err != nil || !changed {
		t.Fatalf("on: changed %v, %v", changed, err)
	}
	want := strings.Replace(hostConfig, "    privacyfilter:   # filter first\n", "    privacyfilter:   # filter first\n      "+testLine+"\n", 1)
	if string(on) != want {
		t.Fatalf("on:\n%s", on)
	}
	if !hasAudit(on, testPath) || hasAudit([]byte(hostConfig), testPath) {
		t.Fatal("hasAudit")
	}
	again, changed, err := setAudit(on, true, testPath)
	if err != nil || changed || !bytes.Equal(again, on) {
		t.Fatalf("second on: changed %v, %v", changed, err)
	}
	off, changed, err := setAudit(on, false, testPath)
	if err != nil || !changed || string(off) != hostConfig {
		t.Fatalf("off: changed %v, %v\n%s", changed, err, off)
	}
	if _, changed, err := setAudit(off, false, testPath); err != nil || changed {
		t.Fatalf("second off: changed %v, %v", changed, err)
	}
	// a marked line with another path, as an earlier version wrote it, is
	// the app's too
	older := strings.Replace(hostConfig, "      enabled: true\n", "      audit: {path: audit.log}  # cpa-wiretap\n      enabled: true\n", 1)
	if off, changed, err := setAudit([]byte(older), false, testPath); err != nil || !changed || string(off) != hostConfig {
		t.Fatalf("older line: changed %v, %v\n%s", changed, err, off)
	}
}

func TestSSHAuditPaths(t *testing.T) {
	cfg := SSHConfig{Server: "admin@proxy", Stack: "/srv/stack", Service: "cliproxyapi", ContainerConfig: "/app/config.yaml", WireFile: "plugins/linux/amd64/wiretap/wire.jsonl"}
	s, err := NewSSH(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.auditPath != "plugins/linux/amd64/audit.log" || s.auditInside != testPath {
		t.Fatalf("path %q inside %q", s.auditPath, s.auditInside)
	}
	cfg.PluginDir = "/srv/plugins"
	if _, err := NewSSH(cfg); err == nil {
		t.Fatal("absolute plugin_dir without container_plugin_dir accepted")
	}
	cfg.ContainerPluginDir = "/app/plugins weit"
	if _, err := NewSSH(cfg); err == nil {
		t.Fatal("container path with a space accepted")
	}
}

// TestSetAuditRewritten: a program that parses config.yaml and writes it
// anew spreads the app's line over two and moves or drops the mark. The entry
// is still the app's, and taking it out leaves the other keys as they are.
func TestSetAuditRewritten(t *testing.T) {
	head := "plugins:\n    configs:\n        pseudonymizer:\n"
	tail := "            enabled: true\n            path:\n                enabled: true\n        wiretap: # cpa-wiretap\n            enabled: true\n"
	entry := "            audit:\n                path: " + testPath + "\n"
	marked := strings.Replace(tail, "enabled: true\n", "enabled: true # cpa-wiretap\n", 1)
	for name, text := range map[string]string{
		"mark on its own line":     head + entry + "            # cpa-wiretap\n" + tail,
		"mark indented deeper":     head + entry + "                # cpa-wiretap\n" + tail,
		"mark at the margin":       head + entry + "# cpa-wiretap\n" + tail,
		"mark behind the next key": head + entry + marked,
		"mark behind the path":     head + strings.Replace(entry, "audit.log\n", "audit.log # cpa-wiretap\n", 1) + tail,
		"mark behind the key":      head + strings.Replace(entry, "audit:\n", "audit: # cpa-wiretap\n", 1) + tail,
		"mark dropped":             head + entry + tail,
		"quoted path":              head + strings.Replace(entry, testPath, `"`+testPath+`"`, 1) + tail,
		"one line, mark dropped":   head + "            audit: {path: " + testPath + "}\n" + tail,
	} {
		if !hasAudit([]byte(text), testPath) {
			t.Errorf("%s: not found", name)
		}
		if _, changed, err := setAudit([]byte(text), true, testPath); err != nil || changed {
			t.Errorf("%s: on: changed %v, %v", name, changed, err)
		}
		if off, changed, err := setAudit([]byte(text), false, testPath); err != nil || !changed || string(off) != head+tail {
			t.Errorf("%s: off: changed %v, %v\n%s", name, changed, err, off)
		}
	}
	// as the last thing in the file, and with Windows line endings
	last := head + "            enabled: true\n"
	if off, _, err := setAudit([]byte(last+entry), false, testPath); err != nil || string(off) != last {
		t.Errorf("at the end: %v\n%s", err, off)
	}
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	if off, _, err := setAudit([]byte(crlf(head+entry+marked)), false, testPath); err != nil || string(off) != crlf(head+tail) {
		t.Errorf("CRLF: %v\n%q", err, off)
	}
}

// TestSetAuditKeepsForeign: an audit key that is not exactly the app's entry
// is the operator's; the app neither claims nor removes it.
func TestSetAuditKeepsForeign(t *testing.T) {
	head, tail := "x:\n  pseudonymizer:\n    enabled: true\n", "  wiretap:\n    enabled: true\n"
	own := "    audit:\n      path: " + testPath + "\n"
	for name, block := range map[string]string{
		"other path":            "    audit:\n      path: /app/own.log\n",
		"longer path":           "    audit:\n      path: " + testPath + ".old\n",
		"other path, mark next": "    audit:\n      path: own.log\n    # cpa-wiretap\n",
		"another key":           own + "      max_bytes: 1000\n",
		"another key first":     "    audit:\n      max_bytes: 1000\n      path: " + testPath + "\n",
		"a comment of its own":  own + "      # kept for the audit\n",
		"one line, two keys":    "    audit: {path: " + testPath + ", max_bytes: 1000}\n",
	} {
		text := []byte(head + block + tail)
		if hasAudit(text, testPath) {
			t.Errorf("%s: claimed", name)
		}
		if _, _, err := setAudit(text, true, testPath); err == nil {
			t.Errorf("%s: on accepted", name)
		}
		if off, changed, err := setAudit(text, false, testPath); err != nil || changed || !bytes.Equal(off, text) {
			t.Errorf("%s: off: changed %v, %v", name, changed, err)
		}
	}
	// the app's entry in the block of another plugin is not in effect
	if hasAudit([]byte("x:\n  pseudonymizer:\n    enabled: true\n  wiretap:\n"+own), testPath) {
		t.Error("claimed from another block")
	}
}

func TestSetAuditRefuses(t *testing.T) {
	for name, text := range map[string]string{
		"kein Block":    "plugins:\n  configs:\n    wiretap:\n      enabled: true\n",
		"zwei Blöcke":   "a:\n  privacyfilter:\n    enabled: true\nb:\n  privacyfilter:\n    enabled: true\n",
		"fremdes audit": "x:\n  privacyfilter:\n    enabled: true\n    audit:\n      path: eigen.log\n",
		"leerer Block":  "x:\n  privacyfilter:\n  wiretap:\n    enabled: true\n",
	} {
		if _, _, err := setAudit([]byte(text), true, testPath); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLocalAudit(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte(hostConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(cfg)
	l, err := NewLocal(dir, "wire/wire.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	called := 0
	count := func(context.Context) error { called++; return nil }
	if err := l.SetAudit(ctx, true, count); err != nil || called != 1 {
		t.Fatalf("%v, before called %d times", err, called)
	}
	if err := l.SetAudit(ctx, true, count); err != nil || called != 1 {
		t.Fatalf("%v, before called on a file that stays as it is", err)
	}
	after, _ := os.Stat(cfg)
	if !os.SameFile(before, after) {
		t.Fatal("config replaced instead of written in place")
	}
	if st, err := l.AuditState(ctx); err != nil || !st.Host || !st.Container {
		t.Fatalf("state %+v %v", st, err)
	}

	pluginDir := filepath.Join(dir, filepath.FromSlash(DefaultPluginDir))
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	line := "2026-12-05T18:00:00Z\tmap\treq-1\thost\tlaborhost7\th-x\n"
	if err := os.WriteFile(filepath.Join(pluginDir, AuditName), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(pluginDir, AuditName+".1"), []byte("alt\n"), 0o600)
	os.WriteFile(filepath.Join(pluginDir, "terms.txt"), []byte("bleibt\n"), 0o600)
	stats, err := l.Stats(ctx)
	if err != nil || len(stats.Audit) != 2 {
		t.Fatalf("stats %+v %v", stats.Audit, err)
	}

	rc, err := l.AuditLog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(line))
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(rc, buf); done <- err }()
	select {
	case err := <-done:
		if err != nil || string(buf) != line {
			t.Fatalf("read %q %v", buf, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("audit log not read")
	}
	rc.Close()

	if err := l.PurgeAudit(ctx); err != nil {
		t.Fatal(err)
	}
	if stats, _ := l.Stats(ctx); len(stats.Audit) != 0 {
		t.Fatalf("left after purge: %+v", stats.Audit)
	}
	if _, err := os.Stat(filepath.Join(pluginDir, "terms.txt")); err != nil {
		t.Fatal("purge took another file")
	}
	if err := l.SetAudit(ctx, false, nil); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(cfg); string(raw) != hostConfig {
		t.Fatalf("config after off:\n%s", raw)
	}
}

// TestRemoteWrite runs the script the server runs, with the local python3.
func TestRemoteWrite(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	old := []byte("request-log: false\n")
	if err := os.WriteFile(cfg, old, 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(cfg)
	run := func(sum, input string) error {
		cmd := exec.Command(python, "-c", remoteWrite, sum)
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("python: %s", out)
		}
		return err
	}
	if err := run(digest([]byte("anders\n")), "neu\n"); err == nil {
		t.Fatal("wrote although the file changed")
	}
	if raw, _ := os.ReadFile(cfg); !bytes.Equal(raw, old) {
		t.Fatalf("changed on a wrong digest: %q", raw)
	}
	if err := run(digest(old), "neu\n"); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(cfg)
	if raw, _ := os.ReadFile(cfg); string(raw) != "neu\n" || !os.SameFile(before, after) {
		t.Fatalf("content %q, same file %v", raw, os.SameFile(before, after))
	}
}

// TestSetAuditPseudonymizer: the filter under its new name gets the line the
// same way, and a file with both names is refused.
func TestSetAuditPseudonymizer(t *testing.T) {
	renamed := strings.Replace(hostConfig, "    privacyfilter:", "    pseudonymizer:", 1)
	on, changed, err := setAudit([]byte(renamed), true, testPath)
	if err != nil || !changed || !hasAudit(on, testPath) {
		t.Fatalf("on: changed=%v err=%v", changed, err)
	}
	off, changed, err := setAudit(on, false, testPath)
	if err != nil || !changed || string(off) != renamed {
		t.Fatalf("off: changed=%v err=%v, the text differs from the start", changed, err)
	}
	both := "x:\n  privacyfilter:\n    enabled: true\n  pseudonymizer:\n    enabled: true\n"
	if _, _, err := setAudit([]byte(both), true, testPath); err == nil {
		t.Fatal("two filter blocks were accepted")
	}
}

// TestSSHAudit switches the audit log over the SSH source, with ssh, docker
// and sudo replaced by scripts that run the command here.
func TestSSHAudit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the server commands need a Unix shell")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	bin, stack := t.TempDir(), t.TempDir()
	inside := filepath.Join(t.TempDir(), "config.yaml")
	for name, script := range map[string]string{
		// the last argument is the remote command; a call without one, as
		// for the master connection, does nothing
		"ssh":    "#!/bin/sh\nfor last; do :; done\ncase \"$last\" in *config.yaml*|*audit.log*) cd '" + stack + "' && exec sh -c \"$last\";; esac\n",
		"docker": "#!/bin/sh\nshift 4\nexec \"$@\"\n",
		"sudo":   "#!/bin/sh\nshift\nexec \"$@\"\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	s, err := NewSSH(SSHConfig{Server: "admin@proxy", Stack: stack, Service: "cliproxyapi", ContainerConfig: inside, WireFile: DefaultWireFile})
	if err != nil {
		t.Fatal(err)
	}
	host := filepath.Join(stack, "config.yaml")
	entry := "      audit:\n        path: " + s.auditInside + "\n      enabled: true # cpa-wiretap\n"
	rewritten := strings.Replace(hostConfig, "      enabled: true\n", entry, 1)
	if err := os.WriteFile(host, []byte(rewritten), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inside, []byte(hostConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if st, err := s.AuditState(ctx); err != nil || !st.Host || st.Container {
		t.Fatalf("rewritten on the host only: %+v %v", st, err)
	}
	if err := s.SetAudit(ctx, false, nil); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(host); string(raw) != hostConfig {
		t.Fatalf("after off:\n%s", raw)
	}
	if err := s.SetAudit(ctx, true, nil); err != nil {
		t.Fatal(err)
	}
	if st, err := s.AuditState(ctx); err != nil || !st.Host {
		t.Fatalf("after on: %+v %v", st, err)
	}
}
