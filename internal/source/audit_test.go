package source

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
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

var testLine = AuditLine("/app/plugins/linux/amd64/audit.log")

func TestSetAuditRoundTrip(t *testing.T) {
	on, changed, err := setAudit([]byte(hostConfig), true, testLine)
	if err != nil || !changed {
		t.Fatalf("on: changed %v, %v", changed, err)
	}
	want := strings.Replace(hostConfig, "    privacyfilter:   # filter first\n", "    privacyfilter:   # filter first\n      "+testLine+"\n", 1)
	if string(on) != want {
		t.Fatalf("on:\n%s", on)
	}
	if !hasAudit(on) || hasAudit([]byte(hostConfig)) {
		t.Fatal("hasAudit")
	}
	again, changed, err := setAudit(on, true, testLine)
	if err != nil || changed || !bytes.Equal(again, on) {
		t.Fatalf("second on: changed %v, %v", changed, err)
	}
	off, changed, err := setAudit(on, false, testLine)
	if err != nil || !changed || string(off) != hostConfig {
		t.Fatalf("off: changed %v, %v\n%s", changed, err, off)
	}
	if _, changed, err := setAudit(off, false, testLine); err != nil || changed {
		t.Fatalf("second off: changed %v, %v", changed, err)
	}
	// a marked line with another path, as an earlier version wrote it, is
	// the app's too
	older := strings.Replace(hostConfig, "      enabled: true\n", "      audit: {path: audit.log}  # cpa-wiretap\n      enabled: true\n", 1)
	if off, changed, err := setAudit([]byte(older), false, testLine); err != nil || !changed || string(off) != hostConfig {
		t.Fatalf("older line: changed %v, %v\n%s", changed, err, off)
	}
}

func TestSSHAuditPaths(t *testing.T) {
	cfg := SSHConfig{Server: "admin@proxy", Stack: "/srv/stack", Service: "cliproxyapi", ContainerConfig: "/app/config.yaml", WireFile: "plugins/linux/amd64/wiretap/wire.jsonl"}
	s, err := NewSSH(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if s.auditPath != "plugins/linux/amd64/audit.log" || s.auditLine != testLine {
		t.Fatalf("path %q line %q", s.auditPath, s.auditLine)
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

// TestAuditGrep checks that grep -E on the server counts the lines ourAudit
// matches.
func TestAuditGrep(t *testing.T) {
	grep, err := exec.LookPath("grep")
	if err != nil {
		t.Skip("no grep")
	}
	text := "    privacyfilter:\n      " + testLine + "\n      audit: {path: audit.log}  # cpa-wiretap\n" +
		"      audit: {path: eigen.log}\n      # audit: {path: x}  # cpa-wiretap ist nur ein Kommentar\n"
	want := 0
	for _, l := range strings.Split(text, "\n") {
		if ourAudit.MatchString(l) {
			want++
		}
	}
	cmd := exec.Command(grep, "-cE", "--", auditGrep)
	cmd.Stdin = strings.NewReader(text)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(out)); want != 2 || got != "2" {
		t.Fatalf("ourAudit %d, grep %s", want, got)
	}
}

func TestSetAuditRefuses(t *testing.T) {
	for name, text := range map[string]string{
		"kein Block":    "plugins:\n  configs:\n    wiretap:\n      enabled: true\n",
		"zwei Blöcke":   "a:\n  privacyfilter:\n    enabled: true\nb:\n  privacyfilter:\n    enabled: true\n",
		"fremdes audit": "x:\n  privacyfilter:\n    enabled: true\n    audit:\n      path: eigen.log\n",
		"leerer Block":  "x:\n  privacyfilter:\n  wiretap:\n    enabled: true\n",
	} {
		if _, _, err := setAudit([]byte(text), true, testLine); err == nil {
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
	on, changed, err := setAudit([]byte(renamed), true, testLine)
	if err != nil || !changed || !hasAudit(on) {
		t.Fatalf("on: changed=%v err=%v", changed, err)
	}
	off, changed, err := setAudit(on, false, testLine)
	if err != nil || !changed || string(off) != renamed {
		t.Fatalf("off: changed=%v err=%v, the text differs from the start", changed, err)
	}
	both := "x:\n  privacyfilter:\n    enabled: true\n  pseudonymizer:\n    enabled: true\n"
	if _, _, err := setAudit([]byte(both), true, testLine); err == nil {
		t.Fatal("two filter blocks were accepted")
	}
}
