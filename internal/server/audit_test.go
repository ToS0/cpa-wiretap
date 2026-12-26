package server

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/source"
)

const auditConfig = "observability:\n  logs:\n    request-log: false\nplugins:\n  configs:\n    pseudonymizer:\n      enabled: true\n"

const mapLine = "2026-12-05T18:00:00Z\tmap\treq-1\thost\tlaborhost7\th-eins\n"

// labLine is the line the app writes for a local directory.
var labLine = source.AuditLine(path.Join(source.DefaultContainerDir, source.DefaultPluginDir, source.AuditName))

// auditLab is a lab with a pseudonymizer block and the plugin folder.
func auditLab(t *testing.T, config string) (*lab, string) {
	t.Helper()
	saved := []time.Duration{auditWait, auditPoll, auditSettle, auditRecheck}
	auditWait, auditPoll, auditSettle, auditRecheck = 5*time.Second, 20*time.Millisecond, 10*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { auditWait, auditPoll, auditSettle, auditRecheck = saved[0], saved[1], saved[2], saved[3] })
	l := newLab(t)
	if err := os.WriteFile(filepath.Join(l.dir, "config.yaml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(l.dir, filepath.FromSlash(source.DefaultPluginDir))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return l, filepath.Join(dir, source.AuditName)
}

func appendLine(t *testing.T, name, line string) {
	t.Helper()
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Error(err)
		return
	}
	defer f.Close()
	if _, err := f.WriteString(line); err != nil {
		t.Error(err)
	}
}

func runAuditApp(t *testing.T, l *lab, ctx context.Context) (*App, chan struct{}) {
	t.Helper()
	app := NewApp(ctx, l.source(), NewHub(), nil)
	app.EnableAudit()
	ran := make(chan struct{})
	go func() {
		app.Run(ctx)
		close(ran)
	}()
	return app, ran
}

func stopAudit(t *testing.T, app *App) []string {
	t.Helper()
	var steps []string
	if err := app.StopAudit(context.Background(), func(s string) { steps = append(steps, s) }); err != nil {
		t.Fatal(err)
	}
	return steps
}

func TestAuditLifecycle(t *testing.T) {
	l, file := auditLab(t, auditConfig)
	appendLine(t, file+".1", "Rest eines früheren Laufs\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// pseudonymizer creates its file once it reads the line, as
	// newAuditLog does, and writes a request's rows
	go func() {
		for ctx.Err() == nil {
			raw, _ := os.ReadFile(filepath.Join(l.dir, "config.yaml"))
			if strings.Contains(string(raw), labLine) {
				appendLine(t, file, mapLine)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	app, ran := runAuditApp(t, l, ctx)
	waitFor(t, "the map line", func() bool { return app.Audit().Counts().Maps == 1 })
	if st := app.Status().Audit; st == nil || !st.On || !st.Ready || st.Maps != 1 {
		t.Fatalf("status %+v", st)
	}
	if _, err := os.Stat(file + ".1"); err == nil {
		t.Fatal("file of an earlier run kept")
	}
	cancel()
	<-ran
	if steps := stopAudit(t, app); len(steps) != 3 {
		t.Fatalf("steps %q", steps)
	}
	if raw, _ := os.ReadFile(filepath.Join(l.dir, "config.yaml")); string(raw) != auditConfig {
		t.Fatalf("config after stop:\n%s", raw)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("audit.log kept")
	}
	if st := app.Status().Audit; st.On || st.Ready {
		t.Fatalf("status after stop %+v", st)
	}
}

// TestAuditTakesOverRewritten: the entry of a run before, rewritten by
// something that saved config.yaml, is taken over and cleaned up.
func TestAuditTakesOverRewritten(t *testing.T) {
	inside := path.Join(source.DefaultContainerDir, source.DefaultPluginDir, source.AuditName)
	on := strings.Replace(auditConfig, "      enabled: true\n", "      audit:\n        path: "+inside+"\n      enabled: true # cpa-wiretap\n", 1)
	l, file := auditLab(t, on)
	appendLine(t, file, mapLine)
	ctx, cancel := context.WithCancel(context.Background())
	app, ran := runAuditApp(t, l, ctx)
	waitFor(t, "the line of the run before", func() bool { return app.Audit().Counts().Maps == 1 })
	cancel()
	<-ran
	stopAudit(t, app)
	if raw, _ := os.ReadFile(filepath.Join(l.dir, "config.yaml")); string(raw) != auditConfig {
		t.Fatalf("config after stop:\n%s", raw)
	}
	if _, err := os.Stat(file); err == nil {
		t.Fatal("audit.log kept")
	}
}

func TestAuditTakesOver(t *testing.T) {
	on := strings.Replace(auditConfig, "    pseudonymizer:\n", "    pseudonymizer:\n      "+labLine+"\n", 1)
	l, file := auditLab(t, on)
	appendLine(t, file, mapLine)
	ctx, cancel := context.WithCancel(context.Background())
	app, ran := runAuditApp(t, l, ctx)
	waitFor(t, "the line of the run before", func() bool { return app.Audit().Counts().Maps == 1 })
	cancel()
	<-ran
	stopAudit(t, app)
	if raw, _ := os.ReadFile(filepath.Join(l.dir, "config.yaml")); string(raw) != auditConfig {
		t.Fatalf("config after stop:\n%s", raw)
	}
}

// TestAuditLeavesForeignLog: a pseudonymizer block with an audit key of its
// own makes the app refuse, and the file that key writes stays, at the start
// and at the stop.
func TestAuditLeavesForeignLog(t *testing.T) {
	foreign := auditConfig + "      audit:\n        path: " + source.AuditName + "\n"
	l, file := auditLab(t, foreign)
	appendLine(t, file, mapLine)
	ctx, cancel := context.WithCancel(context.Background())
	app, ran := runAuditApp(t, l, ctx)
	waitFor(t, "the refusal", func() bool {
		st := app.Status().Audit
		return st != nil && st.Error != nil
	})
	cancel()
	<-ran
	if steps := stopAudit(t, app); len(steps) != 1 {
		t.Fatalf("steps %q", steps)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("foreign audit.log deleted")
	}
	if raw, _ := os.ReadFile(filepath.Join(l.dir, "config.yaml")); string(raw) != foreign {
		t.Fatalf("config changed:\n%s", raw)
	}
}

// TestAuditWithoutFilter: a proxy without pseudonymizer is no fault; the
// status says so, and the configuration stays as it is.
func TestAuditWithoutFilter(t *testing.T) {
	plain := "observability:\n  logs:\n    request-log: false\nplugins:\n  configs:\n    wiretap:\n      enabled: true\n"
	l, _ := auditLab(t, plain)
	ctx, cancel := context.WithCancel(context.Background())
	app, ran := runAuditApp(t, l, ctx)
	waitFor(t, "no_filter", func() bool {
		st := app.Status().Audit
		return st != nil && st.NoFilter
	})
	if st := app.Status().Audit; st.Error != nil || st.On || st.Ready {
		t.Fatalf("status %+v", st)
	}
	cancel()
	<-ran
	stopAudit(t, app)
	if raw, _ := os.ReadFile(filepath.Join(l.dir, "config.yaml")); string(raw) != plain {
		t.Fatalf("config changed:\n%s", raw)
	}
}

func TestWithoutAudit(t *testing.T) {
	on := strings.Replace(auditConfig, "    pseudonymizer:\n", "    pseudonymizer:\n      "+labLine+"\n", 1)
	l, _ := auditLab(t, on)
	app := NewApp(context.Background(), l.source(), NewHub(), nil)
	if err := app.StopAudit(context.Background(), func(string) {}); err != nil || app.Status().Audit != nil {
		t.Fatalf("%v %+v", err, app.Status().Audit)
	}
	if raw, _ := os.ReadFile(filepath.Join(l.dir, "config.yaml")); string(raw) != on {
		t.Fatal("-no-audit touched the configuration")
	}
}
