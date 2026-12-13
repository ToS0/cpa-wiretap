package labels

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBookRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "cpa-wiretap", "sessions.json")
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.All()) != 0 {
		t.Fatalf("missing file not empty: %v", b.All())
	}
	last := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	if _, err := b.Update("s1", func(l *Label) { l.Name = "  Umbau \n der\tApp  " }); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Update("s2", func(l *Label) { l.Hidden = last }); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	if st, _ := os.Stat(filepath.Dir(path)); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode().Perm())
	}

	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Get("s1").Name; got != "Umbau der App" {
		t.Fatalf("name %q", got)
	}
	l := again.Get("s2")
	if !l.Hides(last) || l.Hides(last.Add(time.Second)) {
		t.Fatalf("hidden %v", l.Hidden)
	}

	if _, err := again.Update("s1", func(l *Label) { l.Name = "" }); err != nil {
		t.Fatal(err)
	}
	if _, err := again.Update("s2", func(l *Label) { l.Hidden = time.Time{} }); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "s1") || strings.Contains(string(raw), "s2") {
		t.Fatalf("empty labels kept: %s", raw)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Fatalf("temporary files left: %v", entries)
	}
}

func TestOpenRefusesBrokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	if err := os.WriteFile(path, []byte("{kaputt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("broken file accepted")
	}
}

func TestMemoryBook(t *testing.T) {
	b, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Update("s", func(l *Label) { l.Name = "x" }); err != nil || b.Get("s").Name != "x" {
		t.Fatalf("memory book: %v %+v", err, b.Get("s"))
	}
}

func TestUpdateUndoneWhenWriteFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	dir := t.TempDir()
	b, err := Open(filepath.Join(dir, "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := b.Update("s", func(l *Label) { l.Name = "x" }); err == nil {
		t.Fatal("write into a read-only directory succeeded")
	}
	if b.Get("s") != (Label{}) {
		t.Fatalf("change kept: %+v", b.Get("s"))
	}
}

func TestLanguage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if b.Language() != "" {
		t.Fatalf("new book has language %q", b.Language())
	}
	if _, err := b.Update("s1", func(l *Label) { l.Name = "x" }); err != nil {
		t.Fatal(err)
	}
	if err := b.SetLanguage("zh-CN"); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Language() != "zh-CN" || again.Get("s1").Name != "x" {
		t.Fatalf("after reopening: language %q, name %q", again.Language(), again.Get("s1").Name)
	}
	if err := again.SetLanguage(""); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "language") {
		t.Fatalf("empty language written: %s", raw)
	}
}

func TestLanguageUndoneWhenWriteFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	dir := t.TempDir()
	b, err := Open(filepath.Join(dir, "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if err := b.SetLanguage("de"); err == nil {
		t.Fatal("write into a read-only directory succeeded")
	}
	if b.Language() != "" {
		t.Fatalf("change kept: %q", b.Language())
	}
}

func TestColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	b, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if b.Columns() != (Columns{}) {
		t.Fatalf("new book has columns %+v", b.Columns())
	}
	kept, err := b.SetColumns(Columns{Sessions: 320, Tree: -5})
	if err != nil {
		t.Fatal(err)
	}
	if kept != (Columns{Sessions: 320}) {
		t.Fatalf("negative width kept: %+v", kept)
	}
	if kept, _ := b.SetColumns(Columns{Sessions: MaxColumn + 1, Tree: 400}); kept != (Columns{Sessions: MaxColumn, Tree: 400}) {
		t.Fatalf("width beyond MaxColumn: %+v", kept)
	}
	if err := b.SetLanguage("de"); err != nil {
		t.Fatal(err)
	}
	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if again.Columns() != (Columns{Sessions: MaxColumn, Tree: 400}) || again.Language() != "de" {
		t.Fatalf("after reopening: columns %+v, language %q", again.Columns(), again.Language())
	}
	if _, err := again.SetColumns(Columns{}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "columns") {
		t.Fatalf("starting widths written: %s", raw)
	}
}

func TestColumnsUndoneWhenWriteFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	dir := t.TempDir()
	b, err := Open(filepath.Join(dir, "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := b.SetColumns(Columns{Sessions: 300}); err == nil {
		t.Fatal("write into a read-only directory succeeded")
	}
	if b.Columns() != (Columns{}) {
		t.Fatalf("change kept: %+v", b.Columns())
	}
}

func TestCleanNameCuts(t *testing.T) {
	long := strings.Repeat("ä", MaxName+10)
	if got := CleanName(long); len([]rune(got)) != MaxName {
		t.Fatalf("length %d", len([]rune(got)))
	}
}
