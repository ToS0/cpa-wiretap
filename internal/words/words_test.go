package words

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	en := filepath.Join(dir, "en_US.dic")
	de := filepath.Join(dir, "de_DE.dic")
	if err := os.WriteFile(en, []byte("5\nAtlas/M\nmark/MDS\nHäuser\tpo:noun\nevent/SM\nnurso\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// "Bäckerei/N" in ISO-8859-1, as de_DE.dic is written
	if err := os.WriteFile(de, []byte("1\nB\xe4ckerei/N\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := New(en, de, filepath.Join(dir, "missing.dic"))
	if got := d.Files(); !reflect.DeepEqual(got, []string{"en_US", "de_DE"}) {
		t.Fatalf("files %v", got)
	}
	// "events" comes from "event/SM"; "nursos" does not, "nurso" takes no affixes
	list := []string{"atlas", "Mark", "bäckerei", "Häuser", "events", "Bäckereien", "nurso", "nursos", "web01", "Atlas-Server", "x", "absent", "3"}
	want := map[string]bool{"atlas": true, "Mark": true, "bäckerei": true, "Häuser": true, "events": true, "Bäckereien": true, "nurso": true}
	if got := d.Check(list); !reflect.DeepEqual(got, want) {
		t.Fatalf("check %v, want %v", got, want)
	}
	// the answers stay without the files
	if err := os.Remove(en); err != nil {
		t.Fatal(err)
	}
	if got := d.Check([]string{"ATLAS", "absent"}); !reflect.DeepEqual(got, map[string]bool{"ATLAS": true}) {
		t.Fatalf("cached %v", got)
	}
	if got := New().Check([]string{"atlas"}); len(got) != 0 {
		t.Fatalf("without dictionaries %v", got)
	}
}

func TestResolve(t *testing.T) {
	cases := map[string][]string{
		"":                   nil,
		" , ":                nil,
		"en_US":              {filepath.Join(Dir, "en_US.dic")},
		"en_US, de_DE":       {filepath.Join(Dir, "en_US.dic"), filepath.Join(Dir, "de_DE.dic")},
		"/opt/d/fr.dic":      {"/opt/d/fr.dic"},
		"own.dic,./dicts/nl": {"own.dic", "./dicts/nl"},
		"de_AT,/tmp/a.dic":   {filepath.Join(Dir, "de_AT.dic"), "/tmp/a.dic"},
	}
	for in, want := range cases {
		if got := Resolve(in); !reflect.DeepEqual(got, want) {
			t.Errorf("Resolve(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefault(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"de_AT.dic", "de_CH.dic", "de_DE.dic", "de_DE.aff", "en_AU.dic", "en_GB.dic", "en_US.dic", "fr_CA.dic", "X1_Y.dic"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("1\nx\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "it_IT.dic"), 0o700); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		env  map[string]string
		want string
	}{
		{nil, "de_DE,en_US,fr_CA"},
		{map[string]string{"LANG": "en_US.UTF-8"}, "de_DE,en_US,fr_CA"},
		{map[string]string{"LANG": "C.UTF-8"}, "de_DE,en_US,fr_CA"},
		{map[string]string{"LANG": "de_CH.UTF-8"}, "de_CH,en_US,fr_CA"},
		{map[string]string{"LANG": "de_AT@euro"}, "de_AT,en_US,fr_CA"},
		{map[string]string{"LANG": "en_GB.UTF-8"}, "de_DE,en_GB,fr_CA"},
		{map[string]string{"LANG": "de_CH.UTF-8", "LC_MESSAGES": "en_AU.UTF-8"}, "de_DE,en_AU,fr_CA"},
		{map[string]string{"LANG": "en_GB.UTF-8", "LC_MESSAGES": "en_AU.UTF-8", "LC_ALL": "de_AT.UTF-8"}, "de_AT,en_US,fr_CA"},
	}
	for _, c := range cases {
		if got := defaultIn(dir, func(k string) string { return c.env[k] }); got != c.want {
			t.Errorf("%v: %q, want %q", c.env, got, c.want)
		}
	}
	none := func(string) string { return "" }
	if got := defaultIn(t.TempDir(), none); got != "" {
		t.Errorf("empty directory: %q", got)
	}
	if got := defaultIn(filepath.Join(dir, "missing"), none); got != "" {
		t.Errorf("missing directory: %q", got)
	}
}

// TestSystem checks the English and the German dictionary of this machine;
// it runs only with WORDS_SYSTEM=1, so the other tests do not depend on
// installed files.
func TestSystem(t *testing.T) {
	if os.Getenv("WORDS_SYSTEM") != "1" {
		t.Skip("WORDS_SYSTEM=1 checks the installed dictionaries")
	}
	files := Resolve("en_US,de_DE")
	d := New(files...)
	if len(d.Files()) != len(files) {
		t.Fatalf("dictionaries %v of %v", d.Files(), files)
	}
	list := []string{"Haus", "Straße", "events", "sessions", "atlas", "qxzvbnw"}
	want := map[string]bool{"Haus": true, "Straße": true, "events": true, "sessions": true, "atlas": true}
	if got := d.Check(list); !reflect.DeepEqual(got, want) {
		t.Fatalf("check %v, want %v", got, want)
	}
}
