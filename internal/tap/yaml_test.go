package tap

import (
	"reflect"
	"testing"
)

func TestParseFlatYAML(t *testing.T) {
	src := "enabled: true\npriority: 100\nfile: \"wiretap/wire.jsonl\" # Pfad\n" +
		"formats:\n    - claude\n    - 'open ai'\n" +
		"nested:\n    inner: 1\n" +
		"probes: [a, \"b, c\", 'd']\n" +
		"# Kommentar\nthinking: length\nempty: []\n"
	got, err := ParseFlatYAML([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"enabled":  "true",
		"priority": "100",
		"file":     "wiretap/wire.jsonl",
		"formats":  []string{"claude", "open ai"},
		"nested":   []string{},
		"probes":   []string{"a", "b, c", "d"},
		"thinking": "length",
		"empty":    []string{},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
}

func TestParseFlatYAMLHashInValue(t *testing.T) {
	got, err := ParseFlatYAML([]byte("file: a#b\nother: 'x # y'\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got["file"] != "a#b" || got["other"] != "x # y" {
		t.Fatalf("got %#v", got)
	}
}
