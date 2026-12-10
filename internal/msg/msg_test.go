package msg

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestEnglish(t *testing.T) {
	err := error(New("error.not_saved", Args{"reason": "disk full"}))
	if got := err.Error(); got != "Not saved: disk full" {
		t.Fatalf("text %q", got)
	}
	var m *Msg
	if !errors.As(err, &m) || m.Key != "error.not_saved" {
		t.Fatalf("errors.As: %v %+v", errors.As(err, &m), m)
	}
	if got := English("error.places_count", Args{"max": 20}); got != "One to 20 pseudonyms in p" {
		t.Fatalf("number parameter %q", got)
	}
	if got := English("error.not_saved", nil); got != "Not saved: {reason}" {
		t.Fatalf("missing parameter %q", got)
	}
	if got := English("no.such.key", Args{"b": 2, "a": "x"}); got != "no.such.key (a=x, b=2)" {
		t.Fatalf("unknown key %q", got)
	}
}

// TestKeysInEnglish finds every msg.New in the Go code of the module and
// checks that en.json has its key, so the tab never shows a bare key.
func TestKeysInEnglish(t *testing.T) {
	call := regexp.MustCompile(`msg\.New\(\s*"([^"]+)"`)
	m, err := english()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	root := filepath.Join("..", "..")
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".") && path != root) {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, sub := range call.FindAllStringSubmatch(string(raw), -1) {
			found++
			if _, ok := m[sub[1]]; !ok {
				t.Errorf("%s: key %q missing from web/i18n/en.json", path, sub[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found == 0 {
		t.Fatal("no msg.New found; is the walk in the right place?")
	}
}
