package web

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	// tagPattern is a BCP 47 tag as far as language files need it:
	// language, optional script, optional region (de, zh-CN, zh-Hant-TW).
	tagPattern  = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$`)
	keyPattern  = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_]+)+$`)
	placeholder = regexp.MustCompile(`\{(\w+)\}`)
	pluralForms = []string{"zero", "one", "two", "few", "many", "other"}
)

// langFile is a language file: its name in itself and, per key, the
// placeholders its text uses, over all plural forms.
type langFile struct {
	name string
	keys map[string][]string
}

func readLang(t *testing.T, p string) langFile {
	t.Helper()
	raw, err := fs.ReadFile(FS, p)
	if err != nil {
		t.Fatal(err)
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	lf := langFile{keys: map[string][]string{}}
	for key, val := range entries {
		if key == "_meta" {
			var meta struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(val, &meta); err != nil {
				t.Errorf("%s: _meta: %v", p, err)
			}
			lf.name = meta.Name
			continue
		}
		if !keyPattern.MatchString(key) {
			t.Errorf("%s: key %q is not lower case words joined by dots", p, key)
		}
		texts, err := forms(val)
		if err != nil {
			t.Errorf("%s: %s: %v", p, key, err)
			continue
		}
		set := map[string]bool{}
		for _, text := range texts {
			for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
				set[m[1]] = true
			}
		}
		lf.keys[key] = slices.Sorted(maps.Keys(set))
	}
	if lf.name == "" {
		t.Errorf("%s: _meta.name missing", p)
	}
	return lf
}

// forms returns the texts of one entry: a string, or an object of plural
// forms that has other.
func forms(val json.RawMessage) ([]string, error) {
	var text string
	if json.Unmarshal(val, &text) == nil {
		return []string{text}, nil
	}
	var byForm map[string]string
	if err := json.Unmarshal(val, &byForm); err != nil {
		return nil, fmt.Errorf("neither a string nor plural forms")
	}
	if _, ok := byForm["other"]; !ok {
		return nil, fmt.Errorf("plural forms without other")
	}
	var out []string
	for form, text := range byForm {
		if !slices.Contains(pluralForms, form) {
			return nil, fmt.Errorf("unknown plural form %q", form)
		}
		out = append(out, text)
	}
	return out, nil
}

// TestLanguageFiles checks every file in i18n/ against en.json: no key
// that en.json lacks, the same placeholders. A missing key is allowed, the
// tab shows English there; go test -v lists them.
func TestLanguageFiles(t *testing.T) {
	paths, err := fs.Glob(FS, "i18n/*.json")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(paths, "i18n/en.json") {
		t.Fatal("i18n/en.json missing")
	}
	en := readLang(t, "i18n/en.json")
	for _, p := range paths {
		tag := strings.TrimSuffix(path.Base(p), ".json")
		if !tagPattern.MatchString(tag) {
			t.Errorf("%s: %q is not a language tag such as de or zh-CN", p, tag)
		}
		if tag == "en" {
			continue
		}
		lf := readLang(t, p)
		for key, ph := range lf.keys {
			want, ok := en.keys[key]
			if !ok {
				t.Errorf("%s: key %q not in en.json", p, key)
				continue
			}
			if !slices.Equal(ph, want) {
				t.Errorf("%s: %s has placeholders %v, en.json %v", p, key, ph, want)
			}
		}
		var missing []string
		for key := range en.keys {
			if _, ok := lf.keys[key]; !ok {
				missing = append(missing, key)
			}
		}
		if len(missing) > 0 {
			slices.Sort(missing)
			t.Logf("%s: %d keys fall back to English: %s", p, len(missing), strings.Join(missing, ", "))
		}
	}
}

// TestKeysUsed checks that every key index.html, app.js and i18n.js name
// literally is in en.json. In app.js that is tr('…'), a message
// { key: '…' } and failed(e, '…').
func TestKeysUsed(t *testing.T) {
	en := readLang(t, "i18n/en.json")
	uses := map[string]*regexp.Regexp{
		"index.html": regexp.MustCompile(`data-i18n(?:-title|-placeholder)?="([^"]+)"`),
		"app.js":     regexp.MustCompile(`(?:\btr\(\s*|\bkey:\s*|\bfailed\(\s*\w+,\s*)'([^']+)'`),
		"i18n.js":    regexp.MustCompile(`\bt\(\s*'([^']+)'`),
	}
	for file, re := range uses {
		raw, err := fs.ReadFile(FS, file)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
			n++
			if _, ok := en.keys[m[1]]; !ok {
				t.Errorf("%s uses %q, which en.json lacks", file, m[1])
			}
		}
		if file != "i18n.js" && n == 0 {
			t.Errorf("%s: no key found; has the pattern changed?", file)
		}
	}
}
