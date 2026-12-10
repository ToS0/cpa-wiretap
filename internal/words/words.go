// Package words tells which strings are ordinary words: entries of the
// hunspell dictionaries on this machine, compared without case. A server or
// user name that is also a word gets replaced wherever the word occurs, and
// the list of replacements marks it for that reason.
//
// The dictionaries are read line by line, only for strings not checked yet,
// and only the answers are kept, so no dictionary sits in memory as a whole.
package words

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Dir is where the hunspell packages of Fedora, Debian and Ubuntu put their
// dictionaries.
const Dir = "/usr/share/hunspell"

// Default names the dictionaries used unless the user names others: one
// for each language Dir holds dictionaries of, since a language gets
// installed because someone writes it. The system locale does not tell
// that; many who write German run their system in English.
func Default() string {
	return defaultIn(Dir, os.Getenv)
}

// defaultIn picks one dictionary in dir for each language, the part of the
// name before the first underscore. Of several regions it prefers the one
// of the system locale, then the one named like the language (de_DE,
// fr_FR), for English en_US, and else the first by name. The locale is the
// first of LC_ALL, LC_MESSAGES and LANG that is set, without encoding and
// modifier, so de_AT.UTF-8 gives de_AT.
func defaultIn(dir string, getenv func(string) string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var langs []string
	regions := map[string][]string{}
	for _, e := range entries { // sorted by name
		name, ok := strings.CutSuffix(e.Name(), ".dic")
		lang, _, _ := strings.Cut(name, "_")
		if !ok || !isLang(lang) || !has(dir, name) {
			continue
		}
		if regions[lang] == nil {
			langs = append(langs, lang)
		}
		regions[lang] = append(regions[lang], name)
	}
	locale := systemLocale(getenv)
	out := make([]string, 0, len(langs))
	for _, lang := range langs {
		names := regions[lang]
		pick := names[0]
		for _, want := range []string{locale, lang + "_" + strings.ToUpper(lang), "en_US"} {
			if slices.Contains(names, want) {
				pick = want
				break
			}
		}
		out = append(out, pick)
	}
	return strings.Join(out, ",")
}

func systemLocale(getenv func(string) string) string {
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := getenv(k); v != "" {
			if i := strings.IndexAny(v, ".@"); i >= 0 {
				v = v[:i]
			}
			return v
		}
	}
	return ""
}

// isLang accepts an ISO 639 code of two or three lower-case letters.
func isLang(s string) bool {
	if len(s) < 2 || len(s) > 3 {
		return false
	}
	for _, r := range s {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

// has tells whether dir holds the dictionary name as a file.
func has(dir, name string) bool {
	st, err := os.Stat(filepath.Join(dir, name+".dic"))
	return err == nil && st.Mode().IsRegular()
}

// Resolve turns a comma-separated list into dictionary files: a name such
// as de_DE stands for Dir/de_DE.dic, anything with a slash or ending in
// .dic is a path. Blanks around the entries are dropped; an empty list
// gives none.
func Resolve(list string) []string {
	var out []string
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimSpace(e)
		switch {
		case e == "":
		case strings.ContainsRune(e, '/') || strings.HasSuffix(e, ".dic"):
			out = append(out, e)
		default:
			out = append(out, filepath.Join(Dir, e+".dic"))
		}
	}
	return out
}

// Dict checks strings against dictionary files.
type Dict struct {
	mu    sync.Mutex
	paths []string
	known map[string]bool
}

// New returns a check against those of paths that exist.
func New(paths ...string) *Dict {
	d := &Dict{known: map[string]bool{}}
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			d.paths = append(d.paths, p)
		}
	}
	return d
}

// Files names the dictionaries in use, such as de_DE.
func (d *Dict) Files() []string {
	out := make([]string, 0, len(d.paths))
	for _, p := range d.paths {
		out = append(out, strings.TrimSuffix(filepath.Base(p), ".dic"))
	}
	return out
}

// need is a word that waits for a dictionary entry; inflected says the
// entry is the word without its ending and counts only with affix flags.
type need struct {
	word      string
	inflected bool
}

// suffixes are common English and German endings. The affix rules of the
// .aff files are not evaluated: a word counts when it is an entry, or when
// it is an entry that takes affixes plus one of these endings, so "events"
// finds "event/SM". The mark is a hint, not a proof.
var suffixes = []struct{ cut, add string }{
	{"ies", "y"}, {"ing", ""}, {"ers", ""}, {"ern", ""}, {"es", ""}, {"ed", ""},
	{"er", ""}, {"en", ""}, {"s", ""}, {"e", ""}, {"n", ""},
}

// Check returns the strings of list that are dictionary words. Only a
// single word of letters counts; "Atlas-Server" or "web01" never does.
func (d *Dict) Check(list []string) map[string]bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	pending := map[string]bool{}
	for _, w := range list {
		if k := fold(w); k != "" {
			if _, done := d.known[k]; !done {
				pending[k] = true
			}
		}
	}
	if len(pending) > 0 {
		want := map[string][]need{}
		for k := range pending {
			want[k] = append(want[k], need{word: k})
			for _, s := range suffixes {
				if base, ok := strings.CutSuffix(k, s.cut); ok && utf8.RuneCountInString(base) >= 3 {
					want[base+s.add] = append(want[base+s.add], need{word: k, inflected: true})
				}
			}
		}
		for _, p := range d.paths {
			d.scan(p, want)
		}
		for k := range pending {
			if _, found := d.known[k]; !found {
				d.known[k] = false
			}
		}
	}
	out := map[string]bool{}
	for _, w := range list {
		if k := fold(w); k != "" && d.known[k] {
			out[w] = true
		}
	}
	return out
}

// scan marks the words of want that the file at p holds. A file that
// cannot be read counts as one without entries.
func (d *Dict) scan(p string, want map[string][]need) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Bytes()
		// an entry is the word up to its flags or morphological fields;
		// flags after a slash say it takes affixes
		flagged := false
		if i := bytes.IndexAny(line, "/\t "); i >= 0 {
			flagged = line[i] == '/' && i+1 < len(line)
			line = line[:i]
		}
		if len(line) == 0 {
			continue
		}
		var word string
		if utf8.Valid(line) {
			word = string(line)
		} else {
			word = latin1(line)
		}
		for _, n := range want[strings.ToLower(word)] {
			if !n.inflected || flagged {
				d.known[n.word] = true
			}
		}
	}
}

// latin1 decodes ISO-8859-1, in which de_DE.dic comes ("SET ISO8859-1" in
// de_DE.aff): every byte is the code point of the same number.
func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// fold is the form a string is looked up in, "" for anything but a single
// word of at least two letters.
func fold(s string) string {
	n := 0
	for _, r := range s {
		if !unicode.IsLetter(r) {
			return ""
		}
		n++
	}
	if n < 2 {
		return ""
	}
	return strings.ToLower(s)
}
