// Package labels keeps what the user says about sessions: a name of their
// own and whether a session is hidden from the list, and besides the
// language they chose for the tab and the widths they gave its columns. It
// is the one thing cpa-wiretap writes to disk, a small JSON file with
// session ids, names, times, a language tag and two widths and nothing of a
// conversation.
package labels

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// MaxName is the longest name kept, in characters.
const MaxName = 120

// MaxColumn is the widest column kept, in CSS pixels.
const MaxColumn = 4000

// Columns are the widths the user dragged the first two columns of the tab
// to, in CSS pixels; zero is the width the tab starts with.
type Columns struct {
	Sessions int `json:"sessions"`
	Tree     int `json:"tree"`
}

// clean puts each width into 0 … MaxColumn.
func (c Columns) clean() Columns {
	c.Sessions = min(max(c.Sessions, 0), MaxColumn)
	c.Tree = min(max(c.Tree, 0), MaxColumn)
	return c
}

// Label is what the user set for one session. Hidden is the time of the
// session's newest request when the user hid it; the session stays hidden
// until a newer request arrives.
type Label struct {
	Name   string    `json:"name,omitempty"`
	Hidden time.Time `json:"hidden,omitzero"`
}

// Hides tells whether the label hides a session whose newest request is at
// last.
func (l Label) Hides(last time.Time) bool {
	return !l.Hidden.IsZero() && !last.After(l.Hidden)
}

type file struct {
	Version  int              `json:"version"`
	Language string           `json:"language,omitempty"`
	Columns  Columns          `json:"columns,omitzero"`
	Sessions map[string]Label `json:"sessions"`
}

// Book holds the labels and writes every change through to its file.
type Book struct {
	path string
	mu   sync.Mutex
	m    map[string]Label
	lang string
	cols Columns
}

// DefaultPath is sessions.json in cpa-wiretap's directory below
// $XDG_STATE_HOME, by default ~/.local/state.
func DefaultPath() (string, error) {
	dir := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(dir) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(dir, "cpa-wiretap", "sessions.json"), nil
}

// Open reads the book at path; a missing file is an empty book. An
// unreadable file is an error rather than an empty book, so the next change
// cannot overwrite names the user gave. An empty path keeps the book in
// memory only.
func Open(path string) (*Book, error) {
	b := &Book{path: path, m: map[string]Label{}}
	if path == "" {
		return b, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for id, l := range f.Sessions {
		if l != (Label{}) {
			b.m[id] = l
		}
	}
	b.lang = f.Language
	b.cols = f.Columns.clean()
	return b, nil
}

// Path is the file of the book, empty when it lives in memory only.
func (b *Book) Path() string { return b.path }

// Language is the tag of the language the user chose for the tab, empty
// when the tab follows the browser.
func (b *Book) Language() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.lang
}

// SetLanguage keeps the language the user chose, empty for the browser's,
// and writes the book. When the write fails the change is undone.
func (b *Book) SetLanguage(tag string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	old := b.lang
	b.lang = tag
	if err := b.save(); err != nil {
		b.lang = old
		return err
	}
	return nil
}

// Columns returns the widths of the columns, zero where the user kept the
// tab's own.
func (b *Book) Columns() Columns {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cols
}

// SetColumns keeps the widths of the columns, each put into 0 … MaxColumn,
// writes the book and returns what it kept. When the write fails the change
// is undone.
func (b *Book) SetColumns(c Columns) (Columns, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	old := b.cols
	b.cols = c.clean()
	if err := b.save(); err != nil {
		b.cols = old
		return old, err
	}
	return b.cols, nil
}

// Get returns the label of a session, the zero label when it has none.
func (b *Book) Get(id string) Label {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.m[id]
}

// All returns a copy of every label.
func (b *Book) All() map[string]Label {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make(map[string]Label, len(b.m))
	for id, l := range b.m {
		out[id] = l
	}
	return out
}

// Update changes the label of a session and writes the book; a label left
// empty is removed. When the write fails the change is undone.
func (b *Book) Update(id string, change func(*Label)) (Label, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	old, had := b.m[id]
	l := old
	change(&l)
	l.Name = CleanName(l.Name)
	if l == (Label{}) {
		delete(b.m, id)
	} else {
		b.m[id] = l
	}
	if err := b.save(); err != nil {
		if had {
			b.m[id] = old
		} else {
			delete(b.m, id)
		}
		return old, err
	}
	return l, nil
}

// CleanName folds runs of white space and control characters into single
// spaces and cuts the name to MaxName characters.
func CleanName(name string) string {
	name = strings.Join(strings.FieldsFunc(name, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	if utf8.RuneCountInString(name) > MaxName {
		name = string([]rune(name)[:MaxName])
	}
	return strings.TrimSpace(name)
}

// save writes the book to a temporary file next to it and renames that over
// the old one, so a crash leaves either the old or the new book.
func (b *Book) save() error {
	if b.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(file{Version: 1, Language: b.lang, Columns: b.cols, Sessions: b.m}, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(b.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sessions-*.json")
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), b.path); err != nil {
		return err
	}
	done = true
	return nil
}
