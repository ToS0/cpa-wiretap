package wire

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Options configure a Writer.
type Options struct {
	// Path of the current file, for example wiretap/wire.jsonl. Rotated files
	// lie next to it as wire-20261204T193000.jsonl.
	Path string
	// MaxSize rotates the current file before it would grow beyond it.
	MaxSize int64
	// MaxFiles is the number of files kept, the current one included.
	MaxFiles int
	// MaxAge deletes rotated files whose last write is older.
	MaxAge time.Duration
	// RotateEvery rotates a current file that has been open this long, so
	// that MaxAge can reach its content. Zero means 24 hours.
	RotateEvery time.Duration
	// Start returns the start event written at the head of every new file.
	Start func() Event
	// Now replaces time.Now in tests.
	Now func() time.Time
}

// Writer appends events to the wire log. It is not safe for concurrent use;
// the plugin has a single writing goroutine.
type Writer struct {
	opt    Options
	file   *os.File
	info   os.FileInfo
	size   int64
	opened time.Time
	have   map[string]struct{}
}

// Open opens or creates the current file with mode 0600 and prunes old ones.
func Open(opt Options) (*Writer, error) {
	if opt.Path == "" {
		return nil, errors.New("wire: no path")
	}
	if opt.RotateEvery <= 0 {
		opt.RotateEvery = 24 * time.Hour
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.MaxFiles < 1 {
		opt.MaxFiles = 1
	}
	w := &Writer{opt: opt}
	if err := os.MkdirAll(filepath.Dir(opt.Path), 0o700); err != nil {
		return nil, err
	}
	if err := w.open(); err != nil {
		return nil, err
	}
	w.prune()
	return w, nil
}

// open starts a fresh current file, or continues an existing one. Either way
// the writer has written no text into it yet as far as it knows, so every
// text is written again, and a start event marks the place.
func (w *Writer) open() error {
	f, err := os.OpenFile(w.opt.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.file, w.info, w.size = f, info, info.Size()
	w.opened = w.opt.Now()
	if w.size > 0 {
		w.opened = info.ModTime()
	}
	w.have = make(map[string]struct{})
	if w.opt.Start != nil {
		start := w.opt.Start()
		return w.append(lineOf(&start))
	}
	return nil
}

// check reopens the file when it was deleted, replaced or truncated from
// outside, for example by the purge of cpa-wiretap.
func (w *Writer) check() error {
	info, err := os.Stat(w.opt.Path)
	if err == nil && os.SameFile(info, w.info) && info.Size() >= w.size {
		return nil
	}
	w.file.Close()
	return w.open()
}

// Write appends one event.
func (w *Writer) Write(ev *Event) error {
	return w.WriteRequest(ev, nil, nil)
}

// WriteRequest appends the texts whose digests the current file lacks and
// then ev, in one write. texts and digests run in parallel; both may be nil.
// A digest counts as written only once its text is in the file.
func (w *Writer) WriteRequest(ev *Event, texts, digests []string) error {
	if len(texts) != len(digests) {
		return fmt.Errorf("wire: %d texts for %d digests", len(texts), len(digests))
	}
	if err := w.check(); err != nil {
		return err
	}
	block, fresh := w.render(ev, texts, digests)
	if w.size > 0 && (w.size+int64(len(block)) > w.opt.MaxSize || w.opt.Now().Sub(w.opened) >= w.opt.RotateEvery) {
		if err := w.rotate(); err != nil {
			return err
		}
		block, fresh = w.render(ev, texts, digests)
	}
	if err := w.append(block); err != nil {
		return err
	}
	for _, d := range fresh {
		w.have[d] = struct{}{}
	}
	return nil
}

func (w *Writer) render(ev *Event, texts, digests []string) ([]byte, []string) {
	var block []byte
	var fresh []string
	seen := map[string]bool{}
	for i, d := range digests {
		if _, ok := w.have[d]; ok || seen[d] {
			continue
		}
		seen[d] = true
		fresh = append(fresh, d)
		block = append(block, lineOf(&Event{TS: ev.TS, Ev: KindText, D: d, Text: texts[i]})...)
	}
	return append(block, lineOf(ev)...), fresh
}

func lineOf(ev *Event) []byte {
	ev.V = Version
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		raw, _ = json.Marshal(Event{V: Version, TS: ev.TS, Ev: ev.Ev, Req: ev.Req, Error: "marshal: " + err.Error()})
	}
	return append(raw, '\n')
}

func (w *Writer) append(block []byte) error {
	n, err := w.file.Write(block)
	w.size += int64(n)
	return err
}

// rotate renames the current file to its rotated name and opens a new one.
func (w *Writer) rotate() error {
	w.file.Close()
	if err := os.Rename(w.opt.Path, w.rotatedName()); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := w.open(); err != nil {
		return err
	}
	w.prune()
	return nil
}

func (w *Writer) rotatedName() string {
	dir, base, ext := splitPath(w.opt.Path)
	stamp := w.opt.Now().UTC().Format("20060102T150405")
	name := filepath.Join(dir, base+"-"+stamp+ext)
	for i := 1; ; i++ {
		if _, err := os.Stat(name); os.IsNotExist(err) {
			return name
		}
		name = filepath.Join(dir, fmt.Sprintf("%s-%s-%d%s", base, stamp, i, ext))
	}
}

// Rotated lists the rotated files that belong to path, oldest first.
func Rotated(path string) ([]string, error) {
	dir, base, ext := splitPath(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.Type().IsRegular() && strings.HasPrefix(name, base+"-") && strings.HasSuffix(name, ext) {
			out = append(out, filepath.Join(dir, name))
		}
	}
	sort.Strings(out)
	return out, nil
}

// prune deletes rotated files beyond MaxAge and beyond MaxFiles.
func (w *Writer) prune() {
	files, err := Rotated(w.opt.Path)
	if err != nil {
		return
	}
	now := w.opt.Now()
	var keep []string
	for _, f := range files {
		info, err := os.Stat(f)
		if err != nil {
			continue
		}
		if w.opt.MaxAge > 0 && now.Sub(info.ModTime()) > w.opt.MaxAge {
			os.Remove(f)
			continue
		}
		keep = append(keep, f)
	}
	for len(keep) > w.opt.MaxFiles-1 {
		os.Remove(keep[0])
		keep = keep[1:]
	}
}

// Close closes the current file.
func (w *Writer) Close() error {
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func splitPath(path string) (dir, base, ext string) {
	dir = filepath.Dir(path)
	name := filepath.Base(path)
	ext = filepath.Ext(name)
	return dir, strings.TrimSuffix(name, ext), ext
}
