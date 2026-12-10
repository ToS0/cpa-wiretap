package wire

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Decoder reads events line by line. Lines may be many megabytes long.
type Decoder struct {
	r    *bufio.Reader
	line int
	off  int64
}

// Offset is the number of bytes of the input the events returned so far
// took up, newlines included.
func (d *Decoder) Offset() int64 { return d.off }

// NewDecoder reads from r.
func NewDecoder(r io.Reader) *Decoder {
	return &Decoder{r: bufio.NewReaderSize(r, 1<<20)}
}

// Next returns the next event. A line that is not a valid event is skipped
// with an error that names its number, so the caller may go on; io.EOF ends
// the input. Next blocks until a line is complete; only at the end of the
// input can a line lack its newline, and it is decoded as it is.
func (d *Decoder) Next() (Event, error) {
	raw, err := d.r.ReadBytes('\n')
	if len(raw) == 0 && err != nil {
		return Event{}, err
	}
	d.off += int64(len(raw))
	d.line++
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return d.Next()
	}
	var ev Event
	if errDecode := json.Unmarshal(raw, &ev); errDecode != nil {
		return Event{}, fmt.Errorf("line %d: %w: %w", d.line, ErrLine, errDecode)
	}
	if ev.V != Version {
		return ev, fmt.Errorf("line %d: %w: format version %d, want %d", d.line, ErrLine, ev.V, Version)
	}
	return ev, nil
}

// ErrLine marks an error of a single line; the reader may skip it and go on.
// Any other error of Next ends the input.
var ErrLine = errors.New("bad line")

// Book holds the texts of a file by digest, filled from text events.
type Book map[string]string

// Add stores the text of a text event; other events are ignored.
func (b Book) Add(ev *Event) {
	if ev.Ev == KindText {
		b[ev.D] = ev.Text
	}
}

// Resolve returns the texts of a request's positions; a digest without text
// yields "" and ok false.
func (b Book) Resolve(digests []string) ([]string, bool) {
	out := make([]string, len(digests))
	ok := true
	for i, d := range digests {
		t, found := b[d]
		out[i] = t
		ok = ok && found
	}
	return out, ok
}
