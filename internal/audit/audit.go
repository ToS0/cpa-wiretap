// Package audit reads the audit log of the privacyfilter: which original it
// replaced by which pseudonym in which request, and which pseudonyms the
// return path swapped back. The lines hold the originals in clear text, so the
// book lives in memory only.
//
// The format is the one audit.go of the privacyfilter writes, one record per
// line, tab-separated, a value in Go quotes when it has a tab, a line break,
// a control character or space at either end:
//
//	time  request   id  format=…  session=…  body=…  out=…  distinct=…  table=…  kept=…
//	time  map       id  kind  original  pseudonym
//	time  restored  id  pseudonym  original  count
//	time  complete  id  outcome=…  stream=…  restored_distinct=…  restored_total=…
//	time  unknown   id  token  count
//
// A map line stands only for a row the request added to its conversation's
// table; a row of an earlier request shows in that request's block.
package audit

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Request is the head line of one forward pass: how many rows the table of
// its conversation held afterwards and how many of them it added, -1 where
// the line does not say.
type Request struct {
	Time     time.Time `json:"time"`
	Req      string    `json:"req"`
	Table    int       `json:"table"`
	Distinct int       `json:"distinct"`
}

// Map is one row a request added to the mapping table.
type Map struct {
	Time      time.Time `json:"time"`
	Req       string    `json:"req"`
	Kind      string    `json:"kind"`
	Original  string    `json:"original"`
	Pseudonym string    `json:"pseudonym"`
}

// Restored is a pseudonym the return path swapped back, with how often.
type Restored struct {
	Time      time.Time `json:"time"`
	Req       string    `json:"req"`
	Pseudonym string    `json:"pseudonym"`
	Original  string    `json:"original"`
	Count     int       `json:"count"`
}

// Unknown is a token in the shape of a pseudonym with no row behind it.
type Unknown struct {
	Time  time.Time `json:"time"`
	Req   string    `json:"req"`
	Token string    `json:"token"`
	Count int       `json:"count"`
}

// Counts sums up the book.
type Counts struct {
	Requests int `json:"requests"`
	Maps     int `json:"maps"`
	Restored int `json:"restored"`
	Unknown  int `json:"unknown"`
	Bad      int `json:"bad,omitempty"`
}

// Book collects the records of one reading of the audit log.
type Book struct {
	mu       sync.Mutex
	counts   Counts
	first    time.Time
	requests []Request
	maps     []Map
	restored []Restored
	unknown  []Unknown
}

// Add reads one line; a line it cannot read is counted and returned as error.
func (b *Book) Add(line string) error {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil
	}
	f := strings.Split(line, "\t")
	err := b.add(f)
	if err != nil {
		b.mu.Lock()
		b.counts.Bad++
		b.mu.Unlock()
		return fmt.Errorf("unreadable line in the audit log: %w", err)
	}
	return nil
}

func (b *Book) add(f []string) error {
	if len(f) < 3 {
		return fmt.Errorf("%d Felder", len(f))
	}
	ts, err := time.Parse(time.RFC3339, f[0])
	if err != nil {
		return err
	}
	req := f[2]
	b.mu.Lock()
	defer b.mu.Unlock()
	switch f[1] {
	case "request":
		b.counts.Requests++
		b.requests = append(b.requests, Request{Time: ts, Req: req, Table: number(f[3:], "table="), Distinct: number(f[3:], "distinct=")})
	case "complete":
	case "map":
		if len(f) != 6 {
			return fmt.Errorf("map with %d fields", len(f))
		}
		m := Map{Time: ts, Req: req, Kind: f[3], Original: value(f[4]), Pseudonym: value(f[5])}
		b.maps = append(b.maps, m)
		b.counts.Maps++
	case "restored":
		if len(f) != 6 {
			return fmt.Errorf("restored with %d fields", len(f))
		}
		n, err := strconv.Atoi(f[5])
		if err != nil {
			return err
		}
		b.restored = append(b.restored, Restored{Time: ts, Req: req, Pseudonym: value(f[3]), Original: value(f[4]), Count: n})
		b.counts.Restored++
	case "unknown":
		if len(f) != 5 {
			return fmt.Errorf("unknown with %d fields", len(f))
		}
		n, err := strconv.Atoi(f[4])
		if err != nil {
			return err
		}
		b.unknown = append(b.unknown, Unknown{Time: ts, Req: req, Token: value(f[3]), Count: n})
		b.counts.Unknown++
	default:
		return fmt.Errorf("Art %q", f[1])
	}
	if b.first.IsZero() {
		b.first = ts
	}
	return nil
}

// number reads the value of the field that begins with key, -1 when no
// field does or its value is no number.
func number(fields []string, key string) int {
	for _, f := range fields {
		if v, ok := strings.CutPrefix(f, key); ok {
			if n, err := strconv.Atoi(v); err == nil {
				return n
			}
		}
	}
	return -1
}

// value undoes the quoting of auditField; "" stands for an empty value.
func value(s string) string {
	if strings.HasPrefix(s, `"`) {
		if u, err := strconv.Unquote(s); err == nil {
			return u
		}
	}
	return s
}

// Counts returns the sums.
func (b *Book) Counts() Counts {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.counts
}

// Maps returns a copy of the rows.
func (b *Book) Maps() []Map {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Map(nil), b.maps...)
}

// Restored returns a copy of the restores.
func (b *Book) Restored() []Restored {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Restored(nil), b.restored...)
}

// Unknown returns a copy of the unknown tokens.
func (b *Book) Unknown() []Unknown {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Unknown(nil), b.unknown...)
}

// Pseudonyms returns every pseudonym the map and restored lines name, each
// once, in the order of the log.
func (b *Book) Pseudonyms() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, m := range b.maps {
		add(m.Pseudonym)
	}
	for _, r := range b.restored {
		add(r.Pseudonym)
	}
	return out
}

// Snapshot is a copy of everything a book holds. First is the time of the
// first line read, zero before it.
type Snapshot struct {
	First    time.Time
	Requests []Request
	Maps     []Map
	Restored []Restored
	Unknown  []Unknown
}

// Snapshot copies the book under one lock, so its parts fit together.
func (b *Book) Snapshot() Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	return Snapshot{
		First:    b.first,
		Requests: append([]Request(nil), b.requests...),
		Maps:     append([]Map(nil), b.maps...),
		Restored: append([]Restored(nil), b.restored...),
		Unknown:  append([]Unknown(nil), b.unknown...),
	}
}
