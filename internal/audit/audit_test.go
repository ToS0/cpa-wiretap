package audit

import (
	"testing"
	"time"
)

func TestBook(t *testing.T) {
	var b Book
	lines := []string{
		"2026-12-05T18:00:00Z\trequest\treq-1\tformat=claude\tsession=metadata\tbody=900\tout=880\tdistinct=2\ttable=2\tkept=0",
		"2026-12-05T18:00:00Z\tmap\treq-1\thost\tlaborhost7\th-eins",
		"2026-12-05T18:00:00Z\tmap\treq-1\tperson\t\" Erika Muster\"\tp-zwei",
		"2026-12-05T18:00:03Z\trestored\treq-1\th-eins\tlaborhost7\t3",
		"2026-12-05T18:00:03Z\tunknown\treq-1\th-erfunden\t1",
		"2026-12-05T18:00:03Z\tcomplete\treq-1\toutcome=ok\tstream=true\trestored_distinct=1\trestored_total=3",
		"",
	}
	for _, l := range lines {
		if err := b.Add(l + "\n"); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
	}
	if c := b.Counts(); c != (Counts{Requests: 1, Maps: 2, Restored: 1, Unknown: 1}) {
		t.Fatalf("counts %+v", c)
	}
	maps := b.Maps()
	if maps[0].Original != "laborhost7" || maps[0].Pseudonym != "h-eins" || maps[0].Kind != "host" || maps[0].Req != "req-1" {
		t.Fatalf("map %+v", maps[0])
	}
	if maps[1].Original != " Erika Muster" {
		t.Fatalf("quoted value %q", maps[1].Original)
	}
	if r := b.Restored()[0]; r.Pseudonym != "h-eins" || r.Original != "laborhost7" || r.Count != 3 {
		t.Fatalf("restored %+v", r)
	}
	if u := b.Unknown()[0]; u.Token != "h-erfunden" || u.Count != 1 {
		t.Fatalf("unknown %+v", u)
	}
	if p := b.Pseudonyms(); len(p) != 2 || p[0] != "h-eins" || p[1] != "p-zwei" {
		t.Fatalf("pseudonyms %q", p)
	}
	snap := b.Snapshot()
	if !snap.First.Equal(time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)) || len(snap.Maps) != 2 {
		t.Fatalf("snapshot %+v", snap)
	}
	if r := snap.Requests[0]; r.Req != "req-1" || r.Table != 2 || r.Distinct != 2 {
		t.Fatalf("request %+v", r)
	}
	if err := b.Add("2026-12-05T18:01:00Z\trequest\treq-2\tformat=claude"); err != nil || b.Snapshot().Requests[1].Table != -1 {
		t.Fatalf("request without table: %v %+v", err, b.Snapshot().Requests)
	}
	for _, bad := range []string{"kaputt", "2026-12-05T18:00:00Z\tmap\treq-1\thost", "gestern\tmap\tr\tk\to\tp", "2026-12-05T18:00:00Z\tneu\treq-1"} {
		if b.Add(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if b.Counts().Bad != 4 {
		t.Fatalf("bad %d", b.Counts().Bad)
	}
}
