package audit

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func overviewBook(t *testing.T) Snapshot {
	t.Helper()
	var b Book
	lines := []string{
		// session A: two rows of its table come from before the audit log,
		// one of them shows on the way back
		"2026-12-06T10:00:00Z\trequest\ta1\tformat=claude\tsession=metadata\tbody=1\tout=1\tdistinct=2\ttable=3\tkept=0",
		"2026-12-06T10:00:00Z\tmap\ta1\thost\tatlas\th-aaa",
		"2026-12-06T10:00:00Z\tmap\ta1\tpath_segment\tevents\td-bbb",
		"2026-12-06T10:01:00Z\trequest\ta2\tformat=claude\tsession=metadata\tbody=1\tout=1\tdistinct=1\ttable=5\tkept=0",
		"2026-12-06T10:01:00Z\tmap\ta2\tsecret\tsk-geheim123\tPF_ccc",
		"2026-12-06T10:01:05Z\trestored\ta2\th-ddd\taltname\t2",
		"2026-12-06T10:01:05Z\tcomplete\ta2\toutcome=succeeded\tstream=true\trestored_distinct=1\trestored_total=2",
		// session B: the same original under the pseudonym of its own salt
		"2026-12-06T10:02:00Z\trequest\tb1\tformat=claude\tsession=metadata\tbody=1\tout=1\tdistinct=1\ttable=1\tkept=0",
		"2026-12-06T10:02:00Z\tmap\tb1\thost\tatlas\th-eee",
		"2026-12-06T10:02:04Z\tunknown\tb1\th-fff\t2",
		// a request the wire log does not know
		"2026-12-06T10:03:00Z\tmap\tx1\thost\tzzz\th-ggg",
	}
	for _, l := range lines {
		if err := b.Add(l); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
	}
	return b.Snapshot()
}

func sessionOf(req string) string {
	return map[string]string{"a1": "A", "a2": "A", "b1": "B"}[req]
}

func TestOverviewAll(t *testing.T) {
	snap := overviewBook(t)
	var asked []string
	words := func(list []string) map[string]bool {
		asked = append(asked, list...)
		return map[string]bool{"atlas": true, "events": true}
	}
	ov := snap.Build("", sessionOf, words)
	var order []string
	for _, r := range ov.Rows {
		order = append(order, r.Original+"|"+strings.Join(r.Pseudonyms, ","))
	}
	want := []string{"atlas|h-aaa,h-eee", "events|d-bbb", "altname|h-ddd", "zzz|h-ggg", "|PF_ccc"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("rows %v, want %v", order, want)
	}
	atlas := ov.Rows[0]
	if !atlas.Word || atlas.Kind != "host" || !reflect.DeepEqual(atlas.Sessions, []string{"A", "B"}) || atlas.Older {
		t.Fatalf("atlas %+v", atlas)
	}
	if alt := ov.Rows[2]; !alt.Older || alt.Restored != 2 || alt.Word || alt.Kind != "" {
		t.Fatalf("altname %+v", alt)
	}
	if z := ov.Rows[3]; !reflect.DeepEqual(z.Sessions, []string{""}) {
		t.Fatalf("zzz sessions %q", z.Sessions)
	}
	if s := ov.Rows[4]; s.Kind != SecretKind || s.Secret != len("sk-geheim123") || s.Original != "" {
		t.Fatalf("secret %+v", s)
	}
	if slices.Contains(asked, "sk-geheim123") {
		t.Fatal("the secret went to the word check")
	}
	raw, _ := json.Marshal(ov)
	if strings.Contains(string(raw), "geheim") {
		t.Fatalf("the secret is in the JSON: %s", raw)
	}
	// A: table 5, known atlas, events, the secret and altname from the way back
	if ov.Missing != 1 || ov.Counted != 2 {
		t.Fatalf("missing %d of %d sessions", ov.Missing, ov.Counted)
	}
	if !ov.Since.Equal(snap.First) {
		t.Fatalf("since %v", ov.Since)
	}
	if len(ov.Unknown) != 1 || ov.Unknown[0].Token != "h-fff" || ov.Unknown[0].Count != 2 || !reflect.DeepEqual(ov.Unknown[0].Sessions, []string{"B"}) {
		t.Fatalf("unknown %+v", ov.Unknown)
	}
}

func TestOverviewScope(t *testing.T) {
	snap := overviewBook(t)
	b := snap.Build("B", sessionOf, nil)
	if len(b.Rows) != 1 || b.Rows[0].Original != "atlas" || !reflect.DeepEqual(b.Rows[0].Pseudonyms, []string{"h-eee"}) || b.Rows[0].Word {
		t.Fatalf("B rows %+v", b.Rows)
	}
	if b.Missing != 0 || b.Counted != 1 || len(b.Unknown) != 1 {
		t.Fatalf("B missing %d counted %d unknown %d", b.Missing, b.Counted, len(b.Unknown))
	}
	a := snap.Build("A", sessionOf, nil)
	if len(a.Rows) != 4 || a.Missing != 1 || a.Counted != 1 || len(a.Unknown) != 0 {
		t.Fatalf("A rows %d missing %d counted %d unknown %d", len(a.Rows), a.Missing, a.Counted, len(a.Unknown))
	}
	if empty := (Snapshot{}).Build("", sessionOf, nil); empty.Rows == nil || empty.Unknown == nil || empty.Missing != 0 {
		t.Fatalf("empty %+v", empty)
	}
}
