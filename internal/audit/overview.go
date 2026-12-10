package audit

import (
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// SecretKind and SecretPrefix mark the rows of secrets: kind "secret" in a
// map line, "PF_" in front of the pseudonym (PrefixSecret in pseudo/render.go
// of the privacyfilter). The overview never hands their originals out, so a
// key cannot end up in a screenshot of the tab.
const (
	SecretKind   = "secret"
	SecretPrefix = "PF_"
)

// Overview is the list of replacements for one scope, one session or all.
//
// Missing counts rows the tables of the scope's sessions hold that the book
// knows nothing about, because the privacyfilter added them before the
// audit log was on. Counted is the number of sessions this rests on: those
// with a request line since Since. A session without one is not counted.
type Overview struct {
	On      bool      `json:"on"`
	Since   time.Time `json:"since,omitzero"`
	Missing int       `json:"missing"`
	Counted int       `json:"counted"`
	Rows    []Row     `json:"rows"`
	Unknown []Stray   `json:"unknown"`
	Words   []string  `json:"words,omitempty"` // the dictionaries behind Row.Word
}

// Row is one original with what became of it. Older says that no map line
// of the scope names it, only the way back: the row predates the audit log.
// A secret has no Original, only its length in Secret.
type Row struct {
	Original   string    `json:"original,omitempty"`
	Secret     int       `json:"secret,omitempty"`
	Kind       string    `json:"kind,omitempty"`
	Pseudonyms []string  `json:"pseudonyms"`
	Sessions   []string  `json:"sessions"`
	First      time.Time `json:"first"`
	Restored   int       `json:"restored"`
	Older      bool      `json:"older,omitempty"`
	Word       bool      `json:"word,omitempty"`
}

// Stray is a token in the shape of a pseudonym that no row stands behind.
type Stray struct {
	Token    string    `json:"token"`
	Count    int       `json:"count"`
	Sessions []string  `json:"sessions"`
	Last     time.Time `json:"last"`
}

// Reqs lists the request ids the snapshot names, each once.
func (s Snapshot) Reqs() []string {
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, r := range s.Requests {
		add(r.Req)
	}
	for _, m := range s.Maps {
		add(m.Req)
	}
	for _, r := range s.Restored {
		add(r.Req)
	}
	for _, u := range s.Unknown {
		add(u.Req)
	}
	return out
}

type rowAcc struct {
	row      Row
	mapped   bool
	pseudo   map[string]bool
	sessions map[string]bool
}

// Build sums the snapshot up for the session scope, for all sessions when
// scope is empty. sessionOf names the session of a request, "" when the
// wire log does not know it; such a request counts only for all sessions.
// words, when not nil, tells which originals are dictionary words.
func (s Snapshot) Build(scope string, sessionOf func(string) string, words func([]string) map[string]bool) Overview {
	ov := Overview{Since: s.First, Rows: []Row{}, Unknown: []Stray{}}
	in := func(req string) (string, bool) {
		sess := sessionOf(req)
		return sess, scope == "" || sess == scope
	}
	rows := map[string]*rowAcc{}
	get := func(original string, t time.Time) *rowAcc {
		a := rows[original]
		if a == nil {
			a = &rowAcc{row: Row{Original: original, First: t}, pseudo: map[string]bool{}, sessions: map[string]bool{}}
			rows[original] = a
		}
		if t.Before(a.row.First) {
			a.row.First = t
		}
		return a
	}
	// per session the rows of its table the book knows: kind and original
	// from map lines, the original alone from the way back
	mapped := map[string]map[string]bool{}
	mappedOriginal := map[string]map[string]bool{}
	restored := map[string]map[string]bool{}
	mark := func(m map[string]map[string]bool, sess, key string) {
		if m[sess] == nil {
			m[sess] = map[string]bool{}
		}
		m[sess][key] = true
	}
	for _, m := range s.Maps {
		sess, ok := in(m.Req)
		if !ok || m.Original == "" {
			continue
		}
		a := get(m.Original, m.Time)
		if a.row.Kind == "" {
			a.row.Kind = m.Kind
		}
		a.mapped = true
		a.pseudo[m.Pseudonym] = true
		a.sessions[sess] = true
		mark(mapped, sess, m.Kind+"\x00"+m.Original)
		mark(mappedOriginal, sess, m.Original)
	}
	for _, r := range s.Restored {
		sess, ok := in(r.Req)
		if !ok || r.Original == "" {
			continue
		}
		a := get(r.Original, r.Time)
		a.row.Restored += r.Count
		a.pseudo[r.Pseudonym] = true
		a.sessions[sess] = true
		mark(restored, sess, r.Original)
	}

	latest := map[string]Request{}
	for _, r := range s.Requests {
		sess, ok := in(r.Req)
		if !ok || sess == "" || r.Table < 0 {
			continue
		}
		if cur, seen := latest[sess]; !seen || !r.Time.Before(cur.Time) {
			latest[sess] = r
		}
	}
	for sess, r := range latest {
		known := len(mapped[sess])
		for original := range restored[sess] {
			if !mappedOriginal[sess][original] {
				known++
			}
		}
		if n := r.Table - known; n > 0 {
			ov.Missing += n
		}
	}
	ov.Counted = len(latest)

	var plain []string
	for _, a := range rows {
		a.row.Pseudonyms = keys(a.pseudo)
		a.row.Sessions = keys(a.sessions)
		a.row.Older = !a.mapped
		if a.row.Kind == SecretKind || hasPrefix(a.row.Pseudonyms, SecretPrefix) {
			a.row.Kind = SecretKind
			a.row.Secret = utf8.RuneCountInString(a.row.Original)
			a.row.Original = ""
		} else {
			plain = append(plain, a.row.Original)
		}
		ov.Rows = append(ov.Rows, a.row)
	}
	if words != nil && len(plain) > 0 {
		hit := words(plain)
		for i := range ov.Rows {
			ov.Rows[i].Word = ov.Rows[i].Original != "" && hit[ov.Rows[i].Original]
		}
	}
	sort.Slice(ov.Rows, func(i, j int) bool {
		a, b := ov.Rows[i], ov.Rows[j]
		if a.Word != b.Word {
			return a.Word
		}
		if (a.Secret > 0) != (b.Secret > 0) {
			return b.Secret > 0
		}
		if la, lb := strings.ToLower(a.Original), strings.ToLower(b.Original); la != lb {
			return la < lb
		}
		return strings.Join(a.Pseudonyms, " ") < strings.Join(b.Pseudonyms, " ")
	})

	type strayAcc struct {
		stray    Stray
		sessions map[string]bool
	}
	strays := map[string]*strayAcc{}
	for _, u := range s.Unknown {
		sess, ok := in(u.Req)
		if !ok {
			continue
		}
		a := strays[u.Token]
		if a == nil {
			a = &strayAcc{stray: Stray{Token: u.Token}, sessions: map[string]bool{}}
			strays[u.Token] = a
		}
		a.stray.Count += u.Count
		a.sessions[sess] = true
		if u.Time.After(a.stray.Last) {
			a.stray.Last = u.Time
		}
	}
	for _, a := range strays {
		a.stray.Sessions = keys(a.sessions)
		ov.Unknown = append(ov.Unknown, a.stray)
	}
	sort.Slice(ov.Unknown, func(i, j int) bool {
		if !ov.Unknown[i].Last.Equal(ov.Unknown[j].Last) {
			return ov.Unknown[i].Last.After(ov.Unknown[j].Last)
		}
		return ov.Unknown[i].Token < ov.Unknown[j].Token
	})
	return ov
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func hasPrefix(list []string, prefix string) bool {
	for _, s := range list {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}
