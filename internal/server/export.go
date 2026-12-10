package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/audit"
	"github.com/ToS0/cpa-wiretap/internal/store"
)

// The export is the list of replacements as a JSON file for an agent
// session that debugs the privacyfilter. The originals and the names of
// the sessions go in only on request: the agent session runs through the
// privacyfilter too, and what it recognised only by context, such as a
// path segment, a file name or a person, it may miss in a bare list. The
// places are the snippets as the model saw them, with pseudonyms.

const (
	exportFormat = "cpa-wiretap/replacements/1"
	exportPlaces = 3 // places per row unless ?places= says otherwise
)

// exportNotes explains the fields to whoever reads the file.
// It is in English whatever the language of the tab: an agent reads it.
var exportNotes = map[string]string{
	"about": "Replacements of the privacyfilter from its audit log, exported by cpa-wiretap. An original is what the privacyfilter replaced before upload, the pseudonym what the model saw instead. " +
		"Prefixes of pseudonyms: h- host, d- domain or path segment, f- file name, u- user, PF_ secret; people get ordinary names, IP and MAC addresses get addresses from ranges of their own.",
	"originals":          "true: the file holds the originals in plain text and the names of the sessions. false: rows[].original and sessions are missing.",
	"session":            "ID of the exported session; without the field, all sessions.",
	"words_only":         "true: only rows whose original is in the dictionary, and no entries under unknown.",
	"places_each":        "Most places per row.",
	"audit.on":           "false: cpa-wiretap ran with -no-audit, the list is empty.",
	"audit.since":        "First line of the audit log. It runs only while cpa-wiretap runs and starts afresh with every start.",
	"audit.missing":      "Mappings from before audit.since that the file lacks: per session the table size reported by the privacyfilter minus the known entries, summed over audit.counted sessions with requests since audit.since.",
	"audit.dictionaries": "Dictionaries behind rows[].word.",
	"rows[].original":    "Replaced text. Missing without originals and for secrets.",
	"rows[].secret":      "Length of a secret in characters; the original of a secret is never in the file.",
	"rows[].kind":        "Kind according to the privacyfilter: ipv4, ipv6, cidr, mac, email, host, domain, path_segment, filename, person, iban, url, uuid, hexid, fingerprint, serial, secret.",
	"rows[].word":        "The original is in one of the dictionaries, inflected forms included. This is a heuristic over endings, not an evaluation of the .aff rules. A hint that the privacyfilter replaces ordinary words as well.",
	"rows[].older":       "No map line since audit.since; the mapping is known only because the way back swapped the pseudonym back in an answer.",
	"rows[].pseudonyms":  "Pseudonyms of this original. The privacyfilter keeps a table per session, so one original can have several.",
	"rows[].sessions":    "IDs of the sessions; an empty entry means the request belongs to no loaded session.",
	"rows[].first":       "First line of the audit log for this original.",
	"rows[].restored":    "How often the way back swapped a pseudonym of this row back in answers of the model.",
	"rows[].places": "The newest places in the requests cpa-wiretap has loaded, older files of the wire log only after loading them. The snippet is as the model saw it, with pseudonyms. " +
		"kind: kind of block (tools, system, user, assistant, reminder, thinking, tool_use, tool_result, media, json); role: user or assistant; tool: the tool for tool_use and tool_result; harness: kind of harness attachment; " +
		"req: ID of the request, by the source code the same as in the audit log, not checked with real data.",
	"unknown":  "Strings in the form of a pseudonym without a mapping: made up by the model, repeated with changes, or quoted from another conversation. count: how often the audit log reports them; last: most recently; places as for rows.",
	"sessions": "Names of the sessions by ID, only with originals, because project names can come from the plain text.",
}

type exportFile struct {
	Format     string            `json:"format"`
	Exported   time.Time         `json:"exported"`
	Session    string            `json:"session,omitempty"`
	WordsOnly  bool              `json:"words_only"`
	Originals  bool              `json:"originals"`
	PlacesEach int               `json:"places_each"`
	Notes      map[string]string `json:"notes"`
	Audit      exportAudit       `json:"audit"`
	Sessions   map[string]string `json:"sessions,omitempty"`
	Rows       []exportRow       `json:"rows"`
	Unknown    []exportStray     `json:"unknown"`
}

type exportAudit struct {
	On           bool      `json:"on"`
	Since        time.Time `json:"since,omitzero"`
	Missing      int       `json:"missing"`
	Counted      int       `json:"counted"`
	Dictionaries []string  `json:"dictionaries"`
}

type exportRow struct {
	audit.Row
	Places []exportPlace `json:"places"`
}

type exportStray struct {
	audit.Stray
	Places []exportPlace `json:"places"`
}

type exportPlace struct {
	TS      time.Time `json:"ts"`
	Session string    `json:"session"`
	Req     string    `json:"req"`
	Kind    string    `json:"kind"`
	Role    string    `json:"role,omitempty"`
	Tool    string    `json:"tool,omitempty"`
	Harness string    `json:"harness,omitempty"`
	Snippet string    `json:"snippet"`
}

// exportReplacements sends the list for ?session= (all when empty) as an
// attachment, so the browser saves it without a blob: URL, which the CSP
// would have to allow. ?words=1 keeps the dictionary words only,
// ?originals=1 adds the originals and the session names, ?places= sets the
// places per row.
func (s *Server) exportReplacements(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	each := exportPlaces
	if v := q.Get("places"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > placesLimit {
			writeError(w, http.StatusBadRequest, errors.New("places: 0 bis 100"))
			return
		}
		each = n
	}
	now := time.Now()
	f := exportFile{
		Format:     exportFormat,
		Exported:   now,
		Session:    q.Get("session"),
		WordsOnly:  q.Get("words") == "1",
		Originals:  q.Get("originals") == "1",
		PlacesEach: each,
		Notes:      exportNotes,
		Rows:       []exportRow{},
		Unknown:    []exportStray{},
	}
	ov := s.overview(f.Session)
	f.Audit = exportAudit{On: ov.On, Since: ov.Since, Missing: ov.Missing, Counted: ov.Counted, Dictionaries: ov.Words}
	if f.Audit.Dictionaries == nil {
		f.Audit.Dictionaries = []string{}
	}

	var tokens []string
	ids := map[string]bool{}
	for _, row := range ov.Rows {
		if f.WordsOnly && !row.Word {
			continue
		}
		if !f.Originals {
			row.Original = ""
		}
		f.Rows = append(f.Rows, exportRow{Row: row, Places: []exportPlace{}})
		tokens = append(tokens, row.Pseudonyms...)
		for _, id := range row.Sessions {
			ids[id] = true
		}
	}
	if !f.WordsOnly {
		for _, u := range ov.Unknown {
			f.Unknown = append(f.Unknown, exportStray{Stray: u, Places: []exportPlace{}})
			tokens = append(tokens, u.Token)
			for _, id := range u.Sessions {
				ids[id] = true
			}
		}
	}
	if each > 0 && len(tokens) > 0 {
		found := s.app.Store().Places(tokens, store.Filter{Session: f.Session}, each)
		for i := range f.Rows {
			f.Rows[i].Places = exportHits(merge(found, f.Rows[i].Pseudonyms, each))
		}
		for i := range f.Unknown {
			f.Unknown[i].Places = exportHits(merge(found, []string{f.Unknown[i].Token}, each))
		}
	}
	if f.Originals {
		f.Sessions = s.sessionNames(ids)
	}

	// without HTML escapes, so a snippet keeps <system-reminder> legible
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	scope := "all"
	if f.Session != "" {
		scope = fileSafe(f.Session, 8)
	}
	name := "replacements-" + scope + "-" + now.Format("20060102-1504")
	if f.Originals {
		name += "-originals"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.json"`)
	_, _ = w.Write(raw.Bytes())
}

func exportHits(hits []store.Hit) []exportPlace {
	out := make([]exportPlace, len(hits))
	for i, h := range hits {
		out[i] = exportPlace{TS: h.TS, Session: h.Session, Req: h.Req, Kind: h.Kind, Role: h.Role, Tool: h.Tool, Harness: h.Harness, Snippet: h.Snippet}
	}
	return out
}

// sessionNames gives the sessions in ids the name the side bar shows:
// the one the user chose, else the project; a session with neither is
// left out.
func (s *Server) sessionNames(ids map[string]bool) map[string]string {
	labels := s.labels.All()
	out := map[string]string{}
	for _, v := range s.app.Store().Sessions() {
		if !ids[v.ID] {
			continue
		}
		name := labels[v.ID].Name
		if name == "" {
			name = v.Project
		}
		if name != "" {
			out[v.ID] = name
		}
	}
	return out
}

// fileSafe keeps letters, digits, '-' and '_' of s, at most n of them, for
// a file name in a header.
func fileSafe(s string, n int) string {
	var b strings.Builder
	for _, c := range s {
		if b.Len() >= n {
			break
		}
		if c < 128 && (c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "session"
	}
	return b.String()
}
