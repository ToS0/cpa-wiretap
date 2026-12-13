package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/audit"
	"github.com/ToS0/cpa-wiretap/internal/labels"
	"github.com/ToS0/cpa-wiretap/internal/msg"
	"github.com/ToS0/cpa-wiretap/internal/store"
	"github.com/ToS0/cpa-wiretap/internal/words"
)

// csp lets scripts, styles and connections come only from this server and
// allows no inline code; whatever slips through DOMPurify can neither run
// nor send anything elsewhere.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

const heartbeat = 20 * time.Second

// placesLimit bounds the places listed for one original.
const placesLimit = 100

// Server serves the tab. Only the loopback interface, only with the token:
// the URL carries it once, after that a cookie that holds it. Behind this
// server stands an ssh account with sudo on the server.
type Server struct {
	app    *App
	hub    *Hub
	static fs.FS
	labels *labels.Book
	words  *words.Dict
	token  string
	port   string
	cookie string

	mu   sync.Mutex
	lang string // language for this run, ahead of the saved one; see OverrideLanguage
}

// SetWords gives the list of replacements a dictionary check; without one
// no original is marked as a word.
func (s *Server) SetWords(d *words.Dict) { s.words = d }

// New returns a server for app with the files of the tab in static and the
// names and hidden marks of sessions in book.
func New(app *App, hub *Hub, static fs.FS, book *labels.Book) (*Server, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	return &Server{app: app, hub: hub, static: static, labels: book, token: hex.EncodeToString(raw)}, nil
}

// Listen opens addr, which must be a loopback address, and returns the URL
// that opens the tab.
func (s *Server) Listen(addr string) (net.Listener, string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() || ip.To4() == nil {
		return nil, "", fmt.Errorf("address %s: only 127.0.0.0/8 is allowed", addr)
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, "", err
	}
	_, s.port, _ = net.SplitHostPort(ln.Addr().String())
	s.cookie = "cpa_wiretap_" + s.port
	return ln, "http://" + ln.Addr().String() + "/?t=" + s.token, nil
}

// Serve runs until ctx ends; open event streams end with it.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Handler is the whole site behind the guard.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.index)
	mux.Handle("GET /static/", http.StripPrefix("/static/", noDirs(http.FileServerFS(s.static))))
	mux.HandleFunc("GET /api/events", s.events)
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.app.Status()) })
	mux.HandleFunc("GET /api/sessions", s.sessions)
	mux.HandleFunc("POST /api/session", s.label)
	mux.HandleFunc("GET /api/strand", s.strand)
	mux.HandleFunc("GET /api/turn", s.turn)
	mux.HandleFunc("GET /api/block", s.block)
	mux.HandleFunc("GET /api/search", s.search)
	mux.HandleFunc("GET /api/plain", s.plain)
	mux.HandleFunc("POST /api/switch", s.setSwitch)
	mux.HandleFunc("POST /api/purge", s.purge)
	mux.HandleFunc("POST /api/load", s.load)
	mux.HandleFunc("GET /api/replacements", s.replacements)
	mux.HandleFunc("GET /api/replacements/places", s.places)
	mux.HandleFunc("GET /api/replacements/export", s.exportReplacements)
	mux.HandleFunc("GET /api/locales", s.getLocales)
	mux.HandleFunc("POST /api/language", s.setLanguage)
	mux.HandleFunc("GET /api/columns", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.labels.Columns()) })
	mux.HandleFunc("POST /api/columns", s.setColumns)
	return s.guard(mux)
}

func (s *Server) hostOK(host string) bool {
	return host == "127.0.0.1:"+s.port || host == "localhost:"+s.port
}

func (s *Server) cookieOK(r *http.Request) bool {
	c, err := r.Cookie(s.cookie)
	return err == nil && subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.token)) == 1
}

func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		if !s.hostOK(r.Host) {
			http.Error(w, "unknown host", http.StatusMisdirectedRequest)
			return
		}
		if r.URL.Path == "/" && r.URL.Query().Has("t") {
			if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("t")), []byte(s.token)) != 1 {
				http.Error(w, "Invalid token. The terminal shows the address with the valid token.", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: s.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if !s.cookieOK(r) {
			http.Error(w, "No access. The terminal shows the address with the token.", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("Origin") != "http://"+r.Host || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "request refused", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		}
		next.ServeHTTP(w, r)
	})
}

// noDirs refuses directory listings.
func noDirs(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "" || strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	page, err := fs.ReadFile(s.static, "index.html")
	if err != nil {
		http.Error(w, "index.html missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

// writeError sends err as {"error": text}. A msg.Msg adds its key and
// parameters, so the tab can say it in the user's language; text stays
// the English fallback.
func writeError(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	body := map[string]any{"error": err.Error()}
	var m *msg.Msg
	if errors.As(err, &m) {
		body["key"] = m.Key
		if len(m.Args) > 0 {
			body["args"] = m.Args
		}
	}
	_ = json.NewEncoder(w).Encode(body)
}

// locale is one language file of the tab: its tag, from the file name,
// and its name in itself, from _meta.name.
type locale struct {
	Tag  string `json:"tag"`
	Name string `json:"name"`
}

// locales lists the language files in i18n/ of the static files, sorted
// by tag. A file without _meta.name is not offered.
func (s *Server) locales() []locale {
	paths, _ := fs.Glob(s.static, "i18n/*.json")
	out := []locale{}
	for _, p := range paths {
		raw, err := fs.ReadFile(s.static, p)
		if err != nil {
			continue
		}
		var f struct {
			Meta struct {
				Name string `json:"name"`
			} `json:"_meta"`
		}
		if json.Unmarshal(raw, &f) != nil || f.Meta.Name == "" {
			continue
		}
		out = append(out, locale{Tag: strings.TrimSuffix(path.Base(p), ".json"), Name: f.Meta.Name})
	}
	return out
}

// checkLocale says whether tag has a language file.
func (s *Server) checkLocale(tag string) error {
	all := s.locales()
	tags := make([]string, len(all))
	for i, l := range all {
		if l.Tag == tag {
			return nil
		}
		tags[i] = l.Tag
	}
	return msg.New("error.language_unknown", msg.Args{"tag": tag, "available": strings.Join(tags, ", ")})
}

// OverrideLanguage sets the language of the tab for this run, ahead of the
// one saved in the state file, until the user picks one in the tab.
func (s *Server) OverrideLanguage(tag string) error {
	if err := s.checkLocale(tag); err != nil {
		return err
	}
	s.mu.Lock()
	s.lang = tag
	s.mu.Unlock()
	return nil
}

// language is the tag the tab should use, empty to follow the browser.
func (s *Server) language() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lang != "" {
		return s.lang
	}
	return s.labels.Language()
}

func (s *Server) getLocales(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"available": s.locales(), "chosen": s.language()})
}

// setLanguage saves the language the user picked in the tab; an empty one
// means the browser's. It ends an override from the command line.
func (s *Server) setLanguage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Language string `json:"language"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if body.Language != "" {
		if err := s.checkLocale(body.Language); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	if err := s.labels.SetLanguage(body.Language); err != nil {
		writeError(w, http.StatusInternalServerError, msg.New("error.not_saved", msg.Args{"reason": err.Error()}))
		return
	}
	s.mu.Lock()
	s.lang = ""
	s.mu.Unlock()
	writeJSON(w, map[string]string{"chosen": body.Language})
}

// setColumns saves the widths the user dragged the columns of the tab to
// and answers with what the state file kept.
func (s *Server) setColumns(w http.ResponseWriter, r *http.Request) {
	var c labels.Columns
	if err := readJSON(r, &c); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	kept, err := s.labels.SetColumns(c)
	if err != nil {
		writeError(w, http.StatusInternalServerError, msg.New("error.not_saved", msg.Args{"reason": err.Error()}))
		return
	}
	writeJSON(w, kept)
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// events is the stream of notifications. Its first message tells the tab
// to load everything; so does every reconnect.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}
	ch := s.hub.Subscribe()
	defer s.hub.Unsubscribe(ch)
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("X-Accel-Buffering", "no")
	_, _ = fmt.Fprint(w, "retry: 2000\n\ndata: {\"kind\":\"hello\"}\n\n")
	flusher.Flush()
	tick := time.NewTicker(heartbeat)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
		case msg, open := <-ch:
			if !open {
				return
			}
			_, _ = fmt.Fprintf(w, "data: %s\n\n", msg)
		}
		flusher.Flush()
	}
}

// sessionItem is a session of the side bar with what the user set for it.
type sessionItem struct {
	store.SessionView
	Name   string `json:"name,omitempty"`
	Hidden bool   `json:"hidden,omitempty"`
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request) {
	views := s.app.Store().Sessions()
	all := s.labels.All()
	out := make([]sessionItem, len(views))
	for i, v := range views {
		l := all[v.ID]
		out[i] = sessionItem{SessionView: v, Name: l.Name, Hidden: l.Hides(v.Last)}
	}
	writeJSON(w, out)
}

// label renames a session, hides it or shows it again. A field left out
// stays as it is; an empty name gives the session its project name back.
func (s *Server) label(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID     string  `json:"id"`
		Name   *string `json:"name"`
		Hidden *bool   `json:"hidden"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	last, ok := s.app.Store().SessionLast(body.ID)
	if !ok {
		writeError(w, http.StatusNotFound, msg.New("error.session_unknown", nil))
		return
	}
	l, err := s.labels.Update(body.ID, func(l *labels.Label) {
		if body.Name != nil {
			l.Name = *body.Name
		}
		if body.Hidden != nil {
			l.Hidden = time.Time{}
			if *body.Hidden {
				l.Hidden = last
			}
		}
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, msg.New("error.not_saved", msg.Args{"reason": err.Error()}))
		return
	}
	s.hub.Publish([]store.Update{{Kind: "sessions"}})
	writeJSON(w, sessionLabel{Name: l.Name, Hidden: l.Hides(last)})
}

type sessionLabel struct {
	Name   string `json:"name"`
	Hidden bool   `json:"hidden"`
}

// hidden are the sessions the user hid, except the one named in keep.
func (s *Server) hidden(keep string) map[string]bool {
	out := map[string]bool{}
	st := s.app.Store()
	for id, l := range s.labels.All() {
		if id == keep || l.Hidden.IsZero() {
			continue
		}
		if last, ok := st.SessionLast(id); ok && l.Hides(last) {
			out[id] = true
		}
	}
	return out
}

func (s *Server) strand(w http.ResponseWriter, r *http.Request) {
	turns := s.app.Store().Thread(r.URL.Query().Get("id"))
	if turns == nil {
		writeError(w, http.StatusNotFound, msg.New("error.thread_unknown", nil))
		return
	}
	writeJSON(w, turns)
}

func (s *Server) turn(w http.ResponseWriter, r *http.Request) {
	t, ok := s.app.Store().Turn(r.URL.Query().Get("req"))
	if !ok {
		writeError(w, http.StatusNotFound, msg.New("error.request_unknown", nil))
		return
	}
	writeJSON(w, t)
}

func (s *Server) block(w http.ResponseWriter, r *http.Request) {
	text, ok := s.app.Store().Block(r.URL.Query().Get("id"))
	if !ok {
		writeError(w, http.StatusNotFound, msg.New("error.block_unknown", nil))
		return
	}
	writeJSON(w, map[string]string{"text": text})
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit <= 0 || limit > 1000 {
		limit = 200
	}
	f := store.Filter{Session: q.Get("session"), Role: q.Get("role"), Tool: q.Get("tool"), Except: s.hidden(q.Get("session"))}
	hits := s.app.Store().Search(q.Get("q"), f, limit)
	if hits == nil {
		hits = []store.Hit{}
	}
	writeJSON(w, hits)
}

// replacements is the list of replacements from the audit log, for the
// session in ?session= or for all. Without the audit log it says so with
// on false.
func (s *Server) replacements(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.overview(r.URL.Query().Get("session")))
}

// overview builds the list of replacements for the session scope, or for
// all with an empty scope.
func (s *Server) overview(scope string) audit.Overview {
	book := s.app.Audit()
	if book == nil {
		return audit.Overview{Rows: []audit.Row{}, Unknown: []audit.Stray{}}
	}
	snap := book.Snapshot()
	sessions := s.app.Store().SessionsOf(snap.Reqs())
	var check func([]string) map[string]bool
	if s.words != nil {
		check = s.words.Check
	}
	ov := snap.Build(scope, func(req string) string { return sessions[req] }, check)
	ov.On = true
	if s.words != nil {
		ov.Words = s.words.Files()
	}
	return ov
}

// places finds the blocks of the loaded requests that hold one of the
// pseudonyms in ?p=, newest first, in the session of ?session= or in all.
func (s *Server) places(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var tokens []string
	for _, p := range q["p"] {
		if p = strings.TrimSpace(p); p != "" && !slices.Contains(tokens, p) {
			tokens = append(tokens, p)
		}
	}
	if len(tokens) == 0 || len(tokens) > 20 {
		writeError(w, http.StatusBadRequest, msg.New("error.places_count", msg.Args{"max": 20}))
		return
	}
	found := s.app.Store().Places(tokens, store.Filter{Session: q.Get("session")}, placesLimit)
	writeJSON(w, merge(found, tokens, placesLimit))
}

// merge joins the hits that Places found for tokens, newest first, each
// block once, at most limit.
func merge(found map[string][]store.Hit, tokens []string, limit int) []store.Hit {
	hits := []store.Hit{}
	seen := map[string]bool{}
	for _, p := range tokens {
		for _, h := range found[p] {
			if !seen[h.Block] {
				seen[h.Block] = true
				hits = append(hits, h)
			}
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].TS.After(hits[j].TS) })
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits
}

func (s *Server) plain(w http.ResponseWriter, r *http.Request) {
	p, err := s.app.Plain(r.URL.Query().Get("req"))
	if errors.Is(err, ErrNoLog) {
		writeError(w, http.StatusNotFound, err)
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, p)
}

func (s *Server) setSwitch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		On bool `json:"on"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.app.SetSwitch(r.Context(), body.On); err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, s.app.Status())
}

func (s *Server) purge(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Logs bool `json:"logs"`
		Wire bool `json:"wire"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.app.Purge(r.Context(), body.Logs, body.Wire); err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, s.app.Status())
}

func (s *Server) load(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := s.app.LoadWire(r.Context(), body.Name); err != nil {
		writeError(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, s.app.Status())
}
