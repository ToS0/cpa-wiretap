// Package server is cpa-wiretap's process: it follows the files of a source
// into the store and serves the browser tab on the loopback interface.
package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/audit"
	"github.com/ToS0/cpa-wiretap/internal/hostlog"
	"github.com/ToS0/cpa-wiretap/internal/msg"
	"github.com/ToS0/cpa-wiretap/internal/pseudonym"
	"github.com/ToS0/cpa-wiretap/internal/source"
	"github.com/ToS0/cpa-wiretap/internal/store"
	"github.com/ToS0/cpa-wiretap/internal/wire"
)

const (
	statsEvery   = 10 * time.Second
	switchEvery  = time.Minute // the switch needs docker compose exec on the server
	fetchTimeout = 60 * time.Second
	autoFetches  = 2 // request-log files fetched at once for project names
)

// Waits around the audit log; variables for the tests.
var (
	auditWait    = 30 * time.Second // until the privacyfilter has created its file
	auditPoll    = 2 * time.Second
	auditSettle  = 3 * time.Second // from the container seeing the change to the host's reload
	auditRecheck = 5 * time.Second // after deleting, until a late writer would have written again

	replayIdle = 2 * time.Second // a pause that ends a replay still short of its size
)

// ErrNoLog says that the request log has no file for a request.
var ErrNoLog = msg.New("error.no_request_log", nil)

// Link is the state of one long-running connection.
type Link struct {
	Up    bool      `json:"up"`
	Error *msg.Msg  `json:"error,omitempty"`
	Since time.Time `json:"since"`
}

// Count sums up files.
type Count struct {
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
}

// WireFile is one file of the wire log.
type WireFile struct {
	source.File
	Current bool `json:"current"`
	Loaded  bool `json:"loaded"`
}

// Status is what the header of the tab shows.
type Status struct {
	Source    string         `json:"source"`
	Wire      Link           `json:"wire"`
	Watch     Link           `json:"watch"`
	Switch    *source.Switch `json:"switch,omitempty"`
	SwitchErr *msg.Msg       `json:"switch_error,omitempty"`
	StatsErr  *msg.Msg       `json:"stats_error,omitempty"`
	Logs      Count          `json:"logs"`
	WireLog   Count          `json:"wire_log"`
	WireFiles []WireFile     `json:"wire_files"`
	Checked   time.Time      `json:"checked"`
	Dropped   int            `json:"dropped"`
	Plugin    string         `json:"plugin,omitempty"`
	Run       string         `json:"run,omitempty"`
	Thinking  string         `json:"thinking,omitempty"`
	Busy      *msg.Msg       `json:"busy,omitempty"`
	BadLines  int            `json:"bad_lines,omitempty"`
	LastBad   string         `json:"last_bad,omitempty"`
	Audit     *AuditStatus   `json:"audit,omitempty"`
}

// AuditStatus is the state of the privacyfilter's audit log, which the app
// switches on at start and off at the end. On says the app's line is in the
// host configuration, Ready that the privacyfilter has created its file.
// NoFilter says the proxy runs without privacyfilter, which is no fault:
// there are no pseudonyms then and nothing to audit.
type AuditStatus struct {
	On       bool     `json:"on"`
	Ready    bool     `json:"ready"`
	NoFilter bool     `json:"no_filter,omitempty"`
	Error    *msg.Msg `json:"error,omitempty"`
	Files    Count    `json:"files"`
	audit.Counts
}

type fetch struct {
	done chan struct{}
	err  error
}

// App ties a source to the store.
type App struct {
	src  source.Source
	hub  *Hub
	st   atomic.Pointer[store.Store]
	book atomic.Pointer[audit.Book] // nil unless EnableAudit was called
	// quiet holds back the store's notifications while a new connection
	// replays the wire log up to where it stood; see consume.
	quiet atomic.Bool
	logf  func(string, ...any)
	kick  chan struct{}
	base  context.Context

	mu      sync.Mutex
	status  Status
	stats   source.Stats
	loaded  map[string]bool // rotated wire files in the current store
	tried   map[string]bool // request-log files fetched for project names
	fetches map[string]*fetch
	running int

	tabMu sync.Mutex
	tab   tableCache // see pseudonyms
}

// tableCache is the table of the pseudonyms of one book at its counts.
type tableCache struct {
	book   *audit.Book
	counts audit.Counts
	table  *pseudonym.Table
}

// NewApp returns an app on src that notifies hub; ctx bounds the fetches
// it starts on its own.
func NewApp(ctx context.Context, src source.Source, hub *Hub, logger *log.Logger) *App {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	a := &App{src: src, hub: hub, logf: logger.Printf, kick: make(chan struct{}, 1), base: ctx,
		loaded: map[string]bool{}, tried: map[string]bool{}, fetches: map[string]*fetch{}}
	a.status.Source = src.Describe()
	a.st.Store(a.makeStore())
	return a
}

// Store is the current store; a reconnect or a purge of the wire log
// replaces it.
func (a *App) Store() *store.Store { return a.st.Load() }

func (a *App) makeStore() *store.Store {
	st := store.New(a.publish)
	st.SetPseudonyms(a.pseudonyms)
	return st
}

// pseudonyms is the table of the pseudonyms the audit log names, nil
// without audit log. It is built anew when the book has grown or a new
// reading replaced it.
func (a *App) pseudonyms() *pseudonym.Table {
	b := a.Audit()
	if b == nil {
		return nil
	}
	c := b.Counts()
	a.tabMu.Lock()
	defer a.tabMu.Unlock()
	if a.tab.book != b || a.tab.counts != c {
		a.tab = tableCache{book: b, counts: c, table: pseudonym.NewTable(b.Pseudonyms())}
	}
	return a.tab.table
}

// reset replaces the store and tells the tabs to load everything anew.
func (a *App) reset() {
	a.newStore()
	a.hub.Publish([]store.Update{{Kind: "reset"}})
}

func (a *App) newStore() {
	a.st.Store(a.makeStore())
	a.mu.Lock()
	a.loaded = map[string]bool{}
	a.tried = map[string]bool{}
	a.status.BadLines, a.status.LastBad = 0, ""
	a.mu.Unlock()
}

// publish is the store's notify function.
func (a *App) publish(ups []store.Update) {
	if !a.quiet.Load() {
		a.hub.Publish(ups)
	}
}

// endReplay lets the store's notifications through again and has the tabs
// load the replayed store once, instead of one notification per event.
func (a *App) endReplay() {
	if a.quiet.CompareAndSwap(true, false) {
		a.hub.Publish([]store.Update{{Kind: "reset"}})
	}
}

// wireSize is the size of the current wire-log file, 0 when unknown.
func (a *App) wireSize(ctx context.Context) int64 {
	stats, err := a.src.Stats(ctx)
	if err != nil {
		return 0
	}
	for _, f := range stats.Wire {
		if f.Name == a.src.Current() {
			return f.Size
		}
	}
	return 0
}

func (a *App) notifyStatus() { a.hub.Publish([]store.Update{{Kind: "status"}}) }

// Run follows the source until ctx ends.
func (a *App) Run(ctx context.Context) {
	var wg sync.WaitGroup
	loops := []func(context.Context){a.followWire, a.watchLogs, a.poll}
	if a.Audit() != nil {
		loops = append(loops, a.runAudit)
	}
	for _, loop := range loops {
		wg.Add(1)
		go func() {
			defer wg.Done()
			loop(ctx)
		}()
	}
	wg.Wait()
}

func (a *App) setLink(which *Link, up bool, err error) {
	a.mu.Lock()
	changed := which.Up != up
	which.Up, which.Error = up, msg.Of(err)
	if changed || which.Since.IsZero() {
		which.Since = time.Now()
	}
	a.mu.Unlock()
	a.notifyStatus()
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// followWire reads the current wire log from its start. Every connection
// begins with a fresh store, because the stream repeats the whole file; the
// tabs keep what they show until the store has caught up.
func (a *App) followWire(ctx context.Context) {
	backoff := time.Second
	first := true
	for ctx.Err() == nil {
		if !first {
			a.newStore()
		}
		first = false
		started := time.Now()
		upTo := a.wireSize(ctx)
		rc, err := a.src.Wire(ctx)
		if err == nil {
			a.setLink(&a.status.Wire, true, nil)
			err = a.consume(rc, upTo)
			rc.Close()
		}
		a.endReplay()
		if ctx.Err() != nil {
			return
		}
		a.logf("wire log: %v", err)
		a.setLink(&a.status.Wire, false, err)
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		if !sleep(ctx, backoff) {
			return
		}
		backoff = min(2*backoff, 30*time.Second)
	}
}

// consume applies the events of a stream. The first upTo bytes are what the
// file held when the connection began: a replay of the past, which the
// store takes without notifying the tabs, one notification per chunk would
// overrun them. Once past it, or when the stream pauses for replayIdle while
// still behind, say after the file was cut, the tabs load everything once.
func (a *App) consume(r io.Reader, upTo int64) error {
	dec := wire.NewDecoder(r)
	var idle *time.Timer
	if upTo > 0 {
		a.quiet.Store(true)
		idle = time.AfterFunc(replayIdle, a.endReplay)
		defer idle.Stop()
	}
	for {
		ev, err := dec.Next()
		switch {
		case errors.Is(err, wire.ErrLine):
			a.mu.Lock()
			a.status.BadLines++
			a.status.LastBad = err.Error()
			a.mu.Unlock()
			continue
		case err == io.EOF:
			return errors.New("stream ended")
		case err != nil:
			return err
		}
		a.Store().Apply(ev)
		if ev.Ev == wire.KindStart || ev.Ev == wire.KindDropped {
			a.notifyStatus()
		}
		if idle != nil {
			if dec.Offset() >= upTo || !a.quiet.Load() {
				idle.Stop()
				idle = nil
				a.endReplay()
			} else {
				idle.Reset(replayIdle)
			}
		}
	}
}

func (a *App) watchLogs(ctx context.Context) {
	backoff := 2 * time.Second
	for ctx.Err() == nil {
		a.setLink(&a.status.Watch, true, nil)
		err := a.src.WatchLogs(ctx, func(name string) {
			a.Store().AddLogName(name)
			select {
			case a.kick <- struct{}{}:
			default:
			}
		})
		if ctx.Err() != nil {
			return
		}
		a.logf("request log watch: %v", err)
		a.setLink(&a.status.Watch, false, err)
		if !sleep(ctx, backoff) {
			return
		}
		backoff = min(2*backoff, time.Minute)
	}
}

// poll refreshes the file lists every statsEvery and a second after a new
// request-log file, the switch at most every switchEvery.
func (a *App) poll(ctx context.Context) {
	ticker := time.NewTicker(statsEvery)
	defer ticker.Stop()
	var lastSwitch time.Time
	for {
		withSwitch := time.Since(lastSwitch) >= switchEvery
		if withSwitch {
			lastSwitch = time.Now()
		}
		a.refresh(ctx, withSwitch)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-a.kick:
			if !sleep(ctx, time.Second) {
				return
			}
		}
	}
}

// refresh reads the file lists, and the switch when asked, and fetches the
// request-log files wanted for project names.
func (a *App) refresh(ctx context.Context, withSwitch bool) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	stats, err := a.src.Stats(ctx)
	var sw source.Switch
	var swErr error
	if withSwitch {
		sw, swErr = a.src.Switch(ctx)
	}
	st := a.Store()
	if err == nil {
		for _, f := range stats.Logs {
			st.AddLogName(f.Name)
		}
	}
	a.mu.Lock()
	before := a.signature()
	a.status.Checked = time.Now()
	a.status.StatsErr = msg.Of(err)
	if err == nil {
		a.stats = stats
		a.status.Logs = count(stats.Logs)
		a.status.WireLog = count(stats.Wire)
		if a.status.Audit != nil {
			a.status.Audit.Files = count(stats.Audit)
		}
	}
	if withSwitch {
		a.status.SwitchErr = msg.Of(swErr)
		if swErr == nil {
			a.status.Switch = &sw
		}
	}
	changed := before != a.signature()
	a.mu.Unlock()
	if changed {
		a.notifyStatus()
	}
	a.fetchWanted()
}

func count(files []source.File) Count {
	var c Count
	for _, f := range files {
		c.Files++
		c.Bytes += f.Size
	}
	return c
}

// signature covers what refresh changes, without the time of the check.
func (a *App) signature() string {
	raw, _ := json.Marshal([]any{a.status.Switch, a.status.SwitchErr, a.status.StatsErr, a.stats})
	return string(raw)
}

func (a *App) fetchWanted() {
	for _, name := range a.Store().WantedLogs() {
		a.mu.Lock()
		if a.tried[name] || a.running >= autoFetches {
			a.mu.Unlock()
			continue
		}
		a.tried[name] = true
		a.running++
		a.mu.Unlock()
		go func() {
			if err := a.loadLog(name); err != nil {
				a.logf("request log %s: %v", name, err)
			}
			a.mu.Lock()
			a.running--
			a.mu.Unlock()
		}()
	}
}

// loadLog fetches one request-log file into the store; concurrent calls for
// the same file share one fetch, which a closed browser request does not end.
func (a *App) loadLog(name string) error {
	a.mu.Lock()
	if f, ok := a.fetches[name]; ok {
		a.mu.Unlock()
		<-f.done
		return f.err
	}
	f := &fetch{done: make(chan struct{})}
	a.fetches[name] = f
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(a.base, fetchTimeout)
	defer cancel()
	st := a.Store()
	data, err := a.src.ReadLog(ctx, name)
	if err == nil {
		st.AddLog(hostlog.Parse(name, data))
	}
	f.err = err
	close(f.done)
	a.mu.Lock()
	delete(a.fetches, name)
	a.mu.Unlock()
	return err
}

// Plain returns the plain-text view of a request, fetching its request-log
// file first when needed.
func (a *App) Plain(req string) (store.Plain, error) {
	st := a.Store()
	name, loaded := st.LogName(req)
	if name == "" {
		return store.Plain{}, ErrNoLog
	}
	if !loaded {
		if err := a.loadLog(name); err != nil {
			return store.Plain{}, msg.New("error.request_log_unreadable", msg.Args{"name": name, "reason": err.Error()})
		}
	}
	p, ok := st.Plain(req)
	if !ok {
		return store.Plain{}, ErrNoLog
	}
	return p, nil
}

// Status returns the state for the header.
func (a *App) Status() Status {
	st := a.Store()
	a.mu.Lock()
	out := a.status
	out.WireFiles = nil
	for _, f := range a.stats.Wire {
		out.WireFiles = append(out.WireFiles, WireFile{File: f, Current: f.Name == a.src.Current(), Loaded: a.loaded[f.Name]})
	}
	if a.status.Audit != nil {
		au := *a.status.Audit
		if b := a.Audit(); b != nil {
			au.Counts = b.Counts()
		}
		out.Audit = &au
	}
	a.mu.Unlock()
	out.Dropped = st.Dropped()
	out.Plugin, out.Run, out.Thinking = st.Plugin()
	return out
}

// begin marks the app busy with what, one thing at a time.
func (a *App) begin(what *msg.Msg) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.status.Busy != nil {
		return msg.New("error.busy", msg.Args{"what": a.status.Busy})
	}
	a.status.Busy = what
	return nil
}

func (a *App) end() {
	a.mu.Lock()
	a.status.Busy = nil
	a.mu.Unlock()
	a.notifyStatus()
}

// LoadWire reads a rotated wire-log file into the store.
func (a *App) LoadWire(ctx context.Context, name string) error {
	a.mu.Lock()
	known := false
	for _, f := range a.stats.Wire {
		known = known || f.Name == name
	}
	loaded := a.loaded[name]
	a.mu.Unlock()
	switch {
	case !known:
		return msg.New("error.wire_file_unknown", msg.Args{"name": name})
	case name == a.src.Current():
		return msg.New("error.wire_file_current", nil)
	case loaded:
		return nil
	}
	if err := a.begin(msg.New("busy.load", msg.Args{"name": name})); err != nil {
		return err
	}
	defer a.end()
	st := a.Store()
	data, err := a.src.ReadWire(ctx, name)
	if err != nil {
		return err
	}
	var evs []wire.Event
	dec := wire.NewDecoder(bytes.NewReader(data))
	for {
		ev, err := dec.Next()
		if errors.Is(err, wire.ErrLine) {
			continue
		}
		if err != nil {
			break
		}
		evs = append(evs, ev)
	}
	st.ApplyAll(evs)
	a.mu.Lock()
	if a.Store() == st {
		a.loaded[name] = true
	}
	a.mu.Unlock()
	return nil
}

// SetSwitch turns the request log on or off.
func (a *App) SetSwitch(ctx context.Context, on bool) error {
	what := msg.New("busy.switch_off", nil)
	if on {
		what = msg.New("busy.switch_on", nil)
	}
	if err := a.begin(what); err != nil {
		return err
	}
	defer a.end()
	sw, err := a.src.SetSwitch(ctx, on)
	a.mu.Lock()
	if err == nil || sw != (source.Switch{}) {
		a.status.Switch = &sw
	}
	a.status.SwitchErr = msg.Of(err)
	a.mu.Unlock()
	return err
}

// Purge deletes the request-log files, the wire-log files, or both, and
// forgets in memory what came from them.
func (a *App) Purge(ctx context.Context, logs, wireLog bool) error {
	if !logs && !wireLog {
		return msg.New("error.nothing_selected", nil)
	}
	if err := a.begin(msg.New("busy.purge", nil)); err != nil {
		return err
	}
	err := a.src.Purge(ctx, logs, wireLog)
	if logs {
		a.Store().ForgetLogs()
		a.mu.Lock()
		a.tried = map[string]bool{}
		a.mu.Unlock()
	}
	if wireLog {
		a.reset()
	}
	a.end()
	a.refresh(ctx, false)
	return err
}

// EnableAudit makes Run switch the privacyfilter's audit log on and read it;
// StopAudit switches it off again.
func (a *App) EnableAudit() {
	a.mu.Lock()
	a.status.Audit = &AuditStatus{}
	a.mu.Unlock()
	a.book.Store(&audit.Book{})
}

// Audit is the book of the current reading of the audit log, nil when the
// app runs without it.
func (a *App) Audit() *audit.Book { return a.book.Load() }

func (a *App) setAudit(change func(*AuditStatus)) {
	a.mu.Lock()
	if a.status.Audit != nil {
		change(a.status.Audit)
	}
	a.mu.Unlock()
	a.notifyStatus()
}

// runAudit switches the audit log on and reads it until ctx ends. Every
// connection begins with a fresh book, because the stream repeats the file.
func (a *App) runAudit(ctx context.Context) {
	err := a.startAudit(ctx)
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, source.ErrNoFilter) {
		a.logf("audit log off: the host configuration has no privacyfilter block")
		a.setAudit(func(s *AuditStatus) { s.NoFilter = true })
		return
	}
	if err != nil {
		a.logf("audit log: %v", err)
		a.setAudit(func(s *AuditStatus) { s.Error = msg.Of(err) })
	}
	a.mu.Lock()
	on := a.status.Audit.On
	a.mu.Unlock()
	if !on {
		return
	}
	backoff := time.Second
	for ctx.Err() == nil {
		started := time.Now()
		rc, err := a.src.AuditLog(ctx)
		if err == nil {
			a.book.Store(&audit.Book{})
			err = a.readAudit(rc)
			rc.Close()
		}
		if ctx.Err() != nil {
			return
		}
		a.logf("audit log: %v", err)
		a.setAudit(func(s *AuditStatus) { s.Error = msg.Of(err) })
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		if !sleep(ctx, backoff) {
			return
		}
		backoff = min(2*backoff, 30*time.Second)
	}
}

// startAudit puts the app's line into the host configuration and waits
// until the privacyfilter has created its file. Files left from an earlier
// run go first; a line still there from a run that did not end cleanly is
// taken over together with its file.
func (a *App) startAudit(ctx context.Context) error {
	st, err := a.src.AuditState(ctx)
	if err != nil {
		return err
	}
	if st.Host {
		a.logf("audit log was still on, probably after a run that did not end cleanly; taking it over")
	} else if err := a.src.SetAudit(ctx, true, a.src.PurgeAudit); err != nil {
		// files of an earlier run go only once the line is sure to fit, so
		// a refusal leaves an audit.log of someone else's audit key alone
		return err
	}
	a.setAudit(func(s *AuditStatus) { s.On = true })
	deadline := time.Now().Add(auditWait)
	for {
		if stats, err := a.src.Stats(ctx); err == nil && hasFile(stats.Audit, source.AuditName) {
			a.setAudit(func(s *AuditStatus) { s.Ready, s.Error = true, nil })
			return nil
		}
		if time.Now().After(deadline) {
			return msg.New("error.audit_no_file", nil)
		}
		if !sleep(ctx, auditPoll) {
			return ctx.Err()
		}
	}
}

func hasFile(files []source.File, name string) bool {
	for _, f := range files {
		if f.Name == name {
			return true
		}
	}
	return false
}

// readAudit adds the lines of r to the book, telling the tab at most once a
// second.
func (a *App) readAudit(r io.Reader) error {
	book := a.Audit()
	br := bufio.NewReader(r)
	var told time.Time
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				return errors.New("stream ended")
			}
			return err
		}
		if err := book.Add(line); err != nil {
			a.logf("%v", err)
		}
		if time.Since(told) > time.Second {
			told = time.Now()
			a.setAudit(func(s *AuditStatus) { s.Error = nil })
		}
	}
}

// StopAudit takes the app's line out of the host configuration and deletes
// the audit log once the host has read the change. Run's context has ended
// by then, ctx bounds the cleanup, and report tells the terminal each step.
// It reads the configuration itself instead of trusting On, so it also
// finds a line a start that was cut short had just written.
func (a *App) StopAudit(ctx context.Context, report func(string)) error {
	if a.Audit() == nil {
		return nil
	}
	st, err := a.src.AuditState(ctx)
	if err != nil {
		return err
	}
	a.mu.Lock()
	on := a.status.Audit.On
	a.mu.Unlock()
	if !st.Host && !st.Container && !on {
		// the line never went in during this run, say because the block has
		// an audit key of its own; an audit.log there is not the app's
		report("Audit log was not on in this run; nothing to clean up.")
		return nil
	}
	if st.Host || st.Container {
		report("Audit log: taking the line out of config.yaml")
		if err := a.src.SetAudit(ctx, false, nil); err != nil {
			return err
		}
		for i := 0; ; i++ {
			st, err = a.src.AuditState(ctx)
			if err == nil && !st.Container {
				break
			}
			if i == 10 {
				if err == nil {
					err = errors.New("after 20 s the container still sees the line")
				}
				return fmt.Errorf("%w; audit.log stays until the app starts the next time", err)
			}
			if !sleep(ctx, auditPoll) {
				return ctx.Err()
			}
		}
		if !sleep(ctx, auditSettle) {
			return ctx.Err()
		}
	}
	a.setAudit(func(s *AuditStatus) { s.On, s.Ready = false, false })
	report("Audit log: deleting audit.log")
	for try := 0; try < 2; try++ {
		if err := a.src.PurgeAudit(ctx); err != nil {
			return err
		}
		if !sleep(ctx, auditRecheck) {
			return ctx.Err()
		}
		stats, err := a.src.Stats(ctx)
		if err != nil {
			return err
		}
		if len(stats.Audit) == 0 {
			report("Audit log off and deleted.")
			return nil
		}
		if try == 0 {
			report("Audit log: audit.log is back, an answer still running wrote to it; deleting once more")
		}
	}
	return errors.New("audit.log keeps coming back; the next start of the app deletes what is left")
}
