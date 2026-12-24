package tap

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/hostapi"
	"github.com/ToS0/cpa-wiretap/internal/wire"
)

// Logger writes one line through the host. Levels: info, warn, error.
type Logger func(level, message string, fields map[string]any)

// The HMAC key and the run identifier exist once per process, not per
// registration: the host registers the plugin anew on every configuration
// reload, and digests of the client side must stay comparable meanwhile.
// The key lives only in this variable; it is in no file, no configuration
// and no log. The run identifier is independent of it and only tells
// readers which client digests belong together.
var process struct {
	once sync.Once
	key  []byte
	run  string
}

func processIdentity() ([]byte, string) {
	process.once.Do(func() {
		process.key = make([]byte, 32)
		if _, err := rand.Read(process.key); err != nil {
			panic(fmt.Sprintf("wiretap: no randomness for the HMAC key: %v", err))
		}
		id := make([]byte, 8)
		if _, err := rand.Read(id); err != nil {
			panic(fmt.Sprintf("wiretap: no randomness for the run id: %v", err))
		}
		process.run = hex.EncodeToString(id)
	})
	return process.key, process.run
}

type job struct {
	at      time.Time
	method  string
	payload []byte
}

// Tap owns the queue and the writer.
type Tap struct {
	version string
	log     Logger
	keyed   *wire.Keyed
	run     string

	mu          sync.Mutex
	wake        *sync.Cond
	queue       []job
	queued      int64
	cfg         Config
	configured  bool
	changed     bool
	closed      bool
	dropped     int
	droppedReqs []string
	done        chan struct{}

	// owned by the writing goroutine
	writer    *wire.Writer
	active    Config
	lastErr   time.Time
	openAfter time.Time
}

// New starts a Tap with its writing goroutine. It writes nothing until
// Configure is called.
func New(version string, log Logger) *Tap {
	key, run := processIdentity()
	if log == nil {
		log = func(string, string, map[string]any) {}
	}
	t := &Tap{version: version, log: log, keyed: wire.NewKeyed(key), run: run, done: make(chan struct{})}
	t.wake = sync.NewCond(&t.mu)
	go t.loop()
	return t
}

// Configure sets the configuration; the writer applies it before the next
// event. It reports whether anything changed.
func (t *Tap) Configure(cfg Config) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.configured && t.cfg.Equal(cfg) {
		return false
	}
	t.cfg, t.configured, t.changed = cfg, true, true
	t.wake.Signal()
	return true
}

// Run is the identifier of this process's run.
func (t *Tap) Run() string { return t.run }

// Accept queues a hook payload. It never blocks and never fails: when the
// buffer is full the payload is dropped and counted.
func (t *Tap) Accept(method string, payload []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || !t.configured || t.cfg.Paused() {
		return
	}
	if t.queued+int64(len(payload)) > t.cfg.Buffer {
		t.dropped++
		if req := peekRequestID(payload); req != "" && len(t.droppedReqs) < 100 {
			t.droppedReqs = append(t.droppedReqs, req)
		}
		t.wake.Signal()
		return
	}
	t.queue = append(t.queue, job{at: time.Now().UTC(), method: method, payload: payload})
	t.queued += int64(len(payload))
	t.wake.Signal()
}

// Close stops taking payloads, lets the writer drain the queue for at most
// timeout and closes the file.
func (t *Tap) Close(timeout time.Duration) {
	t.mu.Lock()
	t.closed = true
	t.wake.Signal()
	t.mu.Unlock()
	select {
	case <-t.done:
	case <-time.After(timeout):
	}
}

// Flush waits until the queue is empty; for tests.
func (t *Tap) Flush() {
	for {
		t.mu.Lock()
		empty := len(t.queue) == 0 && t.queued == 0
		t.mu.Unlock()
		if empty {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func (t *Tap) loop() {
	defer close(t.done)
	defer func() {
		if t.writer != nil {
			t.writer.Close()
		}
	}()
	for {
		t.mu.Lock()
		for len(t.queue) == 0 && !t.closed && !t.changed && t.dropped == 0 {
			t.wake.Wait()
		}
		if t.closed && len(t.queue) == 0 {
			t.mu.Unlock()
			return
		}
		cfg, changed := t.cfg, t.changed
		t.changed = false
		var next *job
		if len(t.queue) > 0 {
			j := t.queue[0]
			next = &j
			t.queue[0] = job{}
			t.queue = t.queue[1:]
		}
		dropped, droppedReqs := t.dropped, t.droppedReqs
		t.dropped, t.droppedReqs = 0, nil
		t.mu.Unlock()

		if changed {
			t.apply(cfg)
		}
		if next != nil {
			t.process(*next)
			// The payload of the hook before authentication holds the
			// client's plain text; it does not wait for the collector.
			clear(next.payload)
			t.mu.Lock()
			t.queued -= int64(len(next.payload))
			t.mu.Unlock()
		}
		if dropped > 0 {
			t.write(&wire.Event{TS: time.Now().UTC(), Ev: wire.KindDropped, Count: dropped, Reqs: droppedReqs}, nil, nil)
		}
	}
}

// apply switches the writer to a new configuration. Only a new path or new
// limits need a new writer; the thinking mode and formats apply directly.
func (t *Tap) apply(cfg Config) {
	reopen := t.writer == nil || cfg.File != t.active.File || cfg.MaxSize != t.active.MaxSize ||
		cfg.MaxFiles != t.active.MaxFiles || cfg.MaxAge != t.active.MaxAge || cfg.Thinking != t.active.Thinking
	t.active = cfg
	if (reopen || cfg.Paused()) && t.writer != nil {
		t.writer.Close()
		t.writer = nil
	}
	t.openAfter = time.Time{}
}

func (t *Tap) ensureWriter() bool {
	if t.writer != nil {
		return true
	}
	if time.Now().Before(t.openAfter) {
		return false
	}
	cfg := t.active
	w, err := wire.Open(wire.Options{
		Path:     cfg.File,
		MaxSize:  cfg.MaxSize,
		MaxFiles: cfg.MaxFiles,
		MaxAge:   cfg.MaxAge,
		Start: func() wire.Event {
			return wire.Event{TS: time.Now().UTC(), Ev: wire.KindStart, Plugin: t.version, Run: t.run, Thinking: cfg.Thinking}
		},
	})
	if err != nil {
		t.openAfter = time.Now().Add(10 * time.Second)
		t.fail("wiretap cannot open its file", err)
		return false
	}
	t.writer = w
	return true
}

func (t *Tap) write(ev *wire.Event, texts, digests []string) {
	if !t.ensureWriter() {
		return
	}
	if err := t.writer.WriteRequest(ev, texts, digests); err != nil {
		t.fail("wiretap cannot write", err)
		t.writer.Close()
		t.writer = nil
	}
}

// fail logs at most once a minute, without any content of the traffic.
func (t *Tap) fail(message string, err error) {
	if time.Since(t.lastErr) < time.Minute {
		return
	}
	t.lastErr = time.Now()
	t.log("error", message, map[string]any{"error": err.Error(), "file": t.active.File})
}

func (t *Tap) process(j job) {
	defer func() {
		if r := recover(); r != nil {
			t.fail("wiretap recovered from a panic", fmt.Errorf("%v", r))
		}
	}()
	cfg := t.active
	switch j.method {
	case hostapi.MethodRequestInterceptBefore:
		var req hostapi.RequestInterceptRequest
		if json.Unmarshal(j.payload, &req) != nil || !cfg.records(req.SourceFormat) {
			return
		}
		ev := &wire.Event{TS: j.at, Ev: wire.KindClient, Req: req.RequestID, Trace: req.TraceID,
			Session: Session(req.Headers, req.Body), Agent: req.Headers.Get(AgentHeader),
			Model: req.Model, Src: req.SourceFormat, Run: t.run, Size: len(req.Body)}
		if p, err := wire.Split(req.Body); err == nil {
			ev.Pos, ev.CC = t.keyed.Digests(p.Texts), p.Marks
		} else {
			ev.Error = "body is not a Messages request"
		}
		clear(req.Body)
		t.write(ev, nil, nil)
	case hostapi.MethodRequestInterceptAfter:
		var req hostapi.RequestInterceptRequest
		if json.Unmarshal(j.payload, &req) != nil || !cfg.records(req.SourceFormat) {
			return
		}
		ev := &wire.Event{TS: j.at, Ev: wire.KindRequest, Req: req.RequestID, Trace: req.TraceID,
			Session: Session(req.Headers, req.Body), Agent: req.Headers.Get(AgentHeader),
			Model: req.Model, Src: req.SourceFormat, To: req.ToFormat, Stream: req.Stream, Size: len(req.Body)}
		p, err := wire.Split(req.Body)
		if err != nil {
			ev.Error = "body is not a Messages request"
			t.write(ev, nil, nil)
			return
		}
		digests := wire.Digests(p.Texts)
		texts := p.Texts
		if cfg.Thinking == ThinkingLength {
			texts = make([]string, len(p.Texts))
			for i, text := range p.Texts {
				texts[i] = wire.ThinkingLength(text)
			}
		}
		ev.Pos, ev.CC = digests, p.Marks
		t.write(ev, texts, digests)
	case hostapi.MethodResponseInterceptStreamChunk:
		var req hostapi.StreamChunkInterceptRequest
		if json.Unmarshal(j.payload, &req) != nil || req.ChunkIndex < 0 || !cfg.records(req.SourceFormat) {
			return
		}
		data := req.Body
		if cfg.Thinking == ThinkingLength {
			data = wire.ChunkThinkingLength(data)
		}
		t.write(&wire.Event{TS: j.at, Ev: wire.KindChunk, Req: req.RequestID, I: wire.Index(req.ChunkIndex), Data: string(data)}, nil, nil)
	case hostapi.MethodResponseInterceptAfter:
		var req hostapi.ResponseInterceptRequest
		if json.Unmarshal(j.payload, &req) != nil || !cfg.records(req.SourceFormat) {
			return
		}
		body := string(req.Body)
		if cfg.Thinking == ThinkingLength && bytes.Contains(req.Body, []byte(`"thinking"`)) {
			body = wire.ThinkingLength(body)
		}
		t.write(&wire.Event{TS: j.at, Ev: wire.KindResponse, Req: req.RequestID, Status: req.StatusCode, Body: body}, nil, nil)
	case hostapi.MethodRequestComplete:
		var req hostapi.RequestCompletion
		if json.Unmarshal(j.payload, &req) != nil || !cfg.records(req.SourceFormat) {
			return
		}
		ev := &wire.Event{TS: j.at, Ev: wire.KindDone, Req: req.RequestID, Trace: req.TraceID, Model: req.Model,
			Outcome: req.Outcome, Status: req.StatusCode, Error: req.Error}
		if !req.CompletedAt.IsZero() {
			ev.TS = req.CompletedAt.UTC()
		}
		if !req.StartedAt.IsZero() {
			started := req.StartedAt.UTC()
			ev.Started = &started
		}
		t.write(ev, nil, nil)
	}
}

// peekRequestID finds the RequestID of a payload without decoding it. The
// host serialises the struct in field order, and RequestID comes first.
func peekRequestID(payload []byte) string {
	head := payload[:min(len(payload), 256)]
	const key = `"RequestID":"`
	i := bytes.Index(head, []byte(key))
	if i < 0 {
		return ""
	}
	rest := head[i+len(key):]
	end := bytes.IndexByte(rest, '"')
	if end < 0 || end > 80 {
		return ""
	}
	return string(rest[:end])
}
