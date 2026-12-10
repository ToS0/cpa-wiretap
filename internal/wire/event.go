// Package wire is the format of the wire log: JSON lines, one event per
// line, written by the wiretap plugin and read by cpa-wiretap. Both sides
// use this package, so writer and reader cannot drift apart.
//
// A file is self-contained: it starts with a start event, and a text event
// always precedes the first request that names its digest. After a rotation,
// or when the file was deleted or truncated from outside, the writer starts
// over and writes every text again.
package wire

import "time"

// Version is the format version in the field v of every event.
const Version = 1

// Event kinds.
const (
	// KindStart opens a file: plugin version, run and thinking mode.
	KindStart = "start"
	// KindText carries the text of one position under its digest.
	KindText = "text"
	// KindClient carries the HMAC digests of the positions as the client
	// sent them, before the privacy filter. Never any text.
	KindClient = "client"
	// KindRequest carries the digests of the positions after the hooks before
	// authentication, and where the cache_control marks sat.
	KindRequest = "request"
	// KindChunk is one stream event of the answer, raw, before restoration.
	KindChunk = "chunk"
	// KindResponse is a whole answer without stream, raw.
	KindResponse = "response"
	// KindDone is the host's completion of an execution.
	KindDone = "done"
	// KindDropped counts events the plugin had to drop because its buffer
	// was full.
	KindDropped = "dropped"
)

// Event is one line. Which fields are set depends on Ev.
type Event struct {
	V   int       `json:"v"`
	TS  time.Time `json:"ts"`
	Ev  string    `json:"ev"`
	Req string    `json:"req,omitempty"`

	// request, client, done
	Session string `json:"session,omitempty"`
	Agent   string `json:"agent,omitempty"`
	Trace   string `json:"trace,omitempty"`
	Model   string `json:"model,omitempty"`
	Src     string `json:"src,omitempty"`
	To      string `json:"to,omitempty"`
	Stream  bool   `json:"stream,omitempty"`

	// text
	D    string `json:"d,omitempty"`
	Text string `json:"text,omitempty"`

	// request, client
	Pos  []string `json:"pos,omitempty"`
	CC   []int    `json:"cc,omitempty"`
	Size int      `json:"size,omitempty"`

	// chunk, response
	I    *int   `json:"i,omitempty"`
	Data string `json:"data,omitempty"`
	Body string `json:"body,omitempty"`

	// response, done
	Status  int        `json:"status,omitempty"`
	Outcome string     `json:"outcome,omitempty"`
	Error   string     `json:"error,omitempty"`
	Started *time.Time `json:"started,omitempty"`

	// dropped
	Count int      `json:"count,omitempty"`
	Reqs  []string `json:"reqs,omitempty"`

	// start, client: a random identifier per plugin process. HMAC digests
	// compare only between client events of the same run.
	Run string `json:"run,omitempty"`
	// start
	Plugin   string `json:"plugin,omitempty"`
	Thinking string `json:"thinking,omitempty"`
}

// Index returns a pointer to i, for Event.I.
func Index(i int) *int { return &i }
