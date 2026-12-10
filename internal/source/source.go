// Package source reaches the files cpa-wiretap reads: the wire log of the
// wiretap plugin and the request log of the host, on the server over ssh or
// in a local directory for the lab. Every command on the server is fixed;
// the only values in a command line are paths from the configuration file
// and file names that passed a pattern. Nothing from the browser gets there.
package source

import (
	"context"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/hostlog"
)

// File is one file on the other side.
type File struct {
	Name string    `json:"name"`
	Size int64     `json:"size"`
	Mod  time.Time `json:"mod"`
}

// Stats lists the files of the request log, of the wire log and of the
// privacyfilter's audit log.
type Stats struct {
	Logs  []File `json:"logs"`
	Wire  []File `json:"wire"`
	Audit []File `json:"audit"`
}

// Switch is the state of request-log in the host configuration: as the
// file on disk says and as the running container sees it. Both differ when
// the file was replaced instead of written in place.
type Switch struct {
	Host      bool `json:"host"`
	Container bool `json:"container"`
}

// Source is where the files live.
type Source interface {
	// Describe names the source for the status line.
	Describe() string
	// Wire streams the current wire log from its first line and follows it
	// across rotation, truncation and deletion until ctx ends or the
	// stream breaks.
	Wire(ctx context.Context) (io.ReadCloser, error)
	// WatchLogs calls fn with the name of each request-log file the host
	// finishes from now on, until ctx ends or the watch breaks.
	WatchLogs(ctx context.Context, fn func(name string)) error
	Stats(ctx context.Context) (Stats, error)
	// ReadLog returns one request-log file; the name must pass hostlog.ValidName.
	ReadLog(ctx context.Context, name string) ([]byte, error)
	// ReadWire returns one wire-log file; the name must pass the source's pattern.
	ReadWire(ctx context.Context, name string) ([]byte, error)
	Switch(ctx context.Context) (Switch, error)
	// SetSwitch writes request-log in place and waits until the container
	// sees the new value or a timeout passes.
	SetSwitch(ctx context.Context, on bool) (Switch, error)
	// Purge deletes the request-log files, the wire-log files, or both.
	Purge(ctx context.Context, logs, wire bool) error
	// AuditState tells whether AuditLine is in the host configuration, as
	// the file on disk and as the running container sees it.
	AuditState(ctx context.Context) (Switch, error)
	// SetAudit puts AuditLine into the privacyfilter block of the host
	// configuration or takes it out, in place; nothing happens when the file
	// already is that way. Before it writes, once the edit is known to fit,
	// it calls before, if not nil, and stops when that fails.
	SetAudit(ctx context.Context, on bool, before func(context.Context) error) error
	// AuditLog streams the audit log from its first line and follows it like
	// Wire, until ctx ends or the stream breaks.
	AuditLog(ctx context.Context) (io.ReadCloser, error)
	// PurgeAudit deletes the audit log and its rotated file.
	PurgeAudit(ctx context.Context) error
	// Current is the name of the wire-log file being written.
	Current() string
}

// WireNames matches the current wire-log file and its rotated siblings, as
// internal/wire names them: base.ext and base-20060102T150405.ext.
type WireNames struct {
	base, ext string
	re        *regexp.Regexp
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// NewWireNames takes the file name of the current wire log.
func NewWireNames(file string) (WireNames, error) {
	name := path.Base(file)
	if !plainName.MatchString(name) {
		return WireNames{}, fmt.Errorf("wire-log file name %q: only letters, digits, dot, dash and underscore", name)
	}
	ext := path.Ext(name)
	base := strings.TrimSuffix(name, ext)
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(base) + `(-\d{8}T\d{6})?` + regexp.QuoteMeta(ext) + `$`)
	return WireNames{base: base, ext: ext, re: re}, nil
}

// Valid reports whether name is the current file or a rotated one.
func (w WireNames) Valid(name string) bool { return w.re.MatchString(name) }

// Current is the name of the file being written.
func (w WireNames) Current() string { return w.base + w.ext }

// Glob matches all of them in a shell, unquoted.
func (w WireNames) Glob() string { return w.base + "*" + w.ext }

// filter keeps the files whose name passes valid, sorted by name.
func filter(files []File, valid func(string) bool) []File {
	out := files[:0]
	for _, f := range files {
		if valid(f.Name) {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func checkLogName(name string) error {
	if !hostlog.ValidName(name) {
		return fmt.Errorf("not a request-log file name: %q", name)
	}
	return nil
}

// toggle sets the one line "request-log: …" in a host configuration, at
// whatever indentation it has. Since CLIProxyAPI 8 it sits under
// observability.logs; a key at the top level is dropped on reload.
var toggleLine = regexp.MustCompile(`(?m)^([ \t]*)request-log:.*$`)

// switchOn counts the lines that switch the request log on, as the grep in
// SSH.Switch does on the server.
var switchOn = regexp.MustCompile(`(?m)^[ \t]*request-log:[ \t]*true`)

func toggle(text []byte, on bool) ([]byte, error) {
	if n := len(toggleLine.FindAllIndex(text, -1)); n != 1 {
		return nil, fmt.Errorf("request-log %d mal gefunden statt 1 mal, nichts geschrieben", n)
	}
	value := "false"
	if on {
		value = "true"
	}
	return toggleLine.ReplaceAll(text, []byte("${1}request-log: "+value)), nil
}
