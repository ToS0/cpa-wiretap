package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sync"
	"time"
)

// Local reads a directory laid out like the stack on the server, as the
// state directory of lab/run.sh: config.yaml, which the container mounts
// as a single file, the request log under logs/ and the wire log.
type Local struct {
	dir         string
	names       WireNames
	wireDir     string
	auditPath   string
	auditInside string // the same file as the container sees it
	poll        time.Duration
}

// SetContainerDir names the directory the container mounts this one at,
// DefaultContainerDir unless set; the audit line holds the path from there.
func (l *Local) SetContainerDir(dir string) error {
	p := path.Join(dir, DefaultPluginDir, AuditName)
	if err := checkContainerPath(p); err != nil {
		return err
	}
	l.auditInside = p
	return nil
}

// NewLocal takes the directory and the wire log relative to it.
func NewLocal(dir, wireFile string) (*Local, error) {
	if filepath.IsAbs(wireFile) {
		return nil, fmt.Errorf("wire file %q: expected a path relative to %s", wireFile, dir)
	}
	names, err := NewWireNames(wireFile)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(dir); err != nil {
		return nil, err
	}
	return &Local{dir: dir, names: names, wireDir: filepath.Join(dir, filepath.Dir(wireFile)),
		auditPath:   filepath.Join(dir, filepath.FromSlash(DefaultPluginDir), AuditName),
		auditInside: path.Join(DefaultContainerDir, DefaultPluginDir, AuditName), poll: 200 * time.Millisecond}, nil
}

// Describe implements Source.
func (l *Local) Describe() string { return "local " + l.dir }

// Current implements Source.
func (l *Local) Current() string { return l.names.Current() }

func (l *Local) logDir() string { return filepath.Join(l.dir, "logs") }
func (l *Local) config() string { return filepath.Join(l.dir, "config.yaml") }

// Wire implements Source.
func (l *Local) Wire(ctx context.Context) (io.ReadCloser, error) {
	ctx, cancel := context.WithCancel(ctx)
	return &follower{ctx: ctx, cancel: cancel, path: filepath.Join(l.wireDir, l.names.Current()), poll: l.poll}, nil
}

// follower reads a file like tail -F: to its end, then what is appended;
// a replaced file after the old one is read out, a truncated one from its
// start, a deleted one once it is back. As with tail, a truncation shows
// only while the file is shorter than what was read.
type follower struct {
	ctx    context.Context
	cancel context.CancelFunc
	path   string
	poll   time.Duration

	mu     sync.Mutex
	f      *os.File
	info   os.FileInfo
	off    int64
	closed bool
}

func (fl *follower) Read(p []byte) (int, error) {
	for {
		n, wait, err := fl.step(p)
		if n > 0 || err != nil {
			return n, err
		}
		if wait {
			select {
			case <-fl.ctx.Done():
			case <-time.After(fl.poll):
			}
		}
	}
}

// step does one read attempt under the lock; wait asks the caller to pause.
func (fl *follower) step(p []byte) (n int, wait bool, err error) {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	if fl.closed {
		return 0, false, io.EOF
	}
	if err := fl.ctx.Err(); err != nil {
		return 0, false, err
	}
	if fl.f == nil {
		f, err := os.Open(fl.path)
		if errors.Is(err, fs.ErrNotExist) {
			return 0, true, nil
		}
		if err != nil {
			return 0, false, err
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return 0, false, err
		}
		fl.f, fl.info, fl.off = f, info, 0
	}
	n, err = fl.f.Read(p)
	if n > 0 {
		fl.off += int64(n)
		return n, false, nil
	}
	if err != nil && err != io.EOF {
		return 0, false, err
	}
	cur, err := os.Stat(fl.path)
	switch {
	case err != nil || !os.SameFile(cur, fl.info):
		fl.f.Close()
		fl.f = nil
		return 0, false, nil
	case cur.Size() < fl.off:
		if _, err := fl.f.Seek(0, io.SeekStart); err != nil {
			return 0, false, err
		}
		fl.off = 0
		return 0, false, nil
	}
	return 0, true, nil
}

func (fl *follower) Close() error {
	fl.cancel()
	fl.mu.Lock()
	defer fl.mu.Unlock()
	fl.closed = true
	if fl.f != nil {
		fl.f.Close()
		fl.f = nil
	}
	return nil
}

// WatchLogs implements Source by listing logs/. A name is reported once its
// size is the same in two listings, so the host has finished writing it.
func (l *Local) WatchLogs(ctx context.Context, fn func(name string)) error {
	sizes := map[string]int64{}
	reported := map[string]bool{}
	first := true
	for {
		files, err := listDir(l.logDir(), func(n string) bool { return checkLogName(n) == nil })
		if err != nil {
			return err
		}
		for _, f := range files {
			if reported[f.Name] {
				continue
			}
			if first {
				reported[f.Name] = true
				continue
			}
			if size, ok := sizes[f.Name]; ok && size == f.Size && f.Size > 0 {
				reported[f.Name] = true
				fn(f.Name)
				continue
			}
			sizes[f.Name] = f.Size
		}
		first = false
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * l.poll):
		}
	}
}

func listDir(dir string, valid func(string) bool) ([]File, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var files []File
	for _, e := range entries {
		if !e.Type().IsRegular() || !valid(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, File{Name: e.Name(), Size: info.Size(), Mod: info.ModTime()})
	}
	return filter(files, valid), nil
}

// Stats implements Source.
func (l *Local) Stats(context.Context) (Stats, error) {
	logs, err := listDir(l.logDir(), func(n string) bool { return checkLogName(n) == nil })
	if err != nil {
		return Stats{}, err
	}
	wire, err := listDir(l.wireDir, l.names.Valid)
	if err != nil {
		return Stats{}, err
	}
	audit, err := listDir(filepath.Dir(l.auditPath), isAuditName)
	if err != nil {
		return Stats{}, err
	}
	return Stats{Logs: logs, Wire: wire, Audit: audit}, nil
}

// ReadLog implements Source.
func (l *Local) ReadLog(_ context.Context, name string) ([]byte, error) {
	if err := checkLogName(name); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(l.logDir(), name))
}

// ReadWire implements Source.
func (l *Local) ReadWire(_ context.Context, name string) ([]byte, error) {
	if !l.names.Valid(name) {
		return nil, fmt.Errorf("not a wire-log file name: %q", name)
	}
	return os.ReadFile(filepath.Join(l.wireDir, name))
}

// Switch implements Source. Host and container read the same file here.
func (l *Local) Switch(context.Context) (Switch, error) {
	text, err := os.ReadFile(l.config())
	if err != nil {
		return Switch{}, err
	}
	on := switchOn.Match(text)
	return Switch{Host: on, Container: on}, nil
}

// SetSwitch implements Source with a write in place, which keeps the inode
// the container's bind mount points to.
func (l *Local) SetSwitch(ctx context.Context, on bool) (Switch, error) {
	text, err := os.ReadFile(l.config())
	if err != nil {
		return Switch{}, err
	}
	text, err = toggle(text, on)
	if err != nil {
		return Switch{}, err
	}
	if err := writeInPlace(l.config(), text); err != nil {
		return Switch{}, err
	}
	return l.Switch(ctx)
}

// writeInPlace overwrites the file without replacing it, so a bind mount
// keeps seeing the same inode.
func writeInPlace(name string, text []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(text); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// AuditState implements Source. Host and container read the same file here.
func (l *Local) AuditState(context.Context) (Switch, error) {
	text, err := os.ReadFile(l.config())
	if err != nil {
		return Switch{}, err
	}
	on := hasAudit(text, l.auditInside)
	return Switch{Host: on, Container: on}, nil
}

// SetAudit implements Source with a write in place, as SetSwitch.
func (l *Local) SetAudit(ctx context.Context, on bool, before func(context.Context) error) error {
	text, err := os.ReadFile(l.config())
	if err != nil {
		return err
	}
	text, changed, err := setAudit(text, on, l.auditInside)
	if err != nil || !changed {
		return err
	}
	if before != nil {
		if err := before(ctx); err != nil {
			return err
		}
	}
	return writeInPlace(l.config(), text)
}

// AuditLog implements Source.
func (l *Local) AuditLog(ctx context.Context) (io.ReadCloser, error) {
	ctx, cancel := context.WithCancel(ctx)
	return &follower{ctx: ctx, cancel: cancel, path: l.auditPath, poll: l.poll}, nil
}

// PurgeAudit implements Source.
func (l *Local) PurgeAudit(context.Context) error {
	var errs []error
	for _, name := range []string{l.auditPath, l.auditPath + ".1"} {
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Purge implements Source.
func (l *Local) Purge(_ context.Context, logs, wire bool) error {
	var errs []error
	remove := func(dir string, valid func(string) bool) {
		files, err := listDir(dir, valid)
		if err != nil {
			errs = append(errs, err)
		}
		for _, f := range files {
			if err := os.Remove(filepath.Join(dir, f.Name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	if logs {
		remove(l.logDir(), func(n string) bool { return checkLogName(n) == nil })
	}
	if wire {
		remove(l.wireDir, l.names.Valid)
	}
	return errors.Join(errs...)
}
