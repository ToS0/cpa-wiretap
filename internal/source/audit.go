package source

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"

	"github.com/ToS0/cpa-wiretap/internal/msg"
)

// The filter is the plugin pseudonymizer, or privacyfilter, the fork it grew
// out of; both write the same audit log. It is on only while cpa-wiretap runs: at
// start the app puts AuditLine into the filter's block of the host
// configuration, at the end it takes the line out and deletes the files. The
// mark finds the line again after a crash; an audit key without it belongs to
// the operator, and the app leaves the file alone.
//
// The path in the line is absolute, as the container sees it. A relative one
// is resolved by privacyfilter against the directory the host loaded it from,
// plugins/linux/amd64/.shadow, not against the folder next to it.
const (
	// AuditName is the file the privacyfilter writes.
	AuditName = "audit.log"
	auditMark = "# cpa-wiretap"
	// DefaultPluginDir holds the plugin libraries, in the stack on the server
	// as in the state directory of the lab.
	DefaultPluginDir = "plugins/linux/amd64"
	// DefaultWireFile is where the plugin writes when its block names no file.
	DefaultWireFile = DefaultPluginDir + "/wiretap/wire.jsonl"
	// DefaultContainerDir is the working directory of the proxy image, where
	// config.yaml and plugins/ are mounted.
	DefaultContainerDir = "/CLIProxyAPI"
)

// AuditLine is the line the app adds as the first key of the block, for the
// audit log at path inside the container.
func AuditLine(path string) string { return "audit: {path: " + path + "}  " + auditMark }

// ErrNoFilter says the host configuration has no block of the filter: the
// proxy runs without it, so there is no audit log to switch on.
var ErrNoFilter = msg.New("error.audit_no_filter", nil)

var (
	filterKey     = regexp.MustCompile(`^([ \t]*)(?:pseudonymizer|privacyfilter):[ \t]*(#.*)?$`)
	ourAudit      = regexp.MustCompile(`^[ \t]*audit:[ \t]*\{path:[^{}]*\}[ \t]+# cpa-wiretap[ \t]*$`)
	containerPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
)

// auditGrep counts the app's lines with grep -E, as ourAudit matches them.
const auditGrep = `^[[:space:]]*audit:[[:space:]]*[{]path:[^{}]*[}][[:space:]]+# cpa-wiretap[[:space:]]*$`

// checkContainerPath accepts an absolute path that fits into the line
// without quoting.
func checkContainerPath(p string) error {
	if !containerPath.MatchString(p) {
		return fmt.Errorf("path in the container %q: must be absolute, with letters, digits, dot, hyphen, underscore and / only", p)
	}
	return nil
}

// isAuditName matches the audit log and the one rotated file.
func isAuditName(name string) bool { return name == AuditName || name == AuditName+".1" }

func lineBody(l []byte) []byte { return bytes.TrimRight(l, "\r\n") }

// hasAudit reports whether the text holds the app's line.
func hasAudit(text []byte) bool {
	for _, l := range bytes.SplitAfter(text, []byte("\n")) {
		if ourAudit.Match(lineBody(l)) {
			return true
		}
	}
	return false
}

// setAudit puts line into the privacyfilter block, indented like the
// block's keys, or takes every marked audit line out. changed is false when
// the text already was that way. It refuses a file with no or several
// privacyfilter blocks and a block with an audit key of its own.
func setAudit(text []byte, on bool, line string) (out []byte, changed bool, err error) {
	lines := bytes.SplitAfter(text, []byte("\n"))
	if n := len(lines); n > 0 && len(lines[n-1]) == 0 {
		lines = lines[:n-1]
	}
	var marked []int
	block := -1
	for i, l := range lines {
		switch b := lineBody(l); {
		case ourAudit.Match(b):
			marked = append(marked, i)
		case filterKey.Match(b):
			if block >= 0 {
				return nil, false, msg.New("error.audit_filter_twice", nil)
			}
			block = i
		}
	}
	if !on {
		if len(marked) == 0 {
			return text, false, nil
		}
		drop := map[int]bool{}
		for _, i := range marked {
			drop[i] = true
		}
		for i, l := range lines {
			if !drop[i] {
				out = append(out, l...)
			}
		}
		return out, true, nil
	}
	if len(marked) > 0 {
		return text, false, nil
	}
	if block < 0 {
		return nil, false, ErrNoFilter
	}
	parent := len(filterKey.FindSubmatch(lineBody(lines[block]))[1])
	child := ""
	for _, l := range lines[block+1:] {
		b := lineBody(l)
		t := bytes.TrimLeft(b, " \t")
		if len(t) == 0 || t[0] == '#' {
			continue
		}
		indent := string(b[:len(b)-len(t)])
		if len(indent) <= parent {
			break
		}
		if child == "" {
			child = indent
		}
		if indent == child && bytes.HasPrefix(t, []byte("audit:")) {
			return nil, false, msg.New("error.audit_own_key", nil)
		}
	}
	if child == "" {
		return nil, false, msg.New("error.audit_filter_empty", nil)
	}
	for i, l := range lines {
		out = append(out, l...)
		if i == block {
			if !bytes.HasSuffix(l, []byte("\n")) {
				out = append(out, '\n')
			}
			out = append(out, child+line+"\n"...)
		}
	}
	return out, true, nil
}

// remoteWrite replaces config.yaml with its standard input, in place so the
// bind mount of the container keeps the inode, but only while the file is
// still the one the app read: the argument is the SHA-256 of that text.
const remoteWrite = `import hashlib, sys
path = "config.yaml"
new = sys.stdin.buffer.read()
with open(path, "rb") as handle:
    old = handle.read()
if hashlib.sha256(old).hexdigest() != sys.argv[1]:
    sys.exit("config.yaml changed in the meantime, nothing written")
with open(path, "wb") as handle:
    handle.write(new)
`

func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
