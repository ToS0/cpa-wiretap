package source

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/ToS0/cpa-wiretap/internal/msg"
)

// The filter is the plugin pseudonymizer, or privacyfilter, the fork it grew
// out of; both write the same audit log. It is on only while cpa-wiretap runs: at
// start the app puts AuditLine into the filter's block of the host
// configuration, at the end it takes the line out and deletes the files. The
// mark finds the line again after a crash, and the path does when something
// rewrote the file and moved the mark, see findAudit. Any other audit key
// belongs to the operator, and the app leaves the file alone.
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

// hasAudit reports whether the text holds the app's entry for the audit log
// at path.
func hasAudit(text []byte, path string) bool {
	cut, _, _ := findAudit(splitLines(text), path)
	return len(cut) > 0
}

func splitLines(text []byte) [][]byte {
	lines := bytes.SplitAfter(text, []byte("\n"))
	if n := len(lines); n > 0 && len(lines[n-1]) == 0 {
		lines = lines[:n-1]
	}
	return lines
}

// splitIndent parts a line into its indentation and the rest without the
// line ending.
func splitIndent(l []byte) (indent, rest string) {
	b := string(lineBody(l))
	rest = strings.TrimLeft(b, " \t")
	return b[:len(b)-len(rest)], strings.TrimRight(rest, " \t")
}

// findAudit finds the app's entry: every marked line, and in the filter's
// block the entry as a program leaves it that parses config.yaml and writes
// it anew. cut maps the lines to take out to what stays of them, nil for
// nothing. block is the line of the filter's key, -1 without one.
func findAudit(lines [][]byte, path string) (cut map[int][]byte, block int, err error) {
	cut, block = map[int][]byte{}, -1
	for i, l := range lines {
		switch b := lineBody(l); {
		case ourAudit.Match(b):
			cut[i] = nil
		case filterKey.Match(b):
			if block >= 0 {
				return cut, block, msg.New("error.audit_filter_twice", nil)
			}
			block = i
		}
	}
	if block >= 0 && len(cut) == 0 {
		cutRewritten(lines, block, path, cut)
	}
	return cut, block, nil
}

// cutRewritten finds the entry after a rewrite, which spreads it over two
// lines and moves the mark to the next line or drops it:
//
//	audit:
//	  path: /CLIProxyAPI/plugins/linux/amd64/audit.log
//	enabled: true # cpa-wiretap
//
// The path tells it from an entry of the operator: it has to be the app's
// own, and the only key. The mark goes too, from the line after the entry
// only, since the same words elsewhere are not the app's.
func cutRewritten(lines [][]byte, block int, path string, cut map[int][]byte) {
	parent, _ := splitIndent(lines[block])
	child, start := "", -1
	for i := block + 1; i < len(lines) && start < 0; i++ {
		indent, rest := splitIndent(lines[i])
		if rest == "" || rest[0] == '#' {
			continue
		}
		if len(indent) <= len(parent) {
			return
		}
		if child == "" {
			child = indent
		}
		if indent == child && strings.HasPrefix(rest, "audit:") {
			start = i
		}
	}
	if start < 0 {
		return
	}
	_, rest := splitIndent(lines[start])
	value := unmark(strings.TrimPrefix(rest, "audit:"))
	end := start + 1
	if value != "" {
		inner, ok := strings.CutPrefix(value, "{")
		inner, closed := strings.CutSuffix(inner, "}")
		if !ok || !closed || !isPathKey(strings.TrimSpace(inner), path) {
			return
		}
	} else {
		found := false
		for ; end < len(lines); end++ {
			indent, rest := splitIndent(lines[end])
			if rest == "" || len(indent) <= len(child) {
				break
			}
			if rest == auditMark {
				continue
			}
			if found || !isPathKey(unmark(rest), path) {
				return
			}
			found = true
		}
		if !found {
			return
		}
	}
	for i := start; i < end; i++ {
		cut[i] = nil
	}
	if end == len(lines) {
		return
	}
	body := lineBody(lines[end])
	if indent, rest := splitIndent(lines[end]); rest == auditMark {
		cut[end] = nil
	} else if kept := unmark(rest); kept != rest {
		cut[end] = append([]byte(indent+kept), lines[end][len(body):]...)
	}
}

// unmark takes the app's mark from the end of a line.
func unmark(s string) string {
	if kept, ok := strings.CutSuffix(s, auditMark); ok && (kept == "" || strings.HasSuffix(kept, " ") || strings.HasSuffix(kept, "\t")) {
		s = kept
	}
	return strings.TrimSpace(s)
}

// isPathKey reports whether s is the key path with this value, plain or
// quoted.
func isPathKey(s, path string) bool {
	value, ok := strings.CutPrefix(s, "path:")
	if !ok {
		return false
	}
	switch strings.TrimSpace(value) {
	case path, `"` + path + `"`, "'" + path + "'":
		return true
	}
	return false
}

// setAudit puts AuditLine for path into the filter's block, indented like
// the block's keys, or takes the app's entry out, also in the form findAudit
// describes. changed is false when the text already was that way. It refuses
// a file with no or several blocks of the filter and a block with an audit
// key of its own.
func setAudit(text []byte, on bool, path string) (out []byte, changed bool, err error) {
	lines := splitLines(text)
	cut, block, err := findAudit(lines, path)
	if err != nil {
		return nil, false, err
	}
	if on == (len(cut) > 0) {
		return text, false, nil
	}
	if !on {
		for i, l := range lines {
			if kept, ok := cut[i]; ok {
				l = kept
			}
			out = append(out, l...)
		}
		return out, true, nil
	}
	if block < 0 {
		return nil, false, ErrNoFilter
	}
	parent, _ := splitIndent(lines[block])
	child := ""
	for _, l := range lines[block+1:] {
		indent, rest := splitIndent(l)
		if rest == "" || rest[0] == '#' {
			continue
		}
		if len(indent) <= len(parent) {
			break
		}
		if child == "" {
			child = indent
		}
		if indent == child && strings.HasPrefix(rest, "audit:") {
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
			out = append(out, child+AuditLine(path)+"\n"...)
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
