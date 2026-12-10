// Package hostlog reads the files the host writes under logs/ while
// request-log is on: one file per inbound request, with the client's body in
// plain text, every attempt towards the provider and the answer to the
// client.
//
// Header sections are never read: they carry the client's and the
// provider's credentials.
package hostlog

import (
	"bufio"
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// validName is the only shape of file name that may reach a command line on
// the server: the host's own pattern, no slash, no quote, no blank.
var validName = regexp.MustCompile(`^(error-)?v1-messages[A-Za-z0-9_-]*-\d{4}-\d{2}-\d{2}T\d{6}-[0-9a-f]+\.log$`)

var nameParts = regexp.MustCompile(`-(\d{4})-(\d{2})-(\d{2})T(\d{2})(\d{2})(\d{2})-([0-9a-f]+)\.log$`)

var section = regexp.MustCompile(`^=== (.+?) ===$`)

// ValidName reports whether name is a request-log file name.
func ValidName(name string) bool { return validName.MatchString(name) }

// NameInfo returns the time in the file name and the short identifier at
// its end, the last eight characters of the TraceID of the hooks.
func NameInfo(name string) (time.Time, string, bool) {
	m := nameParts.FindStringSubmatch(name)
	if m == nil {
		return time.Time{}, "", false
	}
	t, err := time.ParseInLocation("2006-01-02T150405", m[1]+"-"+m[2]+"-"+m[3]+"T"+m[4]+m[5]+m[6], time.Local)
	if err != nil {
		return time.Time{}, "", false
	}
	return t, m[7], true
}

// Attempt is one call towards the provider.
type Attempt struct {
	Body     []byte
	Status   int
	Response []byte
}

// File is one parsed request-log file.
type File struct {
	Name       string
	Short      string
	Error      bool
	URL        string
	Time       time.Time
	ClientBody []byte
	Attempts   []Attempt
	Status     int
	Response   []byte
}

// Parse reads one file. It never fails; missing parts stay empty.
func Parse(name string, data []byte) *File {
	f := &File{Name: name, Error: strings.HasPrefix(name, "error-")}
	if t, short, ok := NameInfo(name); ok {
		f.Time, f.Short = t, short
	}
	for _, s := range splitSections(data) {
		switch {
		case s.title == "REQUEST INFO":
			for _, line := range s.lines {
				if k, v, ok := strings.Cut(line, ": "); ok {
					switch k {
					case "URL":
						f.URL = v
					case "Timestamp":
						if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
							f.Time = t
						}
					}
				}
			}
		case s.title == "REQUEST BODY":
			f.ClientBody = firstJSON(s.lines)
		case strings.HasPrefix(s.title, "API REQUEST"):
			f.Attempts = append(f.Attempts, Attempt{Body: firstJSON(afterBody(s.lines))})
		case strings.HasPrefix(s.title, "API RESPONSE"):
			if len(f.Attempts) == 0 {
				f.Attempts = append(f.Attempts, Attempt{})
			}
			a := &f.Attempts[len(f.Attempts)-1]
			a.Status = status(s.lines)
			a.Response = joinLines(afterBody(s.lines))
		case s.title == "RESPONSE":
			f.Status = status(s.lines)
			f.Response = joinLines(afterBody(s.lines))
		}
	}
	return f
}

type part struct {
	title string
	lines []string
}

func splitSections(data []byte) []part {
	var out []part
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 256<<20)
	for sc.Scan() {
		line := sc.Text()
		if m := section.FindStringSubmatch(line); m != nil {
			out = append(out, part{title: m[1]})
			continue
		}
		if len(out) > 0 {
			out[len(out)-1].lines = append(out[len(out)-1].lines, line)
		}
	}
	return out
}

// afterBody returns the lines after the line "Body:", or all lines when
// there is none.
func afterBody(lines []string) []string {
	for i, l := range lines {
		if strings.TrimSpace(l) == "Body:" {
			return lines[i+1:]
		}
	}
	return lines
}

func firstJSON(lines []string) []byte {
	for _, l := range lines {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "{") {
			return []byte(t)
		}
	}
	return nil
}

func joinLines(lines []string) []byte {
	return bytes.TrimSpace([]byte(strings.Join(lines, "\n")))
}

func status(lines []string) int {
	for _, l := range lines {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "Status:"); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return 0
}

// Upstream returns the body of the last attempt, which is what reached the
// provider after all hooks and the executor.
func (f *File) Upstream() []byte {
	if len(f.Attempts) == 0 {
		return nil
	}
	return f.Attempts[len(f.Attempts)-1].Body
}
