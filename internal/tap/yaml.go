package tap

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseFlatYAML reads the plugin's configuration block as the host sends it:
// yaml.v3 output of a mapping with scalar values and lists of scalars, for
// example
//
//	enabled: true
//	priority: 100
//	file: wiretap/wire.jsonl
//	formats:
//	    - claude
//
// Values come back as string or []string. Nested mappings are skipped,
// because wiretap has none; a list may also be written in flow form
// ([a, b]). Comments after " #" and full-line comments are ignored.
func ParseFlatYAML(src []byte) (map[string]any, error) {
	out := make(map[string]any)
	var listKey string
	for n, raw := range strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n") {
		line := stripComment(raw)
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "- ") || trimmed == "-" {
			if listKey == "" {
				continue // an item of something wiretap does not read
			}
			item, err := scalar(strings.TrimSpace(strings.TrimPrefix(trimmed, "-")))
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", n+1, err)
			}
			out[listKey] = append(out[listKey].([]string), item)
			continue
		}
		if indent > 0 {
			continue // inside a nested mapping
		}
		listKey = ""
		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			return nil, fmt.Errorf("line %d: no key", n+1)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch {
		case value == "":
			listKey = key
			out[key] = []string{}
		case strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]"):
			items := []string{}
			for _, part := range splitFlow(value[1 : len(value)-1]) {
				item, err := scalar(part)
				if err != nil {
					return nil, fmt.Errorf("line %d: %w", n+1, err)
				}
				items = append(items, item)
			}
			out[key] = items
		default:
			v, err := scalar(value)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", n+1, err)
			}
			out[key] = v
		}
	}
	return out, nil
}

// stripComment removes a comment that starts the line or follows a blank,
// outside quotes.
func stripComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return line[:i]
		}
	}
	return line
}

func splitFlow(s string) []string {
	var parts []string
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == ',':
			parts = append(parts, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	if last := strings.TrimSpace(s[start:]); last != "" || len(parts) > 0 {
		parts = append(parts, last)
	}
	return parts
}

func scalar(s string) (string, error) {
	switch {
	case len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"':
		v, err := strconv.Unquote(s)
		if err != nil {
			return "", fmt.Errorf("bad double-quoted string %s", s)
		}
		return v, nil
	case len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'':
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	return s, nil
}
