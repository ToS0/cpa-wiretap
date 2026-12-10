package wire

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"unicode/utf8"
)

// DigestLen is the number of hex characters kept of a digest: 64 bits, so
// 500 positions cost about 10 kB per request.
const DigestLen = 16

// Fixed position indexes; messages follow from MessageBase on.
const (
	PosTools    = 0
	PosSystem   = 1
	MessageBase = 2
)

// Positions is a request split in the order in which the provider's cache
// reads its prefix: tool list, system prompt, then every message. Each text
// is the canonical serialisation without cache_control marks: object keys
// sorted, no blanks, no ASCII escaping.
// Marks lists the indexes of positions that carried a cache_control mark.
type Positions struct {
	Texts []string
	Marks []int
}

// Split parses an Anthropic Messages body into Positions. An absent tool
// list or system prompt is the text "null".
func Split(body []byte) (Positions, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var req map[string]any
	if err := dec.Decode(&req); err != nil {
		return Positions{}, err
	}
	if req == nil {
		return Positions{}, errors.New("body is not a JSON object")
	}
	parts := []any{req["tools"], req["system"]}
	if msgs, ok := req["messages"].([]any); ok {
		parts = append(parts, msgs...)
	} else if req["messages"] != nil {
		return Positions{}, errors.New("messages is not a list")
	}
	var p Positions
	for i, part := range parts {
		stripped, marked := stripCacheControl(part)
		text, err := Canonical(stripped)
		if err != nil {
			return Positions{}, fmt.Errorf("position %d: %w", i, err)
		}
		p.Texts = append(p.Texts, text)
		if marked {
			p.Marks = append(p.Marks, i)
		}
	}
	return p, nil
}

// Canonical serialises v with sorted object keys, no blanks and no HTML or
// ASCII escaping. Numbers decoded with UseNumber keep their spelling.
func Canonical(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return string(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// stripCacheControl returns v without any cache_control member, at any
// depth, and whether there was one. Claude Code sets the marks anew every
// round; they are not part of the prefix the cache reads.
func stripCacheControl(v any) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		marked := false
		for k, item := range t {
			if k == "cache_control" {
				marked = true
				continue
			}
			s, m := stripCacheControl(item)
			out[k] = s
			marked = marked || m
		}
		return out, marked
	case []any:
		out := make([]any, len(t))
		marked := false
		for i, item := range t {
			s, m := stripCacheControl(item)
			out[i] = s
			marked = marked || m
		}
		return out, marked
	default:
		return v, false
	}
}

// Digest is the digest of a position text in a request event: SHA-256,
// truncated. The text stands in the same file, so a plain hash reveals
// nothing.
func Digest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])[:DigestLen]
}

// Digests applies Digest to every text.
func Digests(texts []string) []string {
	out := make([]string, len(texts))
	for i, t := range texts {
		out[i] = Digest(t)
	}
	return out
}

// Keyed computes the digests of client events: HMAC-SHA-256 under a key
// that never leaves the plugin process. A plain hash over the client's
// plain text would let whoever holds the file test candidates for a
// pseudonym against the digest.
type Keyed struct {
	mac hash.Hash
}

// NewKeyed returns a Keyed for key. A Keyed is not safe for concurrent use.
func NewKeyed(key []byte) *Keyed {
	return &Keyed{mac: hmac.New(sha256.New, key)}
}

// Digests returns the keyed digest of every text.
func (k *Keyed) Digests(texts []string) []string {
	out := make([]string, len(texts))
	for i, t := range texts {
		k.mac.Reset()
		k.mac.Write([]byte(t))
		out[i] = hex.EncodeToString(k.mac.Sum(nil))[:DigestLen]
	}
	return out
}

// ThinkingLength rewrites a position text for thinking mode "length": the
// text of every thinking block is replaced by its length in characters
// under thinking_chars. The digest stays the one of the full text.
func ThinkingLength(text string) string {
	dec := json.NewDecoder(bytes.NewReader([]byte(text)))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return text
	}
	if !shortenThinking(v) {
		return text
	}
	out, err := Canonical(v)
	if err != nil {
		return text
	}
	return out
}

func shortenThinking(v any) bool {
	changed := false
	switch t := v.(type) {
	case map[string]any:
		if t["type"] == "thinking" {
			if s, ok := t["thinking"].(string); ok {
				t["thinking"] = ""
				t["thinking_chars"] = utf8.RuneCountInString(s)
				changed = true
			}
		}
		for _, item := range t {
			changed = shortenThinking(item) || changed
		}
	case []any:
		for _, item := range t {
			changed = shortenThinking(item) || changed
		}
	}
	return changed
}

// ChunkThinkingLength rewrites one SSE event for thinking mode "length":
// a thinking_delta keeps its length instead of its text. Other events and
// lines that are not JSON come back unchanged.
func ChunkThinkingLength(chunk []byte) []byte {
	if !bytes.Contains(chunk, []byte(`"thinking_delta"`)) {
		return chunk
	}
	lines := bytes.Split(chunk, []byte("\n"))
	changed := false
	for i, line := range lines {
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		var ev map[string]any
		dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(line[5:])))
		dec.UseNumber()
		if dec.Decode(&ev) != nil {
			continue
		}
		delta, _ := ev["delta"].(map[string]any)
		if delta == nil || delta["type"] != "thinking_delta" {
			continue
		}
		s, _ := delta["thinking"].(string)
		delta["thinking"] = ""
		delta["thinking_chars"] = utf8.RuneCountInString(s)
		out, err := Canonical(ev)
		if err != nil {
			continue
		}
		lines[i] = append([]byte("data: "), out...)
		changed = true
	}
	if !changed {
		return chunk
	}
	return bytes.Join(lines, []byte("\n"))
}
