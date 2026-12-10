// Command upstream stands in for the Anthropic Messages API in the local
// environment. The host reaches it through the base-url of a Claude API key.
//
// It stores every request body it receives, so the body after all hooks can
// be compared with what the plugin saw, and answers with a made-up stream:
// a thinking block, a text block and, when the last user text contains
// "tool", a Bash tool call. Text and tool call repeat the first pseudonym
// found in the request, so the return path has something to restore.
// "error" in the last user text yields a 529, "Abort" a slow stream for a
// client that disconnects.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

var (
	outDir = flag.String("out", "", "directory for received request bodies (empty: keep none)")
	delay  = flag.Duration("delay", 40*time.Millisecond, "pause between stream events")
	seq    atomic.Int64
	pseudo = regexp.MustCompile(`\b(?:[hdfu]-[0-9a-f]{12}|PF_[0-9a-f]{12})\b`)
)

func main() {
	addr := flag.String("addr", "127.0.0.1:9099", "listen address")
	flag.Parse()
	http.HandleFunc("/v1/messages", messages)
	http.HandleFunc("/v1/messages/count_tokens", countTokens)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("unexpected %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	})
	log.Printf("upstream listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, nil))
}

type request struct {
	Model    string            `json:"model"`
	Stream   bool              `json:"stream"`
	Messages []json.RawMessage `json:"messages"`
}

func record(r *http.Request, kind string, body []byte) int64 {
	n := seq.Add(1)
	if *outDir == "" {
		return n
	}
	headers := map[string]string{}
	for name, values := range r.Header {
		value := strings.Join(values, ", ")
		switch strings.ToLower(name) {
		case "authorization", "x-api-key", "cookie":
			value = fmt.Sprintf("<%d bytes>", len(value))
		}
		headers[name] = value
	}
	meta, _ := json.MarshalIndent(map[string]any{"seq": n, "kind": kind, "path": r.URL.String(), "headers": headers, "len": len(body)}, "", "  ")
	base := filepath.Join(*outDir, fmt.Sprintf("%04d-%s", n, kind))
	_ = os.WriteFile(base+".json", body, 0o600)
	_ = os.WriteFile(base+".meta.json", meta, 0o600)
	return n
}

func countTokens(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	record(r, "count", body)
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"input_tokens":%d}`, len(body)/4)
}

// lastUser returns the text of the last user message and whether it carries
// a tool result.
func lastUser(msgs []json.RawMessage) (string, bool) {
	for i := len(msgs) - 1; i >= 0; i-- {
		var m struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		}
		if json.Unmarshal(msgs[i], &m) != nil || m.Role != "user" {
			continue
		}
		var s string
		if json.Unmarshal(m.Content, &s) == nil {
			return s, false
		}
		var blocks []map[string]any
		_ = json.Unmarshal(m.Content, &blocks)
		var parts []string
		tool := false
		for _, b := range blocks {
			if b["type"] == "tool_result" {
				tool = true
			}
			if t, ok := b["text"].(string); ok {
				parts = append(parts, t)
			}
		}
		return strings.Join(parts, "\n"), tool
	}
	return "", false
}

func messages(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	n := record(r, "messages", body)
	var req request
	_ = json.Unmarshal(body, &req)
	text, toolResult := lastUser(req.Messages)
	seen := pseudo.Find(body)
	echo := "no pseudonym"
	if seen != nil {
		echo = string(seen)
	}
	if strings.Contains(text, "error") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(529)
		io.WriteString(w, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`)
		return
	}
	useTool := strings.Contains(text, "tool") && !toolResult
	slow := strings.Contains(text, "Abort")
	answer := fmt.Sprintf("Answer %d: I saw %s.\n\n```go\nfmt.Println(%q)\n```\n", n, echo, echo)
	thinking := fmt.Sprintf("The user asks about %s. I answer briefly.", echo)
	command := fmt.Sprintf(`{"command":"ls -la /srv/%s","description":"Show the directory"}`, echo)
	usage := map[string]int{"input_tokens": 12, "cache_creation_input_tokens": len(body) / 40, "cache_read_input_tokens": len(body) / 5, "output_tokens": 1}

	if !req.Stream {
		content := []map[string]any{
			{"type": "thinking", "thinking": thinking, "signature": "c2lnbmF0dXI="},
			{"type": "text", "text": answer},
		}
		stop := "end_turn"
		if useTool {
			var input map[string]any
			_ = json.Unmarshal([]byte(command), &input)
			content = append(content, map[string]any{"type": "tool_use", "id": fmt.Sprintf("toolu_lab_%04d", n), "name": "Bash", "input": input})
			stop = "tool_use"
		}
		usage["output_tokens"] = 42
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"id": fmt.Sprintf("msg_lab_%04d", n), "type": "message", "role": "assistant", "model": req.Model,
			"content": content, "stop_reason": stop, "stop_sequence": nil, "usage": usage,
		})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	flusher, _ := w.(http.Flusher)
	pause := *delay
	if slow {
		pause = 300 * time.Millisecond
	}
	send := func(event string, data any) bool {
		raw, _ := json.Marshal(data)
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, raw); err != nil {
			return false
		}
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(pause)
		return r.Context().Err() == nil
	}
	ok := send("message_start", map[string]any{"type": "message_start", "message": map[string]any{
		"id": fmt.Sprintf("msg_lab_%04d", n), "type": "message", "role": "assistant", "model": req.Model,
		"content": []any{}, "stop_reason": nil, "stop_sequence": nil, "usage": usage,
	}})
	block := func(index int, start map[string]any, deltas []map[string]any) {
		if !ok {
			return
		}
		ok = send("content_block_start", map[string]any{"type": "content_block_start", "index": index, "content_block": start})
		for _, d := range deltas {
			if !ok {
				return
			}
			ok = send("content_block_delta", map[string]any{"type": "content_block_delta", "index": index, "delta": d})
		}
		if ok {
			ok = send("content_block_stop", map[string]any{"type": "content_block_stop", "index": index})
		}
	}
	block(0, map[string]any{"type": "thinking", "thinking": "", "signature": ""}, append(
		pieces(thinking, 9, func(s string) map[string]any { return map[string]any{"type": "thinking_delta", "thinking": s} }),
		map[string]any{"type": "signature_delta", "signature": "c2lnbmF0dXI="}))
	block(1, map[string]any{"type": "text", "text": ""},
		pieces(answer, 7, func(s string) map[string]any { return map[string]any{"type": "text_delta", "text": s} }))
	stop := "end_turn"
	if useTool {
		stop = "tool_use"
		block(2, map[string]any{"type": "tool_use", "id": fmt.Sprintf("toolu_lab_%04d", n), "name": "Bash", "input": map[string]any{}},
			pieces(command, 11, func(s string) map[string]any { return map[string]any{"type": "input_json_delta", "partial_json": s} }))
	}
	if slow {
		for i := 0; ok && i < 40; i++ {
			ok = send("ping", map[string]any{"type": "ping"})
		}
	}
	if ok {
		ok = send("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": stop, "stop_sequence": nil}, "usage": map[string]int{"output_tokens": 42}})
	}
	if ok {
		send("message_stop", map[string]any{"type": "message_stop"})
	}
	if !ok {
		log.Printf("request %d: client went away", n)
	}
}

// pieces cuts s into runs of at least size runes, ending after a blank, so
// a pseudonym stays whole in one delta and the hooks can count it.
func pieces(s string, size int, wrap func(string) map[string]any) []map[string]any {
	runes := []rune(s)
	var out []map[string]any
	start := 0
	for i, r := range runes {
		if (r == ' ' || r == '\n') && i+1-start >= size {
			out = append(out, wrap(string(runes[start:i+1])))
			start = i + 1
		}
	}
	if start < len(runes) {
		out = append(out, wrap(string(runes[start:])))
	}
	return out
}
