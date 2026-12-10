// Command client drives the local environment like Claude Code would: one
// session with a growing main conversation whose cache_control mark moves
// every round, a subagent and a side request under the same session, a
// count_tokens call, a second session identified only by metadata.user_id,
// an upstream error and a stream the client abandons. All content is made
// up. For each request it prints the status and whether the answer the
// client got still carries a pseudonym form, which would be a fault of the
// return path.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	base   = flag.String("base", "http://127.0.0.1:18317", "proxy base URL")
	key    = flag.String("key", "lab-client-key", "client key of the proxy")
	model  = flag.String("model", "claude-sonnet-5-5", "model name, one the host's catalog knows")
	rounds = flag.Int("rounds", 3, "rounds of the main conversation")
	pseudo = regexp.MustCompile(`\b(?:[hdfu]-[0-9a-f]{12}|PF_[0-9a-f]{12})\b`)
	failed = 0
)

type msg = map[string]any

func uuid() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

const workdir = "/home/labuser/projects/demo"

func systemPrompt(agent bool) []msg {
	role := "You are Claude Code, a CLI for software work."
	if agent {
		role = "You are a subagent of Claude Code. Search the code and report."
	}
	return []msg{
		{"type": "text", "text": "x-anthropic-billing-header: cc_version=9.9.9; cc_entrypoint=cli;"},
		{"type": "text", "text": role + "\n\nWorking directory: " + workdir + "\nPlatform: linux", "cache_control": msg{"type": "ephemeral"}},
	}
}

func tools() []msg {
	schema := func(field string) msg {
		return msg{"type": "object", "properties": msg{field: msg{"type": "string"}}, "required": []string{field}}
	}
	return []msg{
		{"name": "Bash", "description": "Run a shell command.", "input_schema": schema("command")},
		{"name": "Read", "description": "Read a file.", "input_schema": schema("file_path"), "cache_control": msg{"type": "ephemeral"}},
	}
}

// markLast moves the single cache_control mark of the messages to the last
// block of the last message, as Claude Code does every round.
func markLast(messages []msg) []msg {
	out := make([]msg, len(messages))
	for i, m := range messages {
		copied := msg{}
		for k, v := range m {
			copied[k] = v
		}
		if blocks, ok := m["content"].([]msg); ok {
			nb := make([]msg, len(blocks))
			for j, b := range blocks {
				cb := msg{}
				for k, v := range b {
					if k != "cache_control" {
						cb[k] = v
					}
				}
				if i == len(messages)-1 && j == len(blocks)-1 {
					cb["cache_control"] = msg{"type": "ephemeral"}
				}
				nb[j] = cb
			}
			copied["content"] = nb
		}
		out[i] = copied
	}
	return out
}

type exchange struct {
	label   string
	session string
	agent   string
	userID  string
	body    msg
	path    string
	cancel  int // abandon the stream after this many events, 0 = read all
}

type result struct {
	status    int
	assistant msg
	text      string
	events    int
}

func send(x exchange) result {
	raw, _ := json.Marshal(x.body)
	path := x.path
	if path == "" {
		path = "/v1/messages"
	}
	ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
	defer stop()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, *base+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+*key)
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("User-Agent", "claude-cli/9.9.9 (external, cli)")
	if x.session != "" {
		req.Header.Set("X-Claude-Code-Session-Id", x.session)
	}
	if x.agent != "" {
		req.Header.Set("X-Claude-Code-Agent-Id", x.agent)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Printf("%-28s ERROR %v\n", x.label, err)
		failed++
		return result{}
	}
	defer resp.Body.Close()
	res := result{status: resp.StatusCode}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		body, _ := io.ReadAll(resp.Body)
		res.text = string(body)
		var m msg
		if json.Unmarshal(body, &m) == nil && m["content"] != nil {
			res.assistant = msg{"role": "assistant", "content": m["content"]}
		}
		return res
	}
	blocks := map[int]msg{}
	var order []int
	partial := map[int]*strings.Builder{}
	var all strings.Builder
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 1<<20), 1<<24)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		res.events++
		all.WriteString(line)
		all.WriteByte('\n')
		if x.cancel > 0 && res.events >= x.cancel {
			stop()
			break
		}
		var ev struct {
			Type         string         `json:"type"`
			Index        int            `json:"index"`
			ContentBlock msg            `json:"content_block"`
			Delta        map[string]any `json:"delta"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(line[5:])), &ev) != nil {
			continue
		}
		switch ev.Type {
		case "content_block_start":
			blocks[ev.Index] = ev.ContentBlock
			order = append(order, ev.Index)
			partial[ev.Index] = &strings.Builder{}
		case "content_block_delta":
			b := blocks[ev.Index]
			switch ev.Delta["type"] {
			case "text_delta":
				b["text"] = fmt.Sprint(b["text"]) + fmt.Sprint(ev.Delta["text"])
			case "thinking_delta":
				b["thinking"] = fmt.Sprint(b["thinking"]) + fmt.Sprint(ev.Delta["thinking"])
			case "signature_delta":
				b["signature"] = ev.Delta["signature"]
			case "input_json_delta":
				partial[ev.Index].WriteString(fmt.Sprint(ev.Delta["partial_json"]))
			}
		case "content_block_stop":
			if b := blocks[ev.Index]; b["type"] == "tool_use" {
				var input msg
				_ = json.Unmarshal([]byte(partial[ev.Index].String()), &input)
				b["input"] = input
			}
		}
	}
	content := make([]msg, 0, len(order))
	for _, i := range order {
		content = append(content, blocks[i])
	}
	res.assistant = msg{"role": "assistant", "content": content}
	res.text = all.String()
	return res
}

// visibleText is what the user reads of an answer: text blocks and tool
// inputs. Thinking is left out, because the privacy filter by its own rule
// leaves thinking blocks untouched in both directions.
func visibleText(r result) (string, int) {
	var b strings.Builder
	thinking := 0
	content, _ := r.assistant["content"].([]msg)
	if content == nil {
		if list, ok := r.assistant["content"].([]any); ok {
			for _, item := range list {
				if m, ok := item.(map[string]any); ok {
					content = append(content, m)
				}
			}
		}
	}
	for _, block := range content {
		switch block["type"] {
		case "text":
			b.WriteString(fmt.Sprint(block["text"]))
		case "tool_use":
			raw, _ := json.Marshal(block["input"])
			b.Write(raw)
		case "thinking":
			thinking += len(pseudo.FindAllString(fmt.Sprint(block["thinking"]), -1))
		}
	}
	if content == nil {
		return r.text, 0
	}
	return b.String(), thinking
}

func report(x exchange, r result) {
	text, thinking := visibleText(r)
	leaked := pseudo.FindAllString(text, -1)
	state := "ok"
	if len(leaked) > 0 {
		state = fmt.Sprintf("PSEUDONYM IN THE ANSWER: %v", leaked)
		failed++
	}
	fmt.Printf("%-28s status %d  events %3d  pseudonyms in thinking %d  %s\n", x.label, r.status, r.events, thinking, state)
}

func body(system []msg, messages []msg, stream bool, userID string) msg {
	b := msg{
		"model":      *model,
		"max_tokens": 32000,
		"stream":     stream,
		"system":     system,
		"tools":      tools(),
		"messages":   markLast(messages),
		"thinking":   msg{"type": "enabled", "budget_tokens": 2048},
	}
	if userID != "" {
		b["metadata"] = msg{"user_id": userID}
	}
	return b
}

func userText(text string) msg {
	return msg{"role": "user", "content": []msg{{"type": "text", "text": text}}}
}

func toolResults(assistant msg) msg {
	var out []msg
	content, _ := assistant["content"].([]msg)
	for _, b := range content {
		if b["type"] == "tool_use" {
			out = append(out, msg{"type": "tool_result", "tool_use_id": b["id"],
				"content": "total 8\n-rw-r--r-- 1 labuser labuser 120 labhost7.conf\n-rw-r--r-- 1 labuser labuser 900 main.go"})
		}
	}
	return msg{"role": "user", "content": out}
}

func main() {
	flag.Parse()
	session := uuid()
	user := "user_" + strings.Repeat("ab", 32) + "_account_" + uuid() + "_session_" + session

	// Main conversation.
	history := []msg{{"role": "user", "content": []msg{
		{"type": "text", "text": "<system-reminder>\nAs you answer, you can use this context: today is a lab day.\n</system-reminder>"},
		{"type": "text", "text": "Use a tool to show what is in " + workdir + " on labhost7."},
	}}}
	for round := 1; round <= *rounds; round++ {
		x := exchange{label: fmt.Sprintf("main round %d", round), session: session, userID: user,
			body: body(systemPrompt(false), history, true, user)}
		r := send(x)
		report(x, r)
		if r.assistant == nil {
			break
		}
		history = append(history, r.assistant)
		if round == 1 {
			history = append(history, toolResults(r.assistant))
		} else {
			history = append(history, userText(fmt.Sprintf("Round %d: and what is in labhost7.conf?", round+1)))
		}
	}

	// Subagent under the same session.
	agent := "agent-" + uuid()[:8]
	sub := []msg{userText("Search " + workdir + " for calls of labhost7.")}
	for round := 1; round <= 2; round++ {
		x := exchange{label: fmt.Sprintf("subagent round %d", round), session: session, agent: agent, userID: user,
			body: body(systemPrompt(true), sub, true, user)}
		r := send(x)
		report(x, r)
		if r.assistant == nil {
			break
		}
		sub = append(sub, r.assistant, userText("Go on."))
	}

	// Side request without stream, like a title generation.
	side := exchange{label: "side request, no stream", session: session, userID: user,
		body: msg{"model": *model, "max_tokens": 512, "stream": false,
			"system":   []msg{{"type": "text", "text": "Generate a short title for this conversation."}},
			"messages": []msg{userText("Show the files on labhost7")}}}
	report(side, send(side))

	// count_tokens.
	count := exchange{label: "count_tokens", session: session, userID: user, path: "/v1/messages/count_tokens",
		body: msg{"model": *model, "messages": []msg{userText("How long is this on labhost7?")}}}
	report(count, send(count))

	// Second session, identified only through metadata.user_id.
	other := uuid()
	second := exchange{label: "second session (metadata)", userID: "user_" + strings.Repeat("cd", 32) + "_account_" + uuid() + "_session_" + other,
		body: body(systemPrompt(false), []msg{userText("Hello, I am on labhost7.")}, true, "")}
	second.body["metadata"] = msg{"user_id": second.userID}
	report(second, send(second))

	// Abandoned stream.
	abort := exchange{label: "abandoned by the client", session: session, userID: user, cancel: 6,
		body: body(systemPrompt(false), []msg{userText("Abort: a long answer about labhost7.")}, true, user)}
	report(abort, send(abort))

	// Upstream error, last: without disable-cooling it would cool the only key.
	fail := exchange{label: "upstream error 529", session: session, userID: user,
		body: body(systemPrompt(false), []msg{userText("Please produce an error.")}, true, user)}
	report(fail, send(fail))

	fmt.Printf("session %s, second session %s\n", session, other)
	if failed > 0 {
		os.Exit(1)
	}
}
