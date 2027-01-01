// Package answer assembles an Anthropic Messages answer from its stream
// events or from a whole JSON body: blocks with their text, the stop reason
// and the usage counters. It runs incrementally, so a live view can show
// every delta.
package answer

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Block is one content block of the answer.
type Block struct {
	Index int    `json:"index"`
	Type  string `json:"type"`
	Name  string `json:"name,omitempty"`
	ID    string `json:"id,omitempty"`
	// Text is the text, the thinking or the tool input as JSON.
	Text string `json:"text"`
	// ThinkingChars is set when the wire log keeps only the length.
	ThinkingChars int `json:"thinking_chars,omitempty"`
	// ThinkingTokens adds up the provider's estimates of how much the model
	// has thought. Some models send the text of a thinking block only after
	// the reasoning in it ends; until then the estimates are all there is.
	ThinkingTokens int  `json:"thinking_tokens,omitempty"`
	Done           bool `json:"done,omitempty"`
}

// Usage are the token counters of an answer.
type Usage struct {
	Input         int `json:"input"`
	CacheRead     int `json:"cache_read"`
	CacheCreation int `json:"cache_creation"`
	Output        int `json:"output"`
}

// Total is all input tokens: fresh, read from the cache and written to it.
func (u Usage) Total() int { return u.Input + u.CacheRead + u.CacheCreation }

// Answer is the state of one answer.
type Answer struct {
	Blocks     []*Block `json:"blocks"`
	StopReason string   `json:"stop_reason,omitempty"`
	Usage      *Usage   `json:"usage,omitempty"`
	Error      string   `json:"error,omitempty"`
	Events     int      `json:"events"`
	Finished   bool     `json:"finished,omitempty"`
}

// Change describes what one event did, for a live view.
type Change struct {
	Index  int    `json:"index"`
	Type   string `json:"type,omitempty"`
	Name   string `json:"name,omitempty"`
	Append string `json:"append,omitempty"`
	Tokens int    `json:"tokens,omitempty"` // thinking tokens since the last estimate
	Start  bool   `json:"start,omitempty"`
	Stop   bool   `json:"stop,omitempty"`
}

func (a *Answer) block(index int, typ string) (*Block, bool) {
	for _, b := range a.Blocks {
		if b.Index == index {
			return b, false
		}
	}
	b := &Block{Index: index, Type: typ}
	a.Blocks = append(a.Blocks, b)
	return b, true
}

type event struct {
	Type         string          `json:"type"`
	Index        int             `json:"index"`
	ContentBlock json.RawMessage `json:"content_block"`
	Delta        struct {
		Type            string `json:"type"`
		Text            string `json:"text"`
		Thinking        string `json:"thinking"`
		ThinkingChars   int    `json:"thinking_chars"`
		EstimatedTokens int    `json:"estimated_tokens"` // null without an estimate
		PartialJSON     string `json:"partial_json"`
		StopReason      string `json:"stop_reason"`
	} `json:"delta"`
	Message struct {
		Usage json.RawMessage `json:"usage"`
	} `json:"message"`
	Usage json.RawMessage `json:"usage"`
	Error struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

type startBlock struct {
	Type          string          `json:"type"`
	Name          string          `json:"name"`
	ID            string          `json:"id"`
	Text          string          `json:"text"`
	Thinking      string          `json:"thinking"`
	ThinkingChars int             `json:"thinking_chars"`
	Input         json.RawMessage `json:"input"`
}

// Feed applies one SSE event, as the host hands it to the stream hook:
// "event: …" and "data: …" lines. Several data lines are taken one by one.
func (a *Answer) Feed(chunk string) []Change {
	var changes []Change
	for _, line := range strings.Split(chunk, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		changes = append(changes, a.feedData([]byte(strings.TrimSpace(line[5:])))...)
	}
	return changes
}

func (a *Answer) feedData(data []byte) []Change {
	var ev event
	if json.Unmarshal(data, &ev) != nil {
		return nil
	}
	a.Events++
	switch ev.Type {
	case "message_start":
		a.addUsage(ev.Message.Usage)
	case "content_block_start":
		var sb startBlock
		_ = json.Unmarshal(ev.ContentBlock, &sb)
		b, _ := a.block(ev.Index, sb.Type)
		b.Type, b.Name, b.ID = sb.Type, sb.Name, sb.ID
		b.Text = sb.Text + sb.Thinking
		b.ThinkingChars = sb.ThinkingChars
		if sb.Type == "tool_use" && len(sb.Input) > 0 && !bytes.Equal(bytes.TrimSpace(sb.Input), []byte("{}")) {
			b.Text = string(sb.Input)
		}
		return []Change{{Index: ev.Index, Type: b.Type, Name: b.Name, Start: true, Append: b.Text}}
	case "content_block_delta":
		b, _ := a.block(ev.Index, ev.Delta.Type)
		piece := ev.Delta.Text + ev.Delta.Thinking + ev.Delta.PartialJSON
		b.Text += piece
		b.ThinkingChars += ev.Delta.ThinkingChars
		b.ThinkingTokens += ev.Delta.EstimatedTokens
		if piece == "" && ev.Delta.ThinkingChars == 0 && ev.Delta.EstimatedTokens == 0 {
			return nil
		}
		return []Change{{Index: ev.Index, Type: b.Type, Append: piece, Tokens: ev.Delta.EstimatedTokens}}
	case "content_block_stop":
		b, _ := a.block(ev.Index, "")
		b.Done = true
		return []Change{{Index: ev.Index, Type: b.Type, Stop: true}}
	case "message_delta":
		if ev.Delta.StopReason != "" {
			a.StopReason = ev.Delta.StopReason
		}
		a.addUsage(ev.Usage)
	case "message_stop":
		a.Finished = true
	case "error":
		a.Error = strings.TrimSpace(ev.Error.Type + ": " + ev.Error.Message)
	}
	return nil
}

func (a *Answer) addUsage(raw json.RawMessage) {
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	var u struct {
		Input         *int `json:"input_tokens"`
		CacheRead     *int `json:"cache_read_input_tokens"`
		CacheCreation *int `json:"cache_creation_input_tokens"`
		Output        *int `json:"output_tokens"`
	}
	if json.Unmarshal(raw, &u) != nil {
		return
	}
	if a.Usage == nil {
		a.Usage = &Usage{}
	}
	set := func(dst *int, v *int) {
		if v != nil {
			*dst = *v
		}
	}
	set(&a.Usage.Input, u.Input)
	set(&a.Usage.CacheRead, u.CacheRead)
	set(&a.Usage.CacheCreation, u.CacheCreation)
	set(&a.Usage.Output, u.Output)
}

// FromJSON reads an answer without stream: a message, an error body or a
// count_tokens result. Count reports the latter.
func FromJSON(body []byte) (a *Answer, count bool) {
	a = &Answer{Finished: true}
	var msg struct {
		Type       string            `json:"type"`
		Content    []json.RawMessage `json:"content"`
		StopReason string            `json:"stop_reason"`
		Usage      json.RawMessage   `json:"usage"`
		Error      struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
		InputTokens *int `json:"input_tokens"`
	}
	if json.Unmarshal(body, &msg) != nil {
		a.Error = "answer is not JSON"
		return a, false
	}
	if msg.InputTokens != nil && msg.Content == nil && msg.Type == "" {
		a.Usage = &Usage{Input: *msg.InputTokens}
		return a, true
	}
	if msg.Type == "error" {
		a.Error = strings.TrimSpace(msg.Error.Type + ": " + msg.Error.Message)
		return a, false
	}
	for i, raw := range msg.Content {
		var sb startBlock
		_ = json.Unmarshal(raw, &sb)
		b := &Block{Index: i, Type: sb.Type, Name: sb.Name, ID: sb.ID, Text: sb.Text + sb.Thinking, ThinkingChars: sb.ThinkingChars, Done: true}
		if sb.Type == "tool_use" {
			b.Text = string(sb.Input)
		}
		a.Blocks = append(a.Blocks, b)
	}
	a.StopReason = msg.StopReason
	a.addUsage(msg.Usage)
	return a, false
}

// FromStream reads a whole stream as text, as the request log stores it.
func FromStream(text []byte) *Answer {
	a := &Answer{}
	a.Feed(string(text))
	return a
}

// Parse reads either form.
func Parse(body []byte) *Answer {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		a, _ := FromJSON(trimmed)
		return a
	}
	return FromStream(body)
}
