package answer

import (
	"testing"
)

const stream = `event: message_start
data: {"type":"message_start","message":{"usage":{"input_tokens":12,"cache_creation_input_tokens":30,"cache_read_input_tokens":900,"output_tokens":1}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Hm, "}}

event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"","thinking_chars":7}}

event: content_block_stop
data: {"type":"content_block_stop","index":0}

event: content_block_start
data: {"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Hallo "}}

event: content_block_delta
data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Welt"}}

event: content_block_start
data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}}

event: content_block_delta
data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"command\":"}}

event: content_block_delta
data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"\"ls\"}"}}

event: message_delta
data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}

event: message_stop
data: {"type":"message_stop"}
`

func TestFromStream(t *testing.T) {
	a := FromStream([]byte(stream))
	if len(a.Blocks) != 3 {
		t.Fatalf("blocks %d", len(a.Blocks))
	}
	if b := a.Blocks[0]; b.Type != "thinking" || b.Text != "Hm, " || b.ThinkingChars != 7 || !b.Done {
		t.Fatalf("thinking %+v", b)
	}
	if b := a.Blocks[1]; b.Text != "Hallo Welt" {
		t.Fatalf("text %+v", b)
	}
	if b := a.Blocks[2]; b.Name != "Bash" || b.ID != "toolu_1" || b.Text != `{"command":"ls"}` {
		t.Fatalf("tool %+v", b)
	}
	if a.StopReason != "tool_use" || !a.Finished {
		t.Fatalf("stop %q finished %v", a.StopReason, a.Finished)
	}
	if u := *a.Usage; u.Input != 12 || u.CacheRead != 900 || u.CacheCreation != 30 || u.Output != 42 || u.Total() != 942 {
		t.Fatalf("usage %+v", u)
	}
}

func TestFeedChanges(t *testing.T) {
	a := &Answer{}
	ch := a.Feed("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
	if len(ch) != 1 || !ch[0].Start || ch[0].Type != "text" {
		t.Fatalf("start %+v", ch)
	}
	ch = a.Feed("data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ab\"}}")
	if len(ch) != 1 || ch[0].Append != "ab" {
		t.Fatalf("delta %+v", ch)
	}
	if ch = a.Feed("event: ping\ndata: {\"type\":\"ping\"}\n\n"); len(ch) != 0 {
		t.Fatalf("ping %+v", ch)
	}
}

// Claude Opus 5.6 sends empty thinking deltas with estimates while it
// thinks, each since the last one or null, and the text only afterwards.
func TestThinkingEstimates(t *testing.T) {
	a := &Answer{}
	delta := func(fields string) []Change {
		return a.Feed(`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta",` + fields + `}}`)
	}
	a.Feed(`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`)
	if ch := delta(`"thinking":"","estimated_tokens":50`); len(ch) != 1 || ch[0].Type != "thinking" || ch[0].Tokens != 50 || ch[0].Append != "" {
		t.Fatalf("estimate %+v", ch)
	}
	if ch := delta(`"thinking":"","estimated_tokens":null`); len(ch) != 0 {
		t.Fatalf("null %+v", ch)
	}
	if ch := delta(`"thinking":"","estimated_tokens":150`); len(ch) != 1 || ch[0].Tokens != 150 {
		t.Fatalf("second estimate %+v", ch)
	}
	if ch := delta(`"thinking":"Hm."`); len(ch) != 1 || ch[0].Append != "Hm." || ch[0].Tokens != 0 {
		t.Fatalf("text %+v", ch)
	}
	if b := a.Blocks[0]; b.ThinkingTokens != 200 || b.Text != "Hm." || a.Events != 5 {
		t.Fatalf("block %+v, events %d", b, a.Events)
	}
}

func TestFromJSON(t *testing.T) {
	a, count := FromJSON([]byte(`{"type":"message","content":[{"type":"text","text":"Hi"},{"type":"tool_use","id":"t","name":"Read","input":{"file_path":"/x"}}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":4}}`))
	if count || len(a.Blocks) != 2 || a.Blocks[1].Text != `{"file_path":"/x"}` || a.Usage.Output != 4 {
		t.Fatalf("message %+v", a)
	}
	a, count = FromJSON([]byte(`{"input_tokens":77}`))
	if !count || a.Usage.Input != 77 {
		t.Fatalf("count %+v", a)
	}
	a, _ = FromJSON([]byte(`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`))
	if a.Error != "overloaded_error: Overloaded" {
		t.Fatalf("error %q", a.Error)
	}
	if Parse([]byte(stream)).Blocks[1].Text != "Hallo Welt" {
		t.Fatal("Parse stream")
	}
}
