package wire

import (
	"reflect"
	"strings"
	"testing"
)

const sampleBody = `{
  "model": "claude-x",
  "tools": [
    {"name": "Bash", "input_schema": {"type": "object"}},
    {"name": "Read", "input_schema": {"type": "object"}, "cache_control": {"type": "ephemeral"}}
  ],
  "system": [{"type": "text", "text": "Grüße <b>&</b>", "cache_control": {"type": "ephemeral"}}],
  "messages": [
    {"role": "user", "content": "eins"},
    {"role": "assistant", "content": [{"type": "text", "text": "zwei", "price": 1.50}]},
    {"role": "user", "content": [{"type": "text", "text": "drei", "cache_control": {"type": "ephemeral", "ttl": "1h"}}]}
  ]
}`

func TestSplit(t *testing.T) {
	p, err := Split([]byte(sampleBody))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`[{"input_schema":{"type":"object"},"name":"Bash"},{"input_schema":{"type":"object"},"name":"Read"}]`,
		`[{"text":"Grüße <b>&</b>","type":"text"}]`,
		`{"content":"eins","role":"user"}`,
		`{"content":[{"price":1.50,"text":"zwei","type":"text"}],"role":"assistant"}`,
		`{"content":[{"text":"drei","type":"text"}],"role":"user"}`,
	}
	if !reflect.DeepEqual(p.Texts, want) {
		t.Fatalf("texts\n got %q\nwant %q", p.Texts, want)
	}
	if !reflect.DeepEqual(p.Marks, []int{0, 1, 4}) {
		t.Fatalf("marks %v", p.Marks)
	}
}

func TestSplitMarksDoNotChangeDigests(t *testing.T) {
	a, _ := Split([]byte(sampleBody))
	// The mark moves from the third message to the first, as between two
	// rounds of Claude Code.
	moved := strings.Replace(sampleBody, `"text": "drei", "cache_control": {"type": "ephemeral", "ttl": "1h"}`, `"text": "drei"`, 1)
	moved = strings.Replace(moved, `{"role": "user", "content": "eins"}`, `{"role": "user", "content": "eins", "cache_control": {"type": "ephemeral"}}`, 1)
	if moved == sampleBody {
		t.Fatal("replacement did not apply")
	}
	b, err := Split([]byte(moved))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(Digests(a.Texts), Digests(b.Texts)) {
		t.Fatal("moving a mark changed the digests")
	}
	if !reflect.DeepEqual(b.Marks, []int{0, 1, 2}) {
		t.Fatalf("marks %v", b.Marks)
	}
	reordered := `{"messages":[{"content":"eins","role":"user"}],"system":null}`
	c, _ := Split([]byte(reordered))
	d, _ := Split([]byte(`{"system":null,"messages":[{"role":"user","content":"eins"}]}`))
	if !reflect.DeepEqual(c.Texts, d.Texts) {
		t.Fatalf("key order changed the texts: %q vs %q", c.Texts, d.Texts)
	}
}

func TestSplitMissingParts(t *testing.T) {
	p, err := Split([]byte(`{"messages":[{"role":"user","content":"x"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.Texts[0] != "null" || p.Texts[1] != "null" || len(p.Texts) != 3 || p.Marks != nil {
		t.Fatalf("got %q %v", p.Texts, p.Marks)
	}
	if _, err := Split([]byte(`[1,2]`)); err == nil {
		t.Fatal("a list is no request")
	}
	if _, err := Split([]byte(`{"messages":"x"}`)); err == nil {
		t.Fatal("messages must be a list")
	}
}

func TestDigests(t *testing.T) {
	d := Digest("eins")
	if len(d) != DigestLen || d != Digest("eins") || d == Digest("zwei") {
		t.Fatalf("digest %q", d)
	}
	k1 := NewKeyed([]byte("schluessel-eins"))
	k2 := NewKeyed([]byte("schluessel-zwei"))
	a, b := k1.Digests([]string{"eins", "zwei"}), k1.Digests([]string{"eins", "zwei"})
	if !reflect.DeepEqual(a, b) {
		t.Fatal("keyed digests not stable")
	}
	if c := k2.Digests([]string{"eins"}); c[0] == a[0] {
		t.Fatal("different keys, same digest")
	}
	if a[0] == d {
		t.Fatal("keyed digest equals the plain one")
	}
}

func TestThinkingLength(t *testing.T) {
	text := `{"content":[{"signature":"c2ln","thinking":"Ich überlege.","type":"thinking"},{"text":"Hallo","type":"text"}],"role":"assistant"}`
	got := ThinkingLength(text)
	want := `{"content":[{"signature":"c2ln","thinking":"","thinking_chars":13,"type":"thinking"},{"text":"Hallo","type":"text"}],"role":"assistant"}`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if plain := `{"content":"x","role":"user"}`; ThinkingLength(plain) != plain {
		t.Fatal("text without thinking changed")
	}
}

func TestChunkThinkingLength(t *testing.T) {
	chunk := []byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Hmm, ja.\"}}\n\n")
	got := string(ChunkThinkingLength(chunk))
	want := "event: content_block_delta\ndata: {\"delta\":{\"thinking\":\"\",\"thinking_chars\":8,\"type\":\"thinking_delta\"},\"index\":0,\"type\":\"content_block_delta\"}\n\n"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	text := []byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"x\"}}\n\n")
	if string(ChunkThinkingLength(text)) != string(text) {
		t.Fatal("text delta changed")
	}
	estimate := []byte("data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"\",\"estimated_tokens\":150}}\n\n")
	if got := string(ChunkThinkingLength(estimate)); !strings.Contains(got, `"estimated_tokens":150`) {
		t.Fatalf("estimate lost: %s", got)
	}
}
