package hostlog

import (
	"strings"
	"testing"
)

// A made-up file in the host's layout.
const sample = `=== REQUEST INFO ===
Version: v8.0.77
URL: /v1/messages
Method: POST
Timestamp: 2026-12-05T03:15:06.369937972+08:00

=== HEADERS ===
Authorization: Bearer erfunden
Content-Type: application/json

=== REQUEST BODY ===
{"messages":[{"role":"user","content":"Hallo Klartext"}]}

=== API REQUEST 1 ===
Timestamp: 2026-12-05T03:15:06.37+08:00
Upstream URL: http://127.0.0.1:9099/v1/messages?beta=true
Auth: erfunden

Headers:
Content-Type: application/json

Body:
{"messages":[{"role":"user","content":"Hallo Pseudonym"}]}

=== API RESPONSE 1 ===
Timestamp: 2026-12-05T03:15:06.5+08:00

Status: 200
Headers:
Content-Type: text/event-stream

Body:
event: message_stop
data: {"type":"message_stop"}

=== RESPONSE ===
Status: 200

Headers:
Content-Type: text/event-stream

Body:
event: content_block_delta
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Klartext zurück"}}
`

func TestParse(t *testing.T) {
	name := "v1-messages-2026-12-05T031506-57e6b400.log"
	f := Parse(name, []byte(sample))
	if f.Short != "57e6b400" || f.Error || f.URL != "/v1/messages" || f.Time.IsZero() {
		t.Fatalf("head %+v", f)
	}
	if string(f.ClientBody) != `{"messages":[{"role":"user","content":"Hallo Klartext"}]}` {
		t.Fatalf("client %s", f.ClientBody)
	}
	if len(f.Attempts) != 1 || !strings.Contains(string(f.Upstream()), "Hallo Pseudonym") || f.Attempts[0].Status != 200 {
		t.Fatalf("attempts %+v", f.Attempts)
	}
	if !strings.HasPrefix(string(f.Attempts[0].Response), "event: message_stop") {
		t.Fatalf("upstream response %q", f.Attempts[0].Response)
	}
	if f.Status != 200 || !strings.Contains(string(f.Response), "Klartext zurück") {
		t.Fatalf("response %d %q", f.Status, f.Response)
	}
	if strings.Contains(string(f.ClientBody)+string(f.Upstream()), "erfunden") {
		t.Fatal("a header value leaked into a body")
	}
}

func TestNames(t *testing.T) {
	good := []string{
		"v1-messages-2026-12-05T031506-57e6b400.log",
		"error-v1-messages-2026-12-05T030242-3c588225.log",
		"v1-messages-count_tokens-2026-12-05T031506-57e6b400.log",
	}
	for _, n := range good {
		if !ValidName(n) {
			t.Errorf("%s rejected", n)
		}
	}
	bad := []string{"../config.yaml", "v1-messages-2026-12-05T031506-57e6b400.log; rm -rf x", "v1-messages-x.log", "main.log", "v1-messages-2026-12-05T031506-57E6.log"}
	for _, n := range bad {
		if ValidName(n) {
			t.Errorf("%s accepted", n)
		}
	}
	if _, short, ok := NameInfo(good[2]); !ok || short != "57e6b400" {
		t.Fatal("count_tokens name")
	}
}
