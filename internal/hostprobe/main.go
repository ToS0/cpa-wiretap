// Command hostprobe installs a built wiretap library into a real CLIProxyAPI the
// way the plugin store does and drives it as client and upstream at once. It
// talks to nothing outside this machine and needs no network.
//
//	go run ./internal/hostprobe -host <cli-proxy-api> -plugin <library> [-filter <pseudonymizer library>]
//
// It checks that a plain installation records nothing and says why, that with a
// priority the wire log appears next to the installed library with mode 0600,
// holds the conversation and no credential, and that the traffic stays as it
// is. With -filter it also checks the order of the two plugins: the client gets
// its originals back, and none of them is in the wire log, in either direction.
// Exit status 0 means all of it holds.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	clientKey = "probe-client-key"
	model     = "claude-sonnet-5-5"
)

const messagesPath = "/" + "v1/messages"

var failed bool

// values are what a filter in front replaces: an e-mail address, a network
// address and a directory.
var values = []string{
	"sophie.probe@example.org",
	strings.Join([]string{"10", "20", "30", "40"}, "."),
	"kunde-probe",
}

func sentence() string {
	return "Write to " + values[0] + " that " + values[1] + " is back, see /home/" + values[2] + "/notes.txt today."
}

// leaks reports whether text carries one of the values.
func leaks(text string) bool {
	for _, v := range values {
		if strings.Contains(text, v) {
			return true
		}
	}
	return false
}

func check(ok bool, format string, args ...any) {
	mark := "ok  "
	if !ok {
		mark, failed = "FAIL", true
	}
	fmt.Printf("%s %s\n", mark, fmt.Sprintf(format, args...))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "hostprobe:", err)
		os.Exit(1)
	}
}

// upstream answers every Messages request with the text of the last user
// message, so what goes out also comes back.
type upstream struct {
	mu   sync.Mutex
	seen []string
}

func (u *upstream) take() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	all := strings.Join(u.seen, "\n")
	u.seen = nil
	return all
}

func lastText(body []byte) string {
	var req struct {
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &req) != nil || len(req.Messages) == 0 {
		return ""
	}
	raw := req.Messages[len(req.Messages)-1].Content
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return text
	}
	var blocks []struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(raw, &blocks)
	for _, b := range blocks {
		text += b.Text
	}
	return text
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.seen = append(u.seen, string(body))
	u.mu.Unlock()
	text := lastText(body)
	var req struct {
		Stream bool `json:"stream"`
	}
	_ = json.Unmarshal(body, &req)
	message := map[string]any{
		"id": "msg_probe", "type": "message", "role": "assistant", "model": model,
		"content": []any{}, "stop_reason": nil, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 1, "output_tokens": 1},
	}
	if !req.Stream {
		message["content"] = []any{map[string]any{"type": "text", "text": text}}
		message["stop_reason"] = "end_turn"
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(message)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	event := func(name string, data map[string]any) {
		data["type"] = name
		raw, _ := json.Marshal(data)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", name, raw)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	event("message_start", map[string]any{"message": message})
	event("content_block_start", map[string]any{"index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
	// Five bytes at a time, so every pseudonym is split over several deltas.
	for len(text) > 0 {
		n := min(5, len(text))
		event("content_block_delta", map[string]any{"index": 0, "delta": map[string]any{"type": "text_delta", "text": text[:n]}})
		text = text[n:]
	}
	event("content_block_stop", map[string]any{"index": 0})
	event("message_delta", map[string]any{"delta": map[string]any{"stop_reason": "end_turn"}, "usage": map[string]any{"output_tokens": 1}})
	event("message_stop", map[string]any{})
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type host struct {
	binary, dir string
	upstream    string
	port        int
	cmd         *exec.Cmd
	exited      chan struct{}
	log         *syncBuffer
}

// start writes the configuration with the given blocks under plugins.configs,
// runs the proxy and waits for the registration line of wiretap.
func (h *host) start(blocks string) {
	h.port = freePort()
	config := fmt.Sprintf(`config-version: 8
server:
  host: "127.0.0.1"
  port: %d
access:
  api-keys: ["%s"]
api-keys:
  claude:
    - name: probe
      keys:
        - api-key: "probe-upstream-key"
      base-url: "%s"
oauth:
  auth-dir: %q
observability:
  logs:
    logging-to-file: false
plugins:
  enabled: true
  dir: %q
  configs:
%s`, h.port, clientKey, h.upstream, filepath.Join(h.dir, "auths"), filepath.Join(h.dir, "plugins"), blocks)
	path := filepath.Join(h.dir, "config.yaml")
	must(os.WriteFile(path, []byte(config), 0o600))
	h.log = &syncBuffer{}
	h.cmd = exec.Command(h.binary, "-config", path)
	h.cmd.Dir = h.dir
	h.cmd.Stdout, h.cmd.Stderr = h.log, h.log
	must(h.cmd.Start())
	h.exited = make(chan struct{})
	go func(cmd *exec.Cmd, exited chan struct{}) {
		_ = cmd.Wait()
		close(exited)
	}(h.cmd, h.exited)
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		select {
		case <-h.exited:
			fmt.Println(h.log.String())
			must(fmt.Errorf("the proxy exited at start"))
		default:
		}
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", h.port), time.Second)
		if err != nil {
			continue
		}
		conn.Close()
		if strings.Contains(h.log.String(), "wiretap registered") {
			return
		}
	}
	fmt.Println(h.log.String())
	h.stop()
	must(fmt.Errorf("the plugin did not register within 20 s"))
}

func (h *host) stop() {
	_ = h.cmd.Process.Kill()
	<-h.exited
}

func (h *host) post(path string, body map[string]any) (int, string) {
	raw, err := json.Marshal(body)
	must(err)
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", h.port, path), bytes.NewReader(raw))
	must(err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+clientKey)
	req.Header.Set("X-Claude-Code-Session-Id", "00000000-0000-4000-8000-000000000001")
	client := http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	must(err)
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	must(err)
	return resp.StatusCode, string(out)
}

func messages(stream bool) map[string]any {
	return map[string]any{
		"model": model, "max_tokens": 64, "stream": stream,
		"messages": []any{map[string]any{"role": "user", "content": sentence()}},
	}
}

// streamText joins the text deltas of a streamed answer.
func streamText(body string) string {
	var b strings.Builder
	for line := range strings.Lines(body) {
		data, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue
		}
		var ev struct {
			Delta struct {
				Text string `json:"text"`
			} `json:"delta"`
		}
		if json.Unmarshal([]byte(data), &ev) == nil {
			b.WriteString(ev.Delta.Text)
		}
	}
	return b.String()
}

// recorded waits until the wire log holds n completed requests and returns it.
func recorded(path string, n int) string {
	var raw []byte
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		raw, _ = os.ReadFile(path)
		if strings.Count(string(raw), `"ev":"done"`) >= n {
			break
		}
	}
	return string(raw)
}

func install(library, dir, name string) {
	raw, err := os.ReadFile(library)
	must(err)
	must(os.WriteFile(filepath.Join(dir, name+filepath.Ext(library)), raw, 0o755))
}

func main() {
	binary := flag.String("host", "", "CLIProxyAPI binary")
	library := flag.String("plugin", "", "built wiretap library")
	filter := flag.String("filter", "", "built pseudonymizer library, optional")
	verbose := flag.Bool("v", false, "print the proxy's log")
	flag.Parse()
	if *binary == "" || *library == "" {
		flag.Usage()
		os.Exit(2)
	}
	binaryPath, err := filepath.Abs(*binary)
	must(err)

	dir, err := os.MkdirTemp("", "hostprobe-*")
	must(err)
	defer os.RemoveAll(dir)
	pluginDir := filepath.Join(dir, "plugins", runtime.GOOS, runtime.GOARCH)
	must(os.MkdirAll(pluginDir, 0o755))
	must(os.MkdirAll(filepath.Join(dir, "auths"), 0o700))
	install(*library, pluginDir, "wiretap")

	up := &upstream{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go func() { _ = http.Serve(listener, up) }()
	h := &host{binary: binaryPath, dir: dir, upstream: "http://" + listener.Addr().String()}
	stop := func() {
		if *verbose {
			fmt.Println(h.log.String())
		}
		h.stop()
	}
	wire := filepath.Join(pluginDir, "wiretap", "wire.jsonl")

	h.start("    wiretap:\n      enabled: true\n")
	status, answer := h.post(messagesPath, messages(false))
	check(status == 200 && strings.Contains(answer, sentence()), "plain installation: status %d, the traffic passes", status)
	time.Sleep(300 * time.Millisecond)
	_, errStat := os.Stat(filepath.Dir(wire))
	check(os.IsNotExist(errStat), "plain installation: nothing is recorded")
	check(strings.Contains(h.log.String(), "records nothing: set priority"), "plain installation: the log says why")
	stop()

	h.start("    wiretap:\n      enabled: true\n      priority: 200\n")
	status, answer = h.post(messagesPath, messages(false))
	check(status == 200 && strings.Contains(answer, sentence()), "recording: status %d, whole answer unchanged", status)
	status, answer = h.post(messagesPath, messages(true))
	check(status == 200 && streamText(answer) == sentence(), "recording: status %d, stream unchanged", status)
	log := recorded(wire, 2)
	check(strings.Count(log, `"ev":"done"`) == 2 && strings.Contains(log, values[0]), "recording: both requests are in the wire log next to the library")
	check(!strings.Contains(log, clientKey) && !strings.Contains(log, "probe-upstream-key"), "recording: no credential in the wire log")
	if info, err := os.Stat(wire); err == nil && runtime.GOOS != "windows" {
		if runtime.GOOS != "windows" {
			check(info.Mode().Perm() == 0o600, "recording: mode %04o", info.Mode().Perm())
		}
	}
	var wg sync.WaitGroup
	var same atomic.Int32
	const parallel = 128
	for range parallel {
		wg.Go(func() {
			if status, answer := h.post(messagesPath, messages(true)); status == 200 && streamText(answer) == sentence() {
				same.Add(1)
			}
		})
	}
	wg.Wait()
	check(same.Load() == parallel, "recording: %d of %d parallel streams unchanged", same.Load(), parallel)
	log = recorded(wire, 2+parallel)
	check(strings.Count(log, `"ev":"done"`) == 2+parallel, "recording: all of them are in the wire log")
	stop()

	if *filter != "" {
		must(os.RemoveAll(filepath.Dir(wire)))
		install(*filter, pluginDir, "pseudonymizer")
		up.take()
		h.start("    pseudonymizer:\n      enabled: true\n    wiretap:\n      enabled: true\n      priority: 200\n")
		_, whole := h.post(messagesPath, messages(false))
		_, stream := h.post(messagesPath, messages(true))
		check(strings.Contains(whole, sentence()) && streamText(stream) == sentence(), "with a filter: the client gets its originals back")
		log = recorded(wire, 2)
		check(strings.Count(log, `"ev":"done"`) == 2 && strings.Contains(log, "Write to u-") && !leaks(log), "with a filter: the wire log holds pseudonyms and no original, in either direction")
		sent := up.take()
		check(strings.Contains(sent, "Write to u-") && !leaks(sent), "with a filter: the upstream got pseudonyms and no original")
		stop()
	}

	if failed {
		os.RemoveAll(dir)
		os.Exit(1)
	}
}
