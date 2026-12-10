package source

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/msg"
)

// SSHConfig says where the proxy runs; it comes from the configuration file.
type SSHConfig struct {
	Server          string // ssh destination, user@host or a Host of ~/.ssh/config
	Stack           string // directory of the compose stack on the server
	Service         string // compose service of the proxy
	ContainerConfig string // config.yaml as the container sees it
	WireFile        string // current wire log, relative to Stack or absolute
	PluginDir       string // plugin libraries and the audit log, relative to Stack or absolute; DefaultPluginDir when empty
	// ContainerPluginDir is PluginDir as the container sees it; when empty,
	// PluginDir relative to the directory of ContainerConfig.
	ContainerPluginDir string
}

// SSH reads from the server with the user's ssh, its configuration and
// agent. A master connection, started on first use and restarted when it
// dies, carries all commands; without XDG_RUNTIME_DIR each command opens its
// own connection.
type SSH struct {
	cfg       SSHConfig
	names     WireNames
	wireDir   string
	auditPath string // on the server, relative to Stack or absolute
	auditLine string
	control   string

	mu     sync.Mutex
	master *exec.Cmd
}

var (
	destination = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@-]*$`)
	service     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
)

// NewSSH checks the configuration.
func NewSSH(cfg SSHConfig) (*SSH, error) {
	switch {
	case !destination.MatchString(cfg.Server):
		return nil, fmt.Errorf("server %q: expected user@host or a Host from ~/.ssh/config", cfg.Server)
	case !service.MatchString(cfg.Service):
		return nil, fmt.Errorf("service %q: only letters, digits, dot, dash and underscore", cfg.Service)
	case !path.IsAbs(cfg.Stack):
		return nil, fmt.Errorf("stack %q: expected an absolute path", cfg.Stack)
	case !path.IsAbs(cfg.ContainerConfig):
		return nil, fmt.Errorf("container_config %q: expected an absolute path", cfg.ContainerConfig)
	case cfg.WireFile == "":
		return nil, errors.New("wire_file is empty")
	}
	if cfg.PluginDir == "" {
		cfg.PluginDir = DefaultPluginDir
	}
	for _, p := range []string{cfg.Stack, cfg.ContainerConfig, cfg.WireFile, cfg.PluginDir} {
		if strings.ContainsAny(p, "\x00\n\r") {
			return nil, fmt.Errorf("path %q contains a control character", p)
		}
	}
	if cfg.ContainerPluginDir == "" {
		if path.IsAbs(cfg.PluginDir) {
			return nil, errors.New("plugin_dir is absolute; then container_plugin_dir is needed, the same folder as the container sees it")
		}
		cfg.ContainerPluginDir = path.Join(path.Dir(cfg.ContainerConfig), cfg.PluginDir)
	}
	if err := checkContainerPath(cfg.ContainerPluginDir); err != nil {
		return nil, err
	}
	names, err := NewWireNames(cfg.WireFile)
	if err != nil {
		return nil, err
	}
	s := &SSH{cfg: cfg, names: names, wireDir: path.Dir(cfg.WireFile), auditPath: path.Join(cfg.PluginDir, AuditName),
		auditLine: AuditLine(path.Join(cfg.ContainerPluginDir, AuditName))}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		s.control = filepath.Join(dir, fmt.Sprintf("cpa-wiretap-%d.ssh", os.Getpid()))
	}
	return s, nil
}

// Describe implements Source.
func (s *SSH) Describe() string { return "ssh " + s.cfg.Server }

// Current implements Source.
func (s *SSH) Current() string { return s.names.Current() }

// quote puts a value in single quotes for the remote shell.
func quote(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }

func (s *SSH) wirePath(name string) string { return quote(path.Join(s.wireDir, name)) }

func (s *SSH) args(remote string) []string {
	args := []string{"-o", "BatchMode=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3"}
	if s.control != "" {
		args = append(args, "-o", "ControlMaster=no", "-o", "ControlPath="+s.control)
	}
	return append(args, "--", s.cfg.Server, "cd "+quote(s.cfg.Stack)+" && "+remote)
}

// ensureMaster starts the master connection unless one runs. ssh falls back
// to a connection of its own while the master is not up.
func (s *SSH) ensureMaster() {
	if s.control == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master != nil {
		return
	}
	cmd := exec.Command("ssh", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
		"-o", "ControlMaster=yes", "-o", "ControlPersist=no", "-o", "ControlPath="+s.control, "-N", "--", s.cfg.Server)
	if cmd.Start() != nil {
		return
	}
	s.master = cmd
	go func() {
		_ = cmd.Wait()
		s.mu.Lock()
		if s.master == cmd {
			s.master = nil
		}
		s.mu.Unlock()
	}()
}

// Close ends the master connection.
func (s *SSH) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.master != nil && s.master.Process != nil {
		_ = s.master.Process.Kill()
	}
	if s.control != "" {
		_ = os.Remove(s.control)
	}
}

// run executes a fixed command and returns its output.
func (s *SSH) run(ctx context.Context, remote string) ([]byte, error) {
	return s.runWith(ctx, remote, nil)
}

// runWith is run with input on the command's standard input.
func (s *SSH) runWith(ctx context.Context, remote string, input io.Reader) ([]byte, error) {
	s.ensureMaster()
	cmd := exec.CommandContext(ctx, "ssh", s.args(remote)...)
	cmd.Stdin = input
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &limited{w: &errOut, n: 4 << 10}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("ssh: %w: %s", err, strings.TrimSpace(errOut.String()))
	}
	return out.Bytes(), nil
}

// stream runs a long simple command whose output the caller reads. The
// remote shell starts it in the background, waits on its own standard input
// and kills it when that closes, which happens when the local ssh ends;
// without that a command such as tail -F would live on until it next
// writes. A simple command, because the shell would put a list into a
// subshell and $! would name the subshell.
func (s *SSH) stream(ctx context.Context, simple string) (io.ReadCloser, error) {
	s.ensureMaster()
	wrapped := "{ " + simple + " & p=$!; read -r _; kill $p 2>/dev/null; }"
	cmd := exec.CommandContext(ctx, "ssh", s.args(wrapped)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var errOut bytes.Buffer
	cmd.Stderr = &limited{w: &errOut, n: 4 << 10}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &remoteStream{cmd: cmd, stdin: stdin, stdout: stdout, stderr: &errOut}, nil
}

type remoteStream struct {
	cmd    *exec.Cmd
	stdin  io.Closer
	stdout io.ReadCloser
	stderr *bytes.Buffer
	wait   sync.Once
	close  sync.Once
}

func (r *remoteStream) Read(p []byte) (int, error) {
	n, err := r.stdout.Read(p)
	if err == io.EOF {
		r.wait.Do(func() { _ = r.cmd.Wait() })
		if msg := strings.TrimSpace(r.stderr.String()); msg != "" {
			return n, fmt.Errorf("ssh stream ended: %s", lastLine(msg))
		}
	}
	return n, err
}

func (r *remoteStream) Close() error {
	r.close.Do(func() {
		_ = r.stdin.Close()
		if r.cmd.Process != nil {
			_ = r.cmd.Process.Kill()
		}
		r.wait.Do(func() { _ = r.cmd.Wait() })
	})
	return nil
}

func lastLine(s string) string {
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// limited keeps at most n bytes; ssh's own messages are short, a broken
// remote command should not fill memory.
type limited struct {
	w *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		l.w.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// Wire implements Source with sudo tail -F, which follows the name across
// rotation and reads a replaced or truncated file from its start.
func (s *SSH) Wire(ctx context.Context) (io.ReadCloser, error) {
	return s.stream(ctx, "sudo -n tail -n +1 -F -- "+s.wirePath(s.names.Current()))
}

// WatchLogs implements Source with inotifywait; it passes on only the names
// of the files written.
func (s *SSH) WatchLogs(ctx context.Context, fn func(name string)) error {
	rc, err := s.stream(ctx, "inotifywait -m -q -e close_write --format %f logs")
	if err != nil {
		return err
	}
	defer rc.Close()
	sc := bufio.NewScanner(rc)
	for sc.Scan() {
		if name := strings.TrimSpace(sc.Text()); checkLogName(name) == nil {
			fn(name)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("inotifywait ended")
}

const listFormat = `-printf '%f\t%s\t%T@\n'`

// Stats implements Source. The wire log may belong to root with mode 0600,
// so its folder is listed with sudo.
func (s *SSH) Stats(ctx context.Context) (Stats, error) {
	remote := `find logs -maxdepth 1 -type f \( -name 'v1-messages*.log' -o -name 'error-v1-messages*.log' \) ` + listFormat + ` 2>/dev/null; ` +
		`echo '#####'; sudo -n find ` + quote(s.wireDir) + ` -maxdepth 1 -type f -name ` + quote(s.names.Glob()) + ` ` + listFormat + `; ` +
		`echo '#####'; sudo -n find ` + quote(path.Dir(s.auditPath)) + ` -maxdepth 1 -type f -name ` + quote(AuditName+"*") + ` ` + listFormat + `; true`
	out, err := s.run(ctx, remote)
	if err != nil {
		return Stats{}, err
	}
	parts := bytes.Split(out, []byte("#####\n"))
	if len(parts) != 3 {
		return Stats{}, fmt.Errorf("stats: unexpected answer of %d bytes", len(out))
	}
	return Stats{
		Logs:  filter(parseList(parts[0]), func(n string) bool { return checkLogName(n) == nil }),
		Wire:  filter(parseList(parts[1]), s.names.Valid),
		Audit: filter(parseList(parts[2]), isAuditName),
	}, nil
}

func parseList(out []byte) []File {
	var files []File
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) != 3 {
			continue
		}
		size, err1 := strconv.ParseInt(parts[1], 10, 64)
		secs, err2 := strconv.ParseFloat(parts[2], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		files = append(files, File{Name: parts[0], Size: size, Mod: time.Unix(0, int64(secs*1e9))})
	}
	return files
}

// ReadLog implements Source; the host's logs are readable without sudo.
func (s *SSH) ReadLog(ctx context.Context, name string) ([]byte, error) {
	if err := checkLogName(name); err != nil {
		return nil, err
	}
	return s.run(ctx, "cat -- "+quote("logs/"+name))
}

// ReadWire implements Source.
func (s *SSH) ReadWire(ctx context.Context, name string) ([]byte, error) {
	if !s.names.Valid(name) {
		return nil, fmt.Errorf("not a wire-log file name: %q", name)
	}
	return s.run(ctx, "sudo -n cat -- "+s.wirePath(name))
}

// Switch implements Source: it counts the lines that switch the request log
// on, in config.yaml on the host and in the file the container reads.
func (s *SSH) Switch(ctx context.Context) (Switch, error) {
	grep := `grep -cE '^[[:space:]]*request-log:[[:space:]]*true' `
	out, err := s.run(ctx, grep+"config.yaml; docker compose exec -T "+s.cfg.Service+" "+grep+quote(s.cfg.ContainerConfig)+"; true")
	if err != nil {
		return Switch{}, err
	}
	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		return Switch{}, fmt.Errorf("switch not readable, answer was %q", strings.TrimSpace(string(out)))
	}
	host, err1 := strconv.Atoi(fields[0])
	container, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil {
		return Switch{}, fmt.Errorf("switch not readable, answer was %q", strings.TrimSpace(string(out)))
	}
	return Switch{Host: host > 0, Container: container > 0}, nil
}

// remoteToggle sets the switch with an in-place write, so
// the bind mount of the container keeps seeing the same inode.
const remoteToggle = `import re, sys
value = sys.argv[1]
path = "config.yaml"
text = open(path, encoding="utf-8").read()
text, count = re.subn(r"(?m)^([ \t]*)request-log:.*$", r"\g<1>request-log: " + value, text)
if count != 1:
    sys.exit(f"request-log {count} mal gefunden statt 1 mal, nichts geschrieben")
with open(path, "w", encoding="utf-8") as handle:
    handle.write(text)
`

// SetSwitch implements Source.
func (s *SSH) SetSwitch(ctx context.Context, on bool) (Switch, error) {
	value := "false"
	if on {
		value = "true"
	}
	if _, err := s.run(ctx, "sudo -n python3 -c "+quote(remoteToggle)+" "+value); err != nil {
		return Switch{}, err
	}
	return waitSwitch(ctx, s, on)
}

// waitSwitch polls until the container sees the value, up to 20 seconds;
// the host reloads its configuration when the file changes.
func waitSwitch(ctx context.Context, src Source, on bool) (Switch, error) {
	var sw Switch
	var err error
	for i := 0; i < 10; i++ {
		select {
		case <-ctx.Done():
			return sw, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		if sw, err = src.Switch(ctx); err == nil && sw.Container == on {
			return sw, nil
		}
	}
	if err != nil {
		return sw, err
	}
	return sw, msg.New("error.switch_not_seen", nil)
}

// Purge implements Source. It deletes by name what Stats lists, as Local
// does. A glob would not do: the folder of the wire log belongs to root
// with mode 0700, the remote shell cannot read it and leaves the glob as
// it is, and rm -f ignores a file of that name without a word. Afterwards
// Purge lists again and reports a file that is still there.
func (s *SSH) Purge(ctx context.Context, logs, wire bool) error {
	if !logs && !wire {
		return nil
	}
	before, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	cmds := purgeCommands(before, logs, wire, s.wireDir)
	if len(cmds) == 0 {
		return nil
	}
	for _, cmd := range cmds {
		if _, err := s.run(ctx, cmd); err != nil {
			return err
		}
	}
	after, err := s.Stats(ctx)
	if err != nil {
		return err
	}
	if left := leftover(before, after, logs, wire, s.names.Current()); len(left) > 0 {
		shown := left[:min(len(left), 5)]
		files := strings.Join(shown, ", ")
		if len(left) > len(shown) {
			return msg.New("error.purge_left_more", msg.Args{"files": files, "count": len(left) - len(shown)})
		}
		return msg.New("error.purge_left", msg.Args{"files": files})
	}
	return nil
}

// purgeChunk bounds one rm command. ssh hands the command to the remote
// shell as a single argument, and Linux takes at most 128 KiB for one.
const purgeChunk = 64 << 10

// purgeCommands builds the rm commands for the files in st, each path
// quoted, request-log files relative to the stack, wire-log files in
// wireDir.
func purgeCommands(st Stats, logs, wire bool, wireDir string) []string {
	var paths []string
	if logs {
		for _, f := range st.Logs {
			paths = append(paths, quote(path.Join("logs", f.Name)))
		}
	}
	if wire {
		for _, f := range st.Wire {
			paths = append(paths, quote(path.Join(wireDir, f.Name)))
		}
	}
	const head = "sudo -n rm -f --"
	var cmds []string
	cur := head
	for _, p := range paths {
		if cur != head && len(cur)+1+len(p) > purgeChunk {
			cmds = append(cmds, cur)
			cur = head
		}
		cur += " " + p
	}
	if cur != head {
		cmds = append(cmds, cur)
	}
	return cmds
}

// leftover names the files of before that after still lists. The current
// wire-log file is left out; the plugin opens it anew with its next line.
func leftover(before, after Stats, logs, wire bool, current string) []string {
	var left []string
	check := func(was, now []File, skip string) {
		still := map[string]bool{}
		for _, f := range now {
			still[f.Name] = true
		}
		for _, f := range was {
			if f.Name != skip && still[f.Name] {
				left = append(left, f.Name)
			}
		}
	}
	if logs {
		check(before.Logs, after.Logs, "")
	}
	if wire {
		check(before.Wire, after.Wire, current)
	}
	return left
}

// AuditState implements Source with grep for the marked line, in the file
// and in the container, as Switch does for request-log.
func (s *SSH) AuditState(ctx context.Context) (Switch, error) {
	grep := "grep -cE -- " + quote(auditGrep) + " "
	out, err := s.run(ctx, grep+"config.yaml; docker compose exec -T "+s.cfg.Service+" "+grep+quote(s.cfg.ContainerConfig)+"; true")
	if err != nil {
		return Switch{}, err
	}
	unreadable := msg.New("error.audit_state_unreadable", msg.Args{"answer": fmt.Sprintf("%q", strings.TrimSpace(string(out)))})
	fields := strings.Fields(string(out))
	if len(fields) != 2 {
		return Switch{}, unreadable
	}
	host, err1 := strconv.Atoi(fields[0])
	container, err2 := strconv.Atoi(fields[1])
	if err1 != nil || err2 != nil {
		return Switch{}, unreadable
	}
	return Switch{Host: host > 0, Container: container > 0}, nil
}

// SetAudit implements Source. The edit happens here, the server only
// compares the digest and writes, see remoteWrite.
func (s *SSH) SetAudit(ctx context.Context, on bool, before func(context.Context) error) error {
	old, err := s.run(ctx, "cat -- config.yaml")
	if err != nil {
		return err
	}
	text, changed, err := setAudit(old, on, s.auditLine)
	if err != nil || !changed {
		return err
	}
	if before != nil {
		if err := before(ctx); err != nil {
			return err
		}
	}
	_, err = s.runWith(ctx, "sudo -n python3 -c "+quote(remoteWrite)+" "+digest(old), bytes.NewReader(text))
	return err
}

// AuditLog implements Source with sudo tail -F; the privacyfilter writes the
// file with mode 0600.
func (s *SSH) AuditLog(ctx context.Context) (io.ReadCloser, error) {
	return s.stream(ctx, "sudo -n tail -n +1 -F -- "+quote(s.auditPath))
}

// PurgeAudit implements Source.
func (s *SSH) PurgeAudit(ctx context.Context) error {
	_, err := s.run(ctx, "sudo -n rm -f -- "+quote(s.auditPath)+" "+quote(s.auditPath+".1"))
	return err
}
