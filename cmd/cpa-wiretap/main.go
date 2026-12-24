// Command cpa-wiretap shows the wire log of the wiretap plugin and the
// request log of CLIProxyAPI live in a browser tab on 127.0.0.1.
//
//	cpa-wiretap                      server from ~/.config/cpa-wiretap/config.yaml
//	cpa-wiretap -local DIR           a directory laid out like the stack, e.g. the lab
//
// Everything it shows lives in its memory. The one file it writes holds the
// names the user gave sessions and which ones they hid, by default
// ~/.local/state/cpa-wiretap/sessions.json.
//
// Unless started with -no-audit, it switches pseudonymizer's audit log
// on in the host configuration while it runs, and after Ctrl+C takes the
// line out again and deletes the file.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/ToS0/cpa-wiretap/internal/labels"
	"github.com/ToS0/cpa-wiretap/internal/server"
	"github.com/ToS0/cpa-wiretap/internal/source"
	"github.com/ToS0/cpa-wiretap/internal/tap"
	"github.com/ToS0/cpa-wiretap/internal/words"
	"github.com/ToS0/cpa-wiretap/web"
)

const template = `server: admin@proxy-host           # ssh destination or Host from ~/.ssh/config
stack: /path/to/compose/stack       # directory with config.yaml and logs/ on the server
service: cliproxyapi                # compose service of the proxy
container_config: /path/in/container/config.yaml
wire_file: plugins/linux/amd64/wiretap/wire.jsonl   # relative to stack or absolute
`

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

func defaultConfig() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "config.yaml"
	}
	return filepath.Join(dir, "cpa-wiretap", "config.yaml")
}

func loadConfig(path string) (source.SSHConfig, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return source.SSHConfig{}, fmt.Errorf("configuration missing: %s\ntemplate:\n\n%s", path, template)
	}
	if err != nil {
		return source.SSHConfig{}, err
	}
	values, err := tap.ParseFlatYAML(raw)
	if err != nil {
		return source.SSHConfig{}, fmt.Errorf("%s: %w", path, err)
	}
	var cfg source.SSHConfig
	fields := map[string]*string{
		"server": &cfg.Server, "stack": &cfg.Stack, "service": &cfg.Service,
		"container_config": &cfg.ContainerConfig, "wire_file": &cfg.WireFile, "plugin_dir": &cfg.PluginDir,
		"container_plugin_dir": &cfg.ContainerPluginDir,
	}
	var unknown []string
	for k, v := range values {
		dst, ok := fields[k]
		if !ok {
			unknown = append(unknown, k)
			continue
		}
		s, ok := v.(string)
		if !ok {
			return cfg, fmt.Errorf("%s: %s must be a single value", path, k)
		}
		*dst = s
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return cfg, fmt.Errorf("%s: unknown keys %v", path, unknown)
	}
	return cfg, nil
}

func openBrowser(url string) {
	cmd := exec.Command("xdg-open", url)
	if err := cmd.Start(); err != nil {
		log.Printf("browser not opened: %v", err)
		return
	}
	go func() { _ = cmd.Wait() }()
}

func main() {
	configPath := flag.String("config", defaultConfig(), "configuration file for the server")
	local := flag.String("local", "", "read a local directory instead of using ssh, such as the lab's")
	wireFile := flag.String("wire-file", source.DefaultWireFile, "with -local: wire log relative to the directory")
	containerDir := flag.String("container-dir", source.DefaultContainerDir, "with -local: where the container mounts the directory")
	addr := flag.String("addr", "127.0.0.1:0", "address of the HTTP server, loopback only")
	noBrowser := flag.Bool("no-browser", false, "do not open a browser, only print the address")
	statePath := flag.String("state", "", "file for session names, hidden sessions and the language (default ~/.local/state/cpa-wiretap/sessions.json)")
	noAudit := flag.Bool("no-audit", false, "do not switch on pseudonymizer's audit log")
	lang := flag.String("lang", "", "language of the tab for this run, e.g. en or de; ahead of the one chosen in the tab")
	dicts := flag.String("words", words.Default(), "dictionaries for the mark “word” in the replacements, comma-separated: names in "+words.Dir+" such as de_DE, or paths to .dic files; empty for none")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("cpa-wiretap", version)
		return
	}
	log.SetPrefix("cpa-wiretap: ")

	if *statePath == "" {
		p, err := labels.DefaultPath()
		if err != nil {
			log.Fatal(err)
		}
		*statePath = p
	}
	book, err := labels.Open(*statePath)
	if err != nil {
		log.Fatalf("state file unreadable: %v\nRepair the file or move it aside; the app does not overwrite it.", err)
	}

	var src source.Source
	if *local != "" {
		l, err := source.NewLocal(*local, *wireFile)
		if err != nil {
			log.Fatal(err)
		}
		if err := l.SetContainerDir(*containerDir); err != nil {
			log.Fatal(err)
		}
		src = l
	} else {
		cfg, err := loadConfig(*configPath)
		if err != nil {
			log.Fatal(err)
		}
		s, err := source.NewSSH(cfg)
		if err != nil {
			log.Fatalf("%s: %v", *configPath, err)
		}
		defer s.Close()
		src = s
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hub := server.NewHub()
	app := server.NewApp(ctx, src, hub, log.Default())
	if !*noAudit {
		app.EnableAudit()
	}
	srv, err := server.New(app, hub, web.FS, book)
	if err != nil {
		log.Fatal(err)
	}
	if *lang != "" {
		if err := srv.OverrideLanguage(*lang); err != nil {
			log.Fatal(err)
		}
	}
	wanted := words.Resolve(*dicts)
	dict := words.New(wanted...)
	if len(dict.Files()) < len(wanted) {
		log.Printf("dictionaries: found %v of %q; the mark “word” uses only those", dict.Files(), *dicts)
	}
	srv.SetWords(dict)
	ln, url, err := srv.Listen(*addr)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "cpa-wiretap reads %s\nTab: %s\nCtrl+C quits.\n", src.Describe(), url)
	if !*noBrowser {
		openBrowser(url)
	}
	ran := make(chan struct{})
	go func() {
		app.Run(ctx)
		close(ran)
	}()
	if err := srv.Serve(ctx, ln); err != nil {
		log.Print(err)
	}
	stop() // from here a second Ctrl+C ends the app at once
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
	}
	if !*noAudit {
		fmt.Fprintln(os.Stderr, "Cleaning up the audit log; a second Ctrl+C stops this, and the next start cleans up instead.")
		cleanup, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		err := app.StopAudit(cleanup, func(msg string) { fmt.Fprintln(os.Stderr, msg) })
		cancel()
		if err != nil {
			log.Printf("audit log: %v", err)
		}
	}
}
