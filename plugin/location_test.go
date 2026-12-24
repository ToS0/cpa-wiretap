package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestInstalledDir(t *testing.T) {
	cwd := t.TempDir()
	plugins := filepath.Join(cwd, "plugins", runtime.GOOS, runtime.GOARCH)
	if err := os.MkdirAll(plugins, 0o755); err != nil {
		t.Fatal(err)
	}
	cached := filepath.Join(os.TempDir(), cacheDir, "cache", "0123", "cliproxy-plugin-wiretap-ab.so")
	if got := installedDir(cached, cwd); got != "" {
		t.Errorf("from the cache, no library installed: %q, want none", got)
	}
	if err := os.WriteFile(filepath.Join(plugins, "wiretap-v1.0.0.so"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for library, want := range map[string]string{
		"":                                   "",
		filepath.Join(plugins, "wiretap.so"): plugins,
		filepath.Join(plugins, shadowDir, "cliproxy-plugin-wiretap-ab.so"): plugins,
		cached: plugins,
	} {
		if got := installedDir(library, cwd); got != want {
			t.Errorf("installedDir(%q) = %q, want %q", library, got, want)
		}
	}
}
