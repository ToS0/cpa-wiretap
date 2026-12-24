package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The host loads a copy of the library, not the installed file: from a
// directory .shadow next to it or, when that cannot be written, from a cache
// below the temporary directory (internal/pluginhost/shadow.go at v8.1.37). It
// tells the plugin neither place. The wire log belongs next to the installed
// file, because in a container that directory is the one kept on a volume.
const (
	shadowDir = ".shadow"
	cacheDir  = "cliproxy-pluginhost"
)

var defaultName = filepath.Join("wiretap", "wire.jsonl")

// defaultFile is the wire log of a block that names none. Where the
// installation cannot be told, it is relative to the working directory.
func defaultFile() string {
	cwd, _ := os.Getwd()
	return filepath.Join(installedDir(libraryPath(), cwd), defaultName)
}

// installedDir returns the directory of the installed library, given the path
// the host loaded, or "" when it cannot be told. For a copy in the temporary
// cache it looks at the host's default plugin directories below cwd and takes
// one that holds a wiretap library.
func installedDir(library, cwd string) string {
	if library == "" {
		return ""
	}
	dir := filepath.Dir(library)
	if filepath.Base(dir) == shadowDir {
		return filepath.Dir(dir)
	}
	rel, err := filepath.Rel(filepath.Join(os.TempDir(), cacheDir), dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return dir
	}
	for _, candidate := range []string{
		filepath.Join(cwd, "plugins", runtime.GOOS, runtime.GOARCH),
		filepath.Join(cwd, "plugins"),
	} {
		if found, _ := filepath.Glob(filepath.Join(candidate, "wiretap*"+filepath.Ext(library))); len(found) > 0 {
			return candidate
		}
	}
	return ""
}
