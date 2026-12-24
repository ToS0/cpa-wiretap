// Command pack puts a built library into the archive the plugin store of
// CLIProxyAPI expects, <id>_<version>_<goos>_<goarch>.zip with the library
// alone at its root, and writes the SHA-256 in the format of sha256sum next
// to it.
//
//	go run ./internal/pack -library dist/wiretap.so -version 1.0.0 -os linux -arch amd64
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

const id = "wiretap"

// extensions are the names of a dynamic library the store installs per system.
var extensions = map[string]string{"linux": ".so", "darwin": ".dylib", "windows": ".dll"}

// pack returns the archive with library as its one entry.
func pack(library []byte, goos string) ([]byte, error) {
	ext, ok := extensions[goos]
	if !ok {
		return nil, fmt.Errorf("the plugin store has no builds for %q", goos)
	}
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	header := &zip.FileHeader{Name: id + ext, Method: zip.Deflate}
	header.SetMode(0o755)
	entry, err := w.CreateHeader(header)
	if err != nil {
		return nil, err
	}
	if _, err := entry.Write(library); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func main() {
	log.SetFlags(0)
	library := flag.String("library", "", "built library")
	version := flag.String("version", "", "version without a leading v")
	goos := flag.String("os", "", "linux, darwin or windows")
	arch := flag.String("arch", "", "amd64 or arm64")
	dir := flag.String("dir", "dist", "directory for the archive")
	flag.Parse()
	if *library == "" || *version == "" || *arch == "" {
		flag.Usage()
		os.Exit(2)
	}
	raw, err := os.ReadFile(*library)
	if err != nil {
		log.Fatal(err)
	}
	archive, err := pack(raw, *goos)
	if err != nil {
		log.Fatal(err)
	}
	name := fmt.Sprintf("%s_%s_%s_%s.zip", id, *version, *goos, *arch)
	if err := os.WriteFile(filepath.Join(*dir, name), archive, 0o644); err != nil {
		log.Fatal(err)
	}
	sum := fmt.Sprintf("%x  %s\n", sha256.Sum256(archive), name)
	if err := os.WriteFile(filepath.Join(*dir, name+".sha256"), []byte(sum), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Print(sum)
}
