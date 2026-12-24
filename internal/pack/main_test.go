package main

import (
	"archive/zip"
	"bytes"
	"io"
	"testing"
)

func TestPack(t *testing.T) {
	raw, err := pack([]byte("library"), "windows")
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.File) != 1 || r.File[0].Name != "wiretap.dll" || r.File[0].Mode().Perm() != 0o755 {
		t.Fatalf("entries %+v, want wiretap.dll alone, mode 0755", r.File)
	}
	f, err := r.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := io.ReadAll(f); string(got) != "library" {
		t.Fatalf("content %q", got)
	}
	if _, err := pack(nil, "plan9"); err == nil {
		t.Fatal("an unknown system was accepted")
	}
}
