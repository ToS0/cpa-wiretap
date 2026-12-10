#!/usr/bin/env bash
# Builds the wiretap plugin as a c-shared library inside golang:1.26-bookworm,
# so it links against the glibc of the Debian bookworm target image and not
# against the build machine's. Output: dist/wiretap-v<version>.so, its SHA-256 and the
# highest glibc symbol version it needs.
#
#   build/plugin.sh 0.1.0
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:?version, for example 0.1.0}
image=${GO_IMAGE:-docker.io/library/golang:1.26-bookworm}
out="dist/wiretap-v${version}.so"
mkdir -p dist

podman run --rm \
	-v "$PWD":/src:Z \
	-v cpa-wiretap-gocache:/root/.cache/go-build \
	-w /src \
	-e CGO_ENABLED=1 -e GOAMD64=v1 -e CGO_CFLAGS=-march=x86-64 -e GOFLAGS=-buildvcs=false \
	"$image" \
	go build -trimpath -buildmode=c-shared \
	-ldflags "-s -w -X main.pluginVersion=${version}" \
	-o "$out" ./plugin

rm -f "dist/wiretap-v${version}.h"
sha256sum "$out"
printf 'highest glibc: '
objdump -T "$out" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1
