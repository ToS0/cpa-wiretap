#!/usr/bin/env bash
# Builds the app cpa-wiretap for Linux and packs it with the licences of what it
# embeds. Output: dist/cpa-wiretap_<version>_linux_<arch>.tar.gz and its .sha256.
#
#   build/app.sh 1.0.0
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?version, for example 1.0.0}
mkdir -p dist
for arch in amd64 arm64; do
	name=cpa-wiretap_${version}_linux_${arch}
	stage=$(mktemp -d)
	mkdir -p "$stage/$name/licenses"
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false \
		-ldflags "-s -w -X main.version=$version" -o "$stage/$name/cpa-wiretap" ./cmd/cpa-wiretap
	cp LICENSE README.md "$stage/$name/"
	cp web/vendor/*.LICENSE "$stage/$name/licenses/"
	tar -C "$stage" --owner=0 --group=0 -czf "dist/$name.tar.gz" "$name"
	(cd dist && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")
	rm -rf -- "$stage"
done
ls -l dist/cpa-wiretap_"$version"_*.tar.gz
