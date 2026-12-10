#!/usr/bin/env bash
# Local environment: CLIProxyAPI 8.0.77 with wiretap, and privacyfilter when
# PRIVACY_SO names a build of it, in a Podman pod, the host pointed at
# lab/upstream through the base-url of a made-up Claude API key. Nothing here
# talks to Anthropic or to a server.
#
#   lab/run.sh up        build the stand-in, copy both plugins, start the pod;
#                        empties the output folders upstream/, wiretap/, logs/
#   lab/run.sh client    run lab/client against it
#   lab/run.sh logs      host log lines of the plugins
#   lab/run.sh down      stop and remove the pod (keeps the state directory)
#
# Environment:
#   WIRETAP_SO   plugin library (default: newest dist/wiretap-v*.so)
#   PRIVACY_SO   privacyfilter library (default: none, the lab runs without it)
#   LAB_DIR      state directory (default: ~/.cache/cpa-wiretap-lab)
set -euo pipefail
cd "$(dirname "$0")/.."

image=docker.io/eceasy/cli-proxy-api@sha256:61451a1fce07e70fb86bc52939b3b99bcb0d4c98a94483bb880017d2937f5e1e
pod=wiretap-lab
lab=${LAB_DIR:-$HOME/.cache/cpa-wiretap-lab}

up() {
	local wiretap_so=${WIRETAP_SO:-$(ls -1 dist/wiretap-v*.so 2>/dev/null | sort -V | tail -1)}
	local privacy_so=${PRIVACY_SO:-}
	[[ -f $wiretap_so ]] || { echo "no wiretap library, run build/plugin.sh first" >&2; exit 1; }
	[[ -z $privacy_so || -f $privacy_so ]] || { echo "no privacyfilter library at $privacy_so" >&2; exit 1; }
	podman image exists "$image" || podman pull "$image"
	local workdir
	workdir=$(podman image inspect --format '{{.Config.WorkingDir}}' "$image")

	mkdir -p "$lab"/{bin,plugins/linux/amd64,logs,auths,upstream,wiretap}
	chmod 700 "$lab"
	find "$lab/upstream" "$lab/wiretap" "$lab/logs" -mindepth 1 -maxdepth 1 -type f -delete
	CGO_ENABLED=0 go build -o "$lab/bin/upstream" ./lab/upstream
	rm -f "$lab"/plugins/linux/amd64/*.so
	cp "$wiretap_so" "$lab/plugins/linux/amd64/"
	local edits=(-e "s|@WORKDIR@|$workdir|g")
	if [[ -n $privacy_so ]]; then
		cp "$privacy_so" "$lab/plugins/linux/amd64/"
		if [[ ! -f $lab/plugins/linux/amd64/pseudonym.secret ]]; then
			(umask 077 && head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$lab/plugins/linux/amd64/pseudonym.secret" && echo >>"$lab/plugins/linux/amd64/pseudonym.secret")
		fi
	else
		edits+=(-e '/# privacyfilter begin/,/# privacyfilter end/d')
	fi
	sed "${edits[@]}" lab/config.yaml >"$lab/config.yaml"

	podman pod exists "$pod" && podman pod rm -f "$pod" >/dev/null
	podman pod create --name "$pod" -p 127.0.0.1:18317:8317 >/dev/null
	podman run -d --pod "$pod" --name "$pod-upstream" \
		-v "$lab/bin:/lab/bin:ro,Z" -v "$lab/upstream:/lab/out:Z" \
		--entrypoint /lab/bin/upstream "$image" -addr 127.0.0.1:9099 -out /lab/out >/dev/null
	podman run -d --pod "$pod" --name "$pod-host" \
		-v "$lab/config.yaml:$workdir/config.yaml:Z" \
		-v "$lab/plugins:$workdir/plugins:Z" \
		-v "$lab/logs:$workdir/logs:Z" \
		-v "$lab/auths:$workdir/auths:Z" \
		-v "$lab/wiretap:$workdir/wiretap:Z" \
		"$image" >/dev/null

	for _ in $(seq 1 60); do
		# read the whole log first: grep -q in a pipe ends podman logs with
		# SIGPIPE, which pipefail turns into a miss
		if [[ $(podman logs "$pod-host" 2>&1) == *'plugin registered plugin_id=wiretap'* ]]; then
			logs
			echo "ready on http://127.0.0.1:18317, state in $lab, ${privacy_so:+privacyfilter from }${privacy_so:-without privacyfilter}"
			return
		fi
		sleep 1
	done
	echo "wiretap did not register within 60 s" >&2
	podman logs --tail 40 "$pod-host" >&2
	exit 1
}

logs() {
	podman logs "$pod-host" 2>&1 | grep -iE 'plugin|wiretap|privacy|error|panic' | cut -c1-220 | tail -n "${1:-30}"
}

case ${1:-} in
up) up ;;
client) shift; go run ./lab/client "$@" ;;
logs) shift; logs "$@" ;;
down) podman pod rm -f "$pod" ;;
*) sed -n '2,/^set -euo/{/^#/p}' "$0" | cut -c3-; exit 2 ;;
esac
