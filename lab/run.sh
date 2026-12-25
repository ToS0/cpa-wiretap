#!/usr/bin/env bash
# Local environment: CLIProxyAPI 8.1.38 with wiretap, and pseudonymizer when
# FILTER_SO names a build of it, in a Podman pod, the host pointed at
# lab/upstream through the base-url of a made-up Claude API key. Nothing here
# talks to Anthropic or to a server.
#
#   lab/run.sh up        build the stand-in, copy both plugins, start the pod;
#                        empties upstream/, logs/ and the wire log
#   lab/run.sh client    run lab/client against it
#   lab/run.sh logs      host log lines of the plugins
#   lab/run.sh down      stop and remove the pod (keeps the state directory)
#
# Environment:
#   WIRETAP_SO   plugin library (default: newest dist/wiretap-v*.so)
#   FILTER_SO   pseudonymizer library (default: none, the lab runs without it)
#   LAB_IMAGE    image of the host (default: 8.1.38, pinned by digest)
#   LAB_DIR      state directory (default: ~/.cache/cpa-wiretap-lab)
set -euo pipefail
cd "$(dirname "$0")/.."

image=${LAB_IMAGE:-docker.io/eceasy/cli-proxy-api@sha256:0d70c7f81244a8a90e9a3925325f9cf26a3b420b76cecf3a65a9d52e80405057}
pod=wiretap-lab
lab=${LAB_DIR:-$HOME/.cache/cpa-wiretap-lab}

up() {
	local wiretap_so=${WIRETAP_SO:-$(ls -1 dist/wiretap-v*.so 2>/dev/null | sort -V | tail -1)}
	local filter_so=${FILTER_SO:-}
	[[ -f $wiretap_so ]] || { echo "no wiretap library, run build/plugin.sh first" >&2; exit 1; }
	[[ -z $filter_so || -f $filter_so ]] || { echo "no pseudonymizer library at $filter_so" >&2; exit 1; }
	podman image exists "$image" || podman pull "$image"
	local workdir
	workdir=$(podman image inspect --format '{{.Config.WorkingDir}}' "$image")

	mkdir -p "$lab"/{bin,plugins/linux/amd64/wiretap,logs,auths,upstream}
	chmod 700 "$lab"
	find "$lab/upstream" "$lab/plugins/linux/amd64/wiretap" "$lab/logs" -mindepth 1 -maxdepth 1 -type f -delete
	CGO_ENABLED=0 go build -o "$lab/bin/upstream" ./lab/upstream
	rm -f "$lab"/plugins/linux/amd64/*.so
	cp "$wiretap_so" "$lab/plugins/linux/amd64/"
	local edits=(-e "s|@WORKDIR@|$workdir|g")
	if [[ -n $filter_so ]]; then
		cp "$filter_so" "$lab/plugins/linux/amd64/"
	else
		edits+=(-e '/# pseudonymizer begin/,/# pseudonymizer end/d')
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
		"$image" >/dev/null

	for _ in $(seq 1 60); do
		# read the whole log first: grep -q in a pipe ends podman logs with
		# SIGPIPE, which pipefail turns into a miss
		if [[ $(podman logs "$pod-host" 2>&1) == *'plugin registered plugin_id=wiretap'* ]]; then
			logs
			echo "ready on http://127.0.0.1:18317, state in $lab, ${filter_so:+pseudonymizer from }${filter_so:-without pseudonymizer}"
			return
		fi
		sleep 1
	done
	echo "wiretap did not register within 60 s" >&2
	podman logs --tail 40 "$pod-host" >&2
	exit 1
}

logs() {
	podman logs "$pod-host" 2>&1 | grep -iE 'plugin|wiretap|pseudonymizer|error|panic' | cut -c1-220 | tail -n "${1:-30}"
}

case ${1:-} in
up) up ;;
client) shift; go run ./lab/client "$@" ;;
logs) shift; logs "$@" ;;
down) podman pod rm -f "$pod" ;;
*) sed -n '2,/^set -euo/{/^#/p}' "$0" | cut -c3-; exit 2 ;;
esac
