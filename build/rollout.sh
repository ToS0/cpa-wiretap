#!/usr/bin/env bash
# First rollout of the wiretap plugin into a CLIProxyAPI stack on a server.
#
#   build/rollout.sh <version> <ssh-destination> <stack-dir> [priority]
#
# SERVICE names the compose service of the proxy, cliproxyapi by default.
#
# Copies dist/wiretap-v<version>.so into the home of the ssh account, or reuses
# a copy there with the same SHA-256, and installs it under plugins/linux/amd64.
# Then it backs up config.yaml as the next numbered config-backup-NN.yaml,
# writes the wiretap block into config.yaml in place, on the same inode,
# because the container mounts the file, and restarts the service: host 8.0.77
# loads a new plugin only at start, a config reload does not pick it up. The
# wire log goes to linux/amd64/wiretap/ below the container path of the
# ./plugins mount in docker-compose.yml.
#
# Accepted when, after the restart, wiretap registers within 60 s, and
# the filter (pseudonymizer or privacyfilter) as well if config.yaml has a block for it, and wiretap logs no
# error for 30 s. The plugin opens its file with the
# first request, so a missing wire.jsonl only means no traffic yet. Otherwise
# the script copies the backup back into config.yaml, which detaches the plugin
# from the hooks, and moves the library to plugins/archive; if privacyfilter
# did not register, it restarts once more. Only for the first rollout: it stops before changing
# anything if a wiretap library is installed or config.yaml has a wiretap block.
#
# On load the host deletes every other file with the same plugin id from the
# plugin directory; an older version belongs in plugins/archive before a restart.
set -euo pipefail

version=${1:?version, e.g. 0.1.0}
dest=${2:?ssh destination}
stack=${3:?stack directory on the server}
priority=${4:-200}
service=${SERVICE:-cliproxyapi}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$ ]] || { echo "version $version invalid" >&2; exit 1; }
[[ $priority =~ ^[0-9]+$ ]] || { echo "priority $priority is not a number" >&2; exit 1; }
[[ $service =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]] || { echo "service $service invalid" >&2; exit 1; }

cd "$(dirname "$0")/.."
so=dist/wiretap-v$version.so
[[ -f $so ]] || { echo "$so missing, run build/plugin.sh $version first" >&2; exit 1; }
sum=$(sha256sum "$so" | cut -d' ' -f1)
echo "$so $sum"

ssh_opts=(-o BatchMode=yes)
if home_sum=$(ssh "${ssh_opts[@]}" "$dest" "sha256sum wiretap-v$version.so 2>/dev/null" </dev/null | cut -d' ' -f1) && [[ -n $home_sum ]]; then
	[[ $home_sum == "$sum" ]] || { echo "wiretap-v$version.so in the home of $dest is a different file, nothing overwritten" >&2; exit 1; }
	echo "copy in the home of $dest already there, same checksum"
else
	scp -q "${ssh_opts[@]}" "$so" "$dest:wiretap-v$version.so"
fi

ssh "${ssh_opts[@]}" "$dest" bash -s -- "$stack" "$version" "$sum" "$priority" "$service" <<'REMOTE'
set -euo pipefail
stack=$1 version=$2 sum=$3 priority=$4 service=$5
cd "$stack"
dir=plugins/linux/amd64
lib=wiretap-v$version.so
say() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }

[[ $(sha256sum ~/"$lib" | cut -d' ' -f1) == "$sum" ]] || { say "checksum of the copy in the home does not match"; exit 1; }
if compgen -G "$dir/wiretap-v*.so" >/dev/null; then say "$dir already holds a wiretap library, nothing changed"; exit 1; fi
mount=$(sed -nE 's#^[[:space:]]*-[[:space:]]*\./plugins:([^:[:space:]]+).*$#\1#p' docker-compose.yml)
[[ $mount =~ ^/[A-Za-z0-9._/-]+$ ]] || { say "mount of ./plugins in docker-compose.yml not unique: $mount"; exit 1; }
file=$mount/linux/amd64/wiretap/wire.jsonl
last=$(compgen -G 'config-backup-[0-9][0-9].yaml' | sed -E 's/.*-([0-9]+)\.yaml$/\1/' | sort -n | tail -1 || true)
backup=$(printf 'config-backup-%02d.yaml' $((10#${last:-0} + 1)))
[[ ! -e $backup ]] || { say "$backup exists already"; exit 1; }
cid=$(docker compose ps -q "$service" </dev/null)
[[ -n $cid ]] || { say "container of $service is not running"; exit 1; }
# The filter in front of wiretap: pseudonymizer, or privacyfilter before it.
filter=$(grep -oE '^[[:space:]]+(pseudonymizer|privacyfilter):' config.yaml | tr -d ' \t:' | head -1 || true)

read -r -d '' insert <<'PY' || true
import sys
file, prio = sys.argv[1], sys.argv[2]
def indent(l): return len(l) - len(l.lstrip(" "))
def content(l): return l.strip() != "" and not l.lstrip().startswith("#")
with open("config.yaml", "r+", encoding="utf-8") as f:
    lines = f.read().split("\n")
    tops = [i for i, l in enumerate(lines) if l.rstrip() == "plugins:"]
    if len(tops) != 1:
        sys.exit("plugins: found %d times instead of once, nothing written" % len(tops))
    p = tops[0]
    end = next((i for i in range(p + 1, len(lines)) if content(lines[i]) and indent(lines[i]) == 0), len(lines))
    cs = [i for i in range(p + 1, end) if lines[i].strip() == "configs:"]
    if len(cs) != 1:
        sys.exit("configs: found %d times instead of once, nothing written" % len(cs))
    c = cs[0]
    ci = indent(lines[c])
    cend = next((i for i in range(c + 1, end) if content(lines[i]) and indent(lines[i]) <= ci), end)
    kids = [l for l in lines[c + 1:cend] if content(l)]
    if not kids:
        sys.exit("configs: without entries, nothing written")
    k = indent(kids[0])
    step = k - ci
    if any(l.startswith(" " * k + "wiretap:") for l in kids):
        sys.exit("wiretap is already under configs, nothing written")
    inner = " " * (k + step)
    lines[c + 1:c + 1] = [" " * k + "wiretap:", inner + "enabled: true", inner + "priority: " + prio, inner + "file: " + file]
    f.seek(0)
    f.write("\n".join(lines))
    f.truncate()
PY

recent() { docker logs --timestamps --tail 1000 "$cid" </dev/null 2>&1 | awk -v s="$since" '$1 >= s'; }
wait_for() {
	local i out missing p
	for i in $(seq 1 30); do
		sleep 2
		out=$(recent)
		missing=0
		for p in "$@"; do grep -qF -- "$p" <<<"$out" || missing=1; done
		((missing == 0)) && return 0
	done
	return 1
}
failed() { grep -qiE 'wiretap.*(error|panic|cannot|rejected|fail)|(error|panic|cannot|rejected|fail).*wiretap' <<<"$(recent)"; }
show() { grep -iE 'wiretap|plugin_id=(pseudonymizer|privacyfilter)' <<<"$(recent)" | cut -c1-400 || true; }
restart() {
	since=$(date -u +%Y-%m-%dT%H:%M:%S)
	started=$(date +%s)
	docker compose restart "$service" </dev/null
	cid=$(docker compose ps -q "$service" </dev/null)
}
rollback() {
	say "rolling back: $1"
	sudo -n cp "$backup" config.yaml
	local target=plugins/archive/$lib
	[[ ! -e $target ]] || target=$target.$(date -u +%Y%m%dT%H%M%S)
	sudo -n mv --no-clobber "$dir/$lib" "$target"
	say "config.yaml restored from $backup, $lib moved to $target"
	if [[ ${2:-} == restart ]]; then
		say "restarting without wiretap"
		restart
		[[ -z $filter ]] || { wait_for "plugin registered plugin_id=$filter" &&
			say "$filter registered" ||
			say "WARNING: $filter not registered after the second restart either"; }
	fi
	show
	exit 1
}

sudo -n install -o root -g root -m 0644 ~/"$lib" "$dir/$lib"
say "installed $dir/$lib"
sudo -n cp -p --no-clobber config.yaml "$backup"
[[ -e $backup ]] || { say "backup $backup missing"; exit 1; }
say "backed up as $backup"
since=$(date -u +%Y-%m-%dT%H:%M:%S)
sudo -n python3 -c "$insert" "$file" "$priority" </dev/null || rollback "block not written"
say "wiretap block in config.yaml: priority $priority, file $file"

say "restarting $service"
restart
if [[ -n $filter ]]; then
	wait_for "plugin registered plugin_id=$filter" || rollback "$filter not registered after the restart" restart
fi
wait_for 'wiretap registered' || rollback "wiretap not registered after the restart"
if [[ -n $filter ]]; then
	say "$filter and wiretap registered, quiet window 30 s"
else
	say "wiretap registered, no filter block, quiet window 30 s"
fi
for _ in $(seq 1 15); do
	sleep 2
	! failed || rollback "error line from wiretap"
done
if [[ -n $(sudo -n find "$dir/wiretap" -maxdepth 1 -name wire.jsonl -newermt "@$started" 2>/dev/null) ]]; then
	say "done, 30 s without an error line, wire.jsonl is being written"
else
	say "done, 30 s without an error line; no request since the restart, wire.jsonl appears with the first"
fi
show
sudo -n ls -ln "$dir/wiretap" 2>/dev/null || true
REMOTE
