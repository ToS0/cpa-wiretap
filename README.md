# cpa-wiretap
Two parts in one Go module: wiretap, a plugin for CLIProxyAPI 8 [1](https://github.com/router-for-me/CLIProxyAPI) that records what goes over the wire to Anthropic and what comes back, and the local app cpa-wiretap, which shows this wire log together with the host's request log live in a browser tab on 127.0.0.1, sorted by Claude Code session.

The plugin never changes the traffic. If the proxy runs a privacy plugin such as pseudonymizer, wiretap records the request after pseudonymization on the way out and the events before restoration on the way back, so the wire log holds what the upstream actually got. The app puts next to it the client's plain text from the host's request log, shows where the prompt-cache prefix broke and why, and, with pseudonymizer's audit log, which originals were replaced by which pseudonyms.

![cpa-wiretap: on the right exactly what goes to the model and what comes back, here a Bash call and its result. With a privacy plugin such as pseudonymizer, the confidential values travel to the model and back as purple pseudonyms, and the plugin turns them back into the real values for the client, so the model never receives confidential information](docs/screenshot.png)

Plugin and app share the event format in [internal/wire](internal/wire/event.go). The app keeps everything in memory and writes only its own state file, see [Names, hidden sessions and language](#names-hidden-sessions-and-language).

---


# Requirements
- CLIProxyAPI 8. The plugin mirrors the plugin ABI of 8.0.77 and is tested with 8.0.77 and 8.1.38. There are builds for Linux, macOS and Windows on amd64 and arm64.
- Clients that speak the Claude format through the proxy, such as Claude Code. wiretap records requests whose source format is listed in `formats`, `claude` by default.
- Optional: pseudonymizer [2](https://github.com/ToS0/cpa-plugin-pseudonymizer), the privacy plugin this app knows best. The audit log and the list of replacements need it. Everything else works without it.
- To build it yourself: Go 1.26, and Podman for the plugin, which builds in a container, and for the lab.
- For the app: a Linux workstation with `ssh` and `xdg-open`, and on the server an account with passwordless `sudo` for a few commands, see [Server account](#server-account).

---


# Layout
| Path | Content |
|---|---|
| [plugin/](plugin/abi.go) | c-shared library for the host: ABI, registration, hooks |
| [internal/hostapi/](internal/hostapi/hostapi.go) | mirror types of the CLIProxyAPI 8.0.77 plugin ABI, standard library only |
| [internal/tap/](internal/tap/tap.go) | plugin configuration, queue bounded by bytes, writer goroutine, session detection |
| [internal/wire/](internal/wire/event.go) | event format, splitting into positions, digests, writer with rotation, reader |
| [internal/answer/](internal/answer/answer.go) | assembles answers from SSE chunks or JSON |
| [internal/hostlog/](internal/hostlog/hostlog.go) | parser for the files of the host's request log, file name checks |
| [internal/store/](internal/store/store.go) | index in memory: sessions, conversation tree, chains, prefix check, search, plain text |
| [internal/source/](internal/source/source.go) | file access over ssh or in a local directory |
| [internal/server/](internal/server/http.go) | HTTP, server-sent events, switch, purge, token and CSP |
| [internal/audit/](internal/audit/audit.go) | reads pseudonymizer's audit log into memory and builds the list of replacements |
| [internal/pseudonym/](internal/pseudonym/pseudonym.go) | finds pseudonymizer's pseudonyms in a text, by their form and by the list of replacements; [web/pseudonym.js](web/pseudonym.js) does the same in the tab |
| [internal/words/](internal/words/words.go) | dictionary check against hunspell files |
| [internal/labels/](internal/labels/labels.go) | session names, hidden sessions and the language in a JSON file on the workstation |
| [internal/msg/](internal/msg/msg.go) | server messages as keys with arguments, put into words by the tab |
| [web/](web/app.js) | interface in vanilla JavaScript, languages in [web/i18n/](web/i18n/en.json), libraries in [web/vendor/](web/vendor/VERSIONS) |
| [cmd/cpa-wiretap/](cmd/cpa-wiretap/main.go) | entry point of the app |
| [lab/](lab/run.sh) | local environment with host, upstream stand-in and test client |
| [build/](build/plugin.sh) | plugin build in a container, first rollout to a server |
| [internal/pack/](internal/pack/main.go) | packs a library for the plugin store |
| [internal/hostprobe/](internal/hostprobe/main.go) | installs the library into a real CLIProxyAPI and checks it |

---


# Plugin wiretap
A c-shared library that the host loads into its own process. Every hook answers at once and empty; splitting, hashing and writing happen in a goroutine of their own.


## Install
From the plugin store: open the plugin store in the management center, find **Wiretap** and install it. By hand: unpack the archive for the proxy's platform from the [releases](https://github.com/ToS0/cpa-wiretap/releases) into `<plugins.dir>/<os>/<arch>/`, for example `plugins/linux/amd64/`, add the block below and restart the proxy.

**After the installation the plugin records nothing** until its block sets a `priority` above 0; until then the proxy's log says `wiretap registered but records nothing`. Set it higher than that of any privacy plugin:
```yaml
plugins:
  enabled: true
  configs:
    wiretap:
      enabled: true
      priority: 200
```
There are two reasons for the pause. The host runs plugins by priority, and between equals by name. Two plugins fresh from the store both have 0, so pseudonymizer would run before wiretap, and on the way back wiretap would write the restored plain text to disk. And the wire log holds the content of every conversation, which should not begin to be written because somebody tried a button.

Look at the first records before you rely on it: with a privacy plugin in front, `wire.jsonl` must hold its stand-ins and no original. The plugin cannot check that by itself, because it does not learn the priorities of the others.


## Build
```
build/plugin.sh 1.0.0
```
The script builds for Linux amd64 inside `golang:1.26-bookworm` under Podman and leaves `dist/wiretap-v1.0.0.so`, printing its SHA-256 and the highest glibc symbol version it needs. For the host image `debian:bookworm-slim` that may be at most 2.36; version 1.0.0 needs 2.34.

`internal/hostprobe` installs a built library into a real CLIProxyAPI binary, drives it as client and upstream, and checks what the plugin promises, with `-filter` also the order behind pseudonymizer:
```
go run ./internal/hostprobe -host <cli-proxy-api> -plugin <library> [-filter <pseudonymizer library>]
```


## Rollout to a server
For a Docker Compose stack on a server there is a script for the first rollout:
```
build/rollout.sh 1.0.0 <ssh-destination> <stack-dir> [priority]
```
It stops before changing anything if a wiretap library is installed or `config.yaml` has a `wiretap` block. Otherwise it copies the library into the home of the ssh account, installs it with `sudo install` as root 0644 under `plugins/linux/amd64/`, backs up `config.yaml` as the next `config-backup-NN.yaml`, writes the block in place on the same inode, because the container mounts the file, and restarts the compose service named by `SERVICE`, `cliproxyapi` by default. The default `priority` is 200. As `file` it sets `wiretap/wire.jsonl` in the plugin directory, under the path at which `docker-compose.yml` mounts `./plugins` into the container.

The rollout counts as accepted when wiretap registers within 60 s after the restart, the privacy plugin as well if `config.yaml` has a block for pseudonymizer or privacyfilter, and wiretap then logs no error for 30 s. Otherwise the script writes the backup back, moves the library to `plugins/archive/`, and restarts once more if the privacy plugin did not register. `wire.jsonl` appears only with the first request through the proxy.

An update by hand means: move the old library to `plugins/archive/`, install the new one, restart. On load the host deletes every other file with the same plugin ID from the plugin directory.


## Configuration
A block of its own under `plugins.configs` in the host's `config.yaml`, here with every key at its default except `enabled` and `priority`:
```yaml
plugins:
  enabled: true
  configs:
    wiretap:
      enabled: true
      priority: 200
      file: ""
      max_size_mb: 50
      max_files: 5
      max_age_days: 7
      thinking: text
      formats: [claude]
      buffer_mb: 64
```
| Key | Default | Meaning |
|---|---|---|
| `priority` | 0, paused | place among the host's plugins; must be above 0 and above that of a privacy plugin, see [Install](#install) |
| `file` | empty | current file; empty means `wiretap/wire.jsonl` next to the installed library, a relative path counts from the host's working directory |
| `max_size_mb` | 50 | rotation by size; the file also rotates daily |
| `max_files` | 5 | files kept, the current one included |
| `max_age_days` | 7 | the plugin deletes older rotated files |
| `thinking` | `text` | `length` writes only the number of characters instead of the thinking text |
| `formats` | `[claude]` | source formats of the requests that are recorded |
| `buffer_mb` | 64 | queue in front of the writer goroutine; when full, events are dropped and counted |

A broken configuration on reload does not replace the previous one; the plugin reports it in the host log.


## What the file holds
JSON lines with mode 0600. Before authentication the plugin writes only HMAC digests of the positions of the client's body, with a key that never leaves the process memory. After authentication it writes the digests of the pseudonymized positions and the text of only those positions the current file does not hold yet. On the way back follow the chunks before restoration, answers without a stream, and the completion of the request. It never writes headers. [internal/wire/event.go](internal/wire/event.go) defines the fields; [Wire format](#wire-format) explains them.

---


# Lab
A local environment for development: a Podman pod with the CLIProxyAPI 8.1.38 image pinned by digest, wiretap, and a stand-in for Anthropic. Nothing goes to Anthropic or to a server.
```
lab/run.sh up        # build the stand-in, copy the plugins, start the pod
lab/run.sh client    # test scenario against 127.0.0.1:18317
lab/run.sh logs      # plugin lines of the host log
lab/run.sh down      # remove the pod, keep the state directory
```
| Variable | Default | Meaning |
|---|---|---|
| `WIRETAP_SO` | newest `dist/wiretap-v*.so` | wiretap library |
| `LAB_IMAGE` | CLIProxyAPI 8.1.38 | another image of the host |
| `FILTER_SO` | none | a pseudonymizer library; without it the lab drops the pseudonymizer block from [lab/config.yaml](lab/config.yaml) and runs with wiretap alone |
| `LAB_DIR` | a directory under `~/.cache` | state and files of the pod; `up` empties `upstream/`, `logs/` and the wire log there |

The host reaches the stand-in in [lab/upstream](lab/upstream/main.go) through the `base-url` of a made-up Claude API key [3](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/config.example.yaml#L849). At start the host fetches a few things from the internet by itself, among them an asset of the management center from GitHub.

The test client in [lab/client](lab/client/main.go) plays a main conversation, a subagent, a side request, `count_tokens`, a second session, an abort by the client and an upstream error 529, and checks that no pseudonym reaches the client.

---


# App cpa-wiretap
One binary on the workstation. It keeps index and contents in memory only, reads the current file of the wire log at start, and rotated files only on demand.


## Start
The releases hold the app for Linux as `cpa-wiretap_<version>_linux_<arch>.tar.gz`. Without flags it connects to the server over ssh:
```
cpa-wiretap
```
From source it is `go run ./cmd/cpa-wiretap`, or once built with `go build -o ~/.local/bin/cpa-wiretap ./cmd/cpa-wiretap`. Where to connect is in `~/.config/cpa-wiretap/config.yaml`; with `$XDG_CONFIG_HOME` set the app looks there instead of `~/.config`, and `-config` names another file. Without the file the app stops and prints a template. An example:
```yaml
server: admin@proxy-host                            # ssh destination or Host from ~/.ssh/config
stack: /srv/cliproxyapi                             # directory with config.yaml and logs/ on the server
service: cliproxyapi                                # compose service of the proxy
container_config: /path/in/container/config.yaml    # config.yaml as the container sees it
wire_file: plugins/linux/amd64/wiretap/wire.jsonl   # relative to stack or absolute
```
| Key | Meaning |
|---|---|
| `server` | ssh destination, `user@host` or a `Host` from `~/.ssh/config`; port, key and jump host come from there |
| `stack` | absolute path of the compose stack on the server; every command runs in this directory |
| `service` | compose service of the proxy, for `docker compose exec` |
| `container_config` | path of `config.yaml` as the container sees it |
| `wire_file` | wire log, relative to `stack` or absolute; with the plugin's default it is `plugins/linux/amd64/wiretap/wire.jsonl` |
| `plugin_dir` | optional: directory of the plugin libraries, relative to `stack` or absolute, default `plugins/linux/amd64`; the [audit log](#audit-log) goes there |
| `container_plugin_dir` | optional: the same directory as the container sees it; default is `plugin_dir` below the directory of `container_config` |

| Flag | Meaning |
|---|---|
| `-config` | configuration file for the server |
| `-local` | read a local directory instead of using ssh, such as the lab's, see [Against the lab](#against-the-lab) |
| `-addr` | address of the HTTP server, loopback only, default a random port on 127.0.0.1 |
| `-no-browser` | do not open the tab, only print its address |
| `-state` | state file, see [Names, hidden sessions and language](#names-hidden-sessions-and-language) |
| `-no-audit` | do not switch on pseudonymizer's audit log |
| `-version` | print the version and exit |
| `-lang` | language of the tab for this run, ahead of the one chosen in the tab |
| `-words` | dictionaries for the mark “word” in the replacements, comma-separated; default one for each installed language, of several regions the one of the locale from `LC_ALL`, `LC_MESSAGES` or `LANG`, else such as `de_DE`, and `en_US` for English, see [Interface](#interface) |

At start the app checks the values and opens an ssh master connection with its socket in `$XDG_RUNTIME_DIR`. It uses the user's ssh configuration and agent with `BatchMode=yes`, so a key with a passphrase must be in the agent; there is no prompt. Over this connection it runs fixed commands in the stack directory:
- `sudo -n tail -n +1 -F` on the wire log, from the start and then for as long as the app runs;
- `inotifywait -m` on `logs/`, so new files of the request log arrive at once;
- every ten seconds `find` over both logs for number and size of the files;
- `grep` for `request-log` in the host's `config.yaml` and in the container, for the state of the switch;
- `cat` for single files, only when the interface needs them;
- while the [audit log](#audit-log) is on, `sudo -n tail -n +1 -F` on `audit.log` in the plugin directory, and `cat` on `config.yaml`, on the host and in the container, when switching it.

It writes in three ways. From the interface, the switch sets `request-log` in `config.yaml` with `sudo -n python3`, in place, and the purge deletes with `sudo -n rm`, each file by its name as `sudo -n find` lists it for the status bar. Afterwards it lists again and reports every file still there, except the current `wire.jsonl`, which the plugin creates anew with the next line. By itself, the app switches the audit log at start and at exit with the same two commands. If the master connection dies, the app builds a new one. Ctrl+C ends the app and its ssh, and the commands on the server end with it.

On the workstation an HTTP server listens on 127.0.0.1 on a random port. The app opens the tab with `xdg-open` and prints the address with its token in the terminal.

Without the host's request log, `request-log: true` in its `config.yaml`, the app shows neither plain text nor project names; the switch in the status bar turns it on and off.


## Server account
The account in `server` needs:
- `sudo -n` without a password for `tail`, `find`, `cat`, `rm` and `python3`;
- `inotifywait` from inotify-tools; without it the app sees new files of the request log only at the next count, every ten seconds;
- `docker compose` in the stack directory, for the state of the switch in the container.

Behind the local HTTP server there is thus an account that gets root on the server.


## Audit log
While the app runs, pseudonymizer's audit log is on. It is the file `audit.log` in the plugin directory, root 0600, in which pseudonymizer records in plain text which original it replaced with which pseudonym and which pseudonyms it restored. The app reads it into memory only; the status bar shows the number of mappings.

At start the app deletes leftovers of earlier runs and inserts this line as the first key of the `pseudonymizer` block in `config.yaml`, with the path from `container_plugin_dir`:
```yaml
      audit: {path: <container_plugin_dir>/audit.log}  # cpa-wiretap
```
The host reloads the configuration, pseudonymizer creates the file, and the app waits for it up to 30 s. The path is absolute, because privacyfilter resolves a relative one against the `.shadow` directory the host loads the libraries from. The app computes the new `config.yaml` itself; on the server `sudo -n python3` compares the SHA-256 with the version read and writes only if it is still the same, in place like the switch. If the block is missing, appears twice or has an `audit` of its own, the app writes nothing and says so in the status bar. If `config.yaml` has no pseudonymizer block at all, the status bar says “without pseudonymizer” and all of this stays off.

After Ctrl+C the app removes the line, waits until the container sees the change, and deletes `audit.log` and `audit.log.1` three seconds later. Five seconds after that it looks again and deletes a second time if a response still running has created the file anew; the host does not close the old instance of the plugin on reload. The steps appear in the terminal; a second Ctrl+C stops the cleanup, and the next start cleans up instead. If the line stays, after a crash for instance, the next start takes over line and file, and its end cleans up. It also knows the entry after a program has parsed `config.yaml` and written it anew, which spreads it over two lines and moves or drops the comment: an `audit` whose only key is `path` with exactly the app's path counts as the app's. If the app runs twice, the one that quits first switches the log off for both. With `-no-audit` it starts without the audit log and leaves `config.yaml` alone.

Mappings from before the start are missing from the log. pseudonymizer keeps its tables on reload and writes a `map` line only for a mapping it creates. If the model repeats an older pseudonym, it appears with its original in a `restored` line. How many mappings are missing shows the list of replacements under [Interface](#interface); a restart of the proxy while the app runs fills them in.


## Against the lab
Without a server, the app runs against the [lab](#lab). `-local` reads the lab's state directory directly, without ssh and without the configuration file:
```
export LAB_DIR=~/.cache/wiretap-lab
lab/run.sh up
lab/run.sh client
go run ./cmd/cpa-wiretap -local "$LAB_DIR"
```
`-wire-file` sets the path of the wire log relative to the directory, default `plugins/linux/amd64/wiretap/wire.jsonl`. `-container-dir` says where the container mounts the directory, by default the working directory of the image; the path in the audit line comes from it. Switch, purge and audit log then act on the files there. Without `FILTER_SO` the lab has no pseudonymizer, and the status bar says so.


## Interface
On the left are the sessions by last activity, with colour, project name, model, number of requests and a mark for news. Next to them is the tree of the chosen session: the main conversation, below it its subagents, newest first, and one entry each for `count_tokens` and side requests. A subagent hangs under the conversation that started it, also under another subagent; the app finds the parent by the Agent call whose `prompt` is the subagent's task, or by the line `agentId: …` in that call's result. On the right are all requests of the chosen entry as one timeline, also across a compaction; a running answer grows chunk by chunk, and the view follows as long as it stands at the end. Claude Opus 5.6 and Claude Sonnet 5.6 send the text of a thinking block only after the reasoning in it has ended, and no request setting changes that [38](https://platform.claude.com/docs/en/build-with-claude/thinking/reference/blocks#summaries-that-dont-stream). Until then the block counts the thinking tokens as Anthropic estimates them, provided the client asked for the estimates with the beta header `thinking-token-count-2026-05-13` [39](https://platform.claude.com/docs/en/build-with-claude/thinking/reference/blocks#showing-progress). “To the Agent call” leads from a subagent back to its start, “Open subagent” from an Agent call to it.

Everything wraps, nothing scrolls sideways: paths and URLs preferably after `/ \ && || | ; , = ? &`, JSON strings at their `\n`. A Bash command written on one line appears laid out: a line for each statement and for each link of a chain with `&&`, `||` or `|`, the links one level in, and the bodies of loops, conditions, `case` and braces indented. The script of a shell call opens on lines of its own, also inside quotes: the argument after `-c` of `bash`, `sh`, `zsh`, `dash`, `ksh`, `ash` or `su`, the remote command of `ssh` and the argument of `eval`. Programs for `python3 -c`, `awk` or `jq` stay on their line, and a command written over several lines appears as written. Copied text stays unchanged. Text of user and model appears as Markdown, except where binary data was read as text before it went out: a block with at least eight characters U+FFFD or control characters, making up at least a tenth of it, appears as plain text under a notice, because Markdown would turn its stray asterisks, tildes and backticks into formatting. Almost every element explains itself in a tooltip, and `?` opens a glossary.

Each request carries in its head time, model, size, the cache line from `usage` and the prefix check against its predecessor: green kept, red broken on the way to the provider, yellow broken by the client. A click on a break jumps to the spot. If the request is in the request log, “Show plain text” switches to the client's version; a pseudonym in the answer to the client appears there in red. Thinking is exempt, because the privacy plugin does not restore it.

What Claude Code itself writes into a message of role user appears collapsed as a harness attachment with its kind in the head: reminder, notice about a background task, changed file, compaction order and the summary after it, interruption, note and output of a command such as `/compact`. The app recognizes each text block by its beginning; the patterns are `harnessMarks` in [internal/store/view.go](internal/store/view.go).

At the top the app searches everything loaded, with filters for session, role and tool; `/` puts the cursor into the search field. On the right of the status bar are the switch for `request-log`, number and size of the files of both logs, the state of the audit log with the number of mappings and the button “Replacements …”, the rotated files of the wire log to load, and “Purge …”, which deletes after confirmation in a dialog and then also empties the app's memory.

“Replacements …” opens the list of what pseudonymizer replaced according to the audit log, for the chosen session or for all: for each original its pseudonyms, kind, sessions, first line in the log and how often the way back restored it. If an original is in one of the dictionaries, by default one for each language in `/usr/share/hunspell` unless `-words` names others as names there or as paths to `.dic` files, it carries the mark “word” and sorts first. Inflected forms count through common English and German endings when the stem carries affix flags, such as “events” for `event/SM`; the rules in the `.aff` files are not evaluated. A click on a row shows up to 100 places from the loaded requests, with the originals in place of the pseudonyms, and a click on a place opens it in the conversation. Below are strings in pseudonym form without a mapping. In the conversation the tooltip of a pseudonym names its original. Names of people, MAC addresses and addresses without tag have no form of their own; the tab marks them as pseudonyms only through this list, see [Decisions in the app](#decisions-in-the-app). Secrets, kind `secret` or a pseudonym with `PF_`, leave the Go process only as their length.

Above the list stands how many mappings from before the start are missing. For each session the app takes the size of its table after the newest request, `table=` in that request's line of the audit log, minus the entries the log knows; sessions without a request since the start do not count. The tables live only in pseudonymizer's memory. A restart of the proxy empties them and aborts running answers; after it, the next request of each session writes all its mappings into the log.

“Export” at the bottom of the dialog downloads the list as a JSON file for an agent session that examines pseudonymizer. The file is named `replacements-<session or all>-<YYYYMMDD-HHMM>.json`, with originals it ends in `-originals.json`. It explains its fields in English under `notes` and adds to each row and to each pseudonym form without a mapping its newest places, as excerpts with pseudonyms, as the model saw them; the endpoint behind the button takes `places` from 0 to 100, default 3. Session and “words only” apply, the text filter does not. Originals and session names are only in the file with the box “with originals” ticked, secrets even then only with their length. The server sends the file as an attachment, so the app's CSP need not allow `blob:` URLs.


## Names, hidden sessions and language
When the pointer is over a session, two buttons appear: the pencil gives it a name of its own, as does a double click on the name, and ⊘ hides it. An empty name field brings back the project name. A hidden session is missing from the list and the search; “Show hidden” at the end of the list brings it back. The app notes the time of the session's newest request; when a newer one arrives, the session reappears by itself. Nothing changes on the server.

The borders on the right of the session list and of the tree can be dragged. A focused border moves with the arrow keys, 16 pixels per press and 64 with Shift, and a double click puts the column back to its starting width. The chat keeps at least 360 pixels; a window too narrow for the chosen widths narrows the columns as drawn and leaves the saved widths alone.

The app keeps names, hidden sessions, the chosen language and the widths of the columns in `~/.local/state/cpa-wiretap/sessions.json`, the only file it writes. With `$XDG_STATE_HOME` set it lies there instead of under `~/.local/state`, and `-state` names another file. The file has mode 0600 and its directory 0700; per session ID it holds only name and time of hiding, no contents. Every change writes it anew through a temporary file that is then renamed. If the file is unreadable, the app stops at start instead of overwriting it with the next change.


## Languages
The tab speaks English and German. It takes the language chosen in the tab, otherwise the first of the browser's languages that has a file, by full tag and then by primary subtag, and English after that; `-lang` overrides both for one run. Messages from the server travel as keys with arguments and are put into words by the tab in the same language.

A new language is one file: copy [web/i18n/en.json](web/i18n/en.json) to `web/i18n/<tag>.json`, named by its BCP 47 tag such as `zh-CN.json`, translate the values, set `_meta.name` to the language's name in itself, and rebuild; the app lists every file in that directory. A key missing in the new file falls back to English. Placeholders such as `{count}` stay as they are. A text that depends on a count is an object of the CLDR plural categories of the language, chosen by `Intl.PluralRules`, and always needs `other`. `go test ./web` checks every file against `en.json` for placeholders and plural forms. [web/i18n.js](web/i18n.js) describes the format.


## Security
- The HTTP server listens on 127.0.0.0/8 only. It trades the random token from the URL for a cookie with `HttpOnly` and `SameSite=Strict` whose name contains the port.
- It checks the Host header against DNS rebinding; POST requires its own origin and JSON.
- The Content Security Policy allows scripts, styles and connections only from the app's own server and no inline code, so whatever slips through can neither run nor send data out.
- Tool results and model output are foreign text and may contain HTML or scripts. Markdown from requests and answers goes through DOMPurify, everything else into the DOM as text.
- The commands on the server are fixed. No value from the browser reaches a command line, file names only after a fixed pattern.
- The purge deletes only after confirmation in a dialog that names number and size of the files.

The interface libraries, marked, highlight.js and DOMPurify, are in the repo with fixed versions, no CDN; origin and checksums are in [web/vendor/VERSIONS](web/vendor/VERSIONS).

---


# Tests
```
go test -race ./...
node --check web/app.js && node --check web/i18n.js && node --check web/pseudonym.js
WORDS_SYSTEM=1 go test -count=1 -run TestSystem ./internal/words   # against installed en_US and de_DE dictionaries
```
The tests build their own data; no real logs are in the repo. Values in pseudonym form are assembled at run time.

---


# Design notes
Why the two parts look as they do, what the host does that the code relies on, and what is still open. Claims about CLIProxyAPI refer to the source of version 8.0.77.


## Motivation
The host's request log, `request-log` under `observability.logs` [4](https://raw.githubusercontent.com/router-for-me/CLIProxyAPI/main/config.example.yaml), shows both sides of a request in plain text, but it falls short for watching an agent at work:
- it writes a file only when the answer is complete, one to two megabytes per request;
- it is not sorted by session, and parallel sessions run into each other;
- while it is on, the plain text of both sides lies on the server;
- it shows the client's text, not what a privacy filter made of it.

wiretap therefore records inside the proxy, behind the filter, and cpa-wiretap shows the result live, by session, with formatted code, search and a purge button.


## Data flow
```
Out    Claude Code ─► before auth: wiretap writes HMAC digests only ─► pseudonymizer pseudonymizes
                   ─► after auth:  wiretap records ─► pseudonymizer, second pass
                   ─► executor ─► Anthropic
Back   Anthropic   ─► executor restores tool and model names
                   ─► wiretap records every event ─► pseudonymizer restores ─► Claude Code

Server        wiretap ─► wire log (JSON lines, text of the wire side only, with pseudonyms)
              host    ─► logs/v1-messages-*.log (both sides in plain text, only with request-log: true)

Workstation   cpa-wiretap ─ ssh ─► sudo tail -F on the wire log
                          ─ ssh ─► inotifywait on logs/
                          ─ server-sent events ─► browser tab on 127.0.0.1
```


## Plugin order
- The way out and the way back run over the same list of plugins in the same order [5](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/adapters_interceptors.go#L144) [6](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/adapters_interceptors.go#L367).
- The list is sorted by `priority`, highest first, ties by plugin ID [7](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/snapshot.go#L158-L165) [8](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/host.go#L453).
- A request interceptor has separate methods for before and after authentication [9](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1384-L1387), and the host leaves out the body only if the plugin asks for that in the phase [10](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/adapters_interceptors.go#L461-L470).

Hence:
- wiretap gets a higher `priority` than the privacy plugin. With a lower one it would see the pseudonyms on the way out, but the restored plain text on the way back.
- Before authentication it runs ahead of the privacy plugin and gets the client's plain text. Of that it writes no text, only HMAC digests of the positions. After authentication the privacy plugin's first pass has pseudonymized, and there wiretap records the text.
- On the way back it runs before the restoration, so the pseudonyms are still in the text. It is still not the raw wire: the executor rewrites every line before a hook sees it, with `restoreClaudeOAuthToolNamesFromStreamLine` and `restoreResponseModel` [11](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/runtime/executor/claude_executor_stream.go#L426-L438).

What the recording does not see:
- what the privacy plugin's second pass still replaces after it; pseudonymizer logs every such case with the request ID, so the gap stays visible;
- what the executor changes on the way out after all hooks, see [Host behaviour](#host-behaviour);
- tool and model names as Anthropic sends them back, because the executor restores them before the hooks.

If the privacy plugin fails or is missing, the wire log holds plain text. That is then what actually went out, and that is exactly what should show.


## Plugin behaviour
- It never changes the traffic and never returns an error to the host, since the host passes the body on unchanged when a request hook fails. Every hook answers with an empty response, even if something goes wrong inside. Every exported function and the writer goroutine catch a panic with `recover`, because the library runs in the proxy's process and would take it down otherwise.
- It writes asynchronously through a buffer bounded by bytes, not by the number of entries, because a single event can have two megabytes. When the buffer is full, it drops instead of waiting, counts the dropped entries and writes count and request IDs as an event of their own once there is room.
- It reads the session as the host does: header `X-Claude-Code-Session-Id`, otherwise the suffix of `metadata.user_id`. It writes no header. After authentication the hooks get the headers of the request to the provider [12](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1463-L1464), and with every chunk the request headers again; whether credentials are among them is not checked, and the plugin treats them as if.
- For each request it splits the body into positions, in the order in which Anthropic reads the prefix: tool list, system prompt, then each message, each without `cache_control` markers and serialized canonically. The log gets the list of digests of these positions, the places of the markers, and the text of only those positions whose digest the current file lacks. Compaction, subagents, side requests and repeated executions need no special case, and the first difference between two requests follows from comparing two lists.
- Splitting and hashing happen in the writer goroutine, not in the hook, so the request does not wait. A digest counts as written only once its text is in the file.
- Before authentication it splits the client's body the same way and writes for each position an HMAC-SHA-256 as event `client`, no text. The key comes from the system's random generator and lives only in memory, in no file, configuration or log. It is created once per process and not per registration, because the host registers plugins anew on every configuration reload. The digests can therefore only be compared with each other and only within one run of the proxy. The plain text sits in the buffer until it is hashed and never reaches the disk; if the event is dropped, only the client side of that request is missing.
- With every rotation it forgets the digests written, so each file can be read on its own. The same holds if the file was deleted or truncated from outside, by the app's purge for instance: the plugin checks that before writing and reopens it. It keeps no other state.
- On the way back it writes every chunk raw, and for answers without a stream the whole answer. If client and provider both speak the Claude format, a chunk is a complete SSE event [13](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/runtime/executor/claude_executor_stream.go#L403-L424) and ends at a line boundary. The first call per stream carries `ChunkIndex` −1 and only headers [14](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1409-L1410); it is not written.
- The completion comes from the host's lifecycle hook, called after success, error, rejection or abort [15](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1389-L1392). It delivers `Outcome` with the values `succeeded`, `failed`, `rejected` and `canceled`, together with `StatusCode`, `Error`, start and end and both identifiers [16](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1523-L1551).
- It links no SDK packages. It mirrors the ABI types in `internal/hostapi` with the standard library, so the dependencies of the SDK's alpha versions do not come along. It announces schema 5 to a host that speaks schema 10: from 3 on the host leaves out the request bodies on payload chunks, from 5 on also the chunk history [17](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginabi/types.go#L41-L68). The history holds up to 64 chunks and 1 MiB [18](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1598-L1605); below schema 5 the plugin would get a copy with every chunk.


## Wire format
JSON lines, one per event, with the format version in the field `v`. The package `internal/wire` defines the fields, with tests that check writer and reader against each other.
```json
{"v":1,"ts":"…","ev":"text","d":"…","text":"…"}
{"v":1,"ts":"…","req":"…","session":"…","ev":"client","trace":"…","pos":["…"]}
{"v":1,"ts":"…","req":"…","session":"…","ev":"request","trace":"…","model":"…","pos":["…"],"cc":["…"]}
{"v":1,"ts":"…","req":"…","ev":"chunk","i":12,"data":"…"}
{"v":1,"ts":"…","req":"…","ev":"response","body":"…"}
{"v":1,"ts":"…","req":"…","ev":"done","trace":"…","outcome":"succeeded","status":200,"error":""}
{"v":1,"ts":"…","ev":"dropped","count":3,"reqs":["…"]}
```
`pos` is the list of digests in the order tool list, system prompt, messages; `cc` names the places where `cache_control` markers sat. A `text` always comes before the first request that names its digest, so a reader can resolve the file in one pass. The digests are only compared with each other and need not match any other implementation. At 500 positions and 16 hex characters per digest the list costs about 10 kB per request. The event `client` carries in `pos` the HMAC digests of the positions as the client sent them, also cut to 16 hex characters; there is never a text for them.

Two identifiers, because the host keeps two:
- `req` is the `RequestID` of the hooks. It holds for one execution and, if nothing is given, is created as a new UUID [19](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/api/handlers/handlers_interceptors.go#L120-L133). In the stream path the hooks before and after authentication get the same one [20](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/api/handlers/handlers_stream.go#L401-L418); through it the event `client` finds its request.
- `trace` is the `TraceID` of the hooks, the logging ID of the incoming HTTP request [21](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/api/handlers/handlers_interceptors.go#L645-L647). The file name of the request log ends in the last eight characters of the ID the logger gets [22](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/logging/request_logger_writer.go#L305-L315), and that is the ID from Gin [23](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/api/middleware/request_logging.go#L437), which the execution context takes over as well [24](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/api/handlers/handlers.go#L704-L709). Through `trace` the app finds the file with the plain text for a request in the wire log; one `trace` can have several `req`.


## Files on the server
The wire log has mode 0600, rotates by size and daily, and older files are deleted. On a server it sits in the plugin directory next to the library, in the subdirectory `wiretap/`, which the plugin creates with 0700. A typical stack mounts `plugins/` into the container without `:ro`, and the container runs as root; `file` therefore names the path inside the container, the app the path relative to the stack. The host loads only regular `.so` files from the plugin directory and does not descend into subdirectories [25](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/platform.go#L131-L147), and it watches only `config.yaml` and the directory of the credentials [26](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/watcher/events.go#L30-L38).

The plugin is built in `golang:1.26-bookworm`, because the target image is `debian:bookworm-slim` and a library linked against a newer glibc would not load there. After loading, the host deletes every other file with the same plugin ID from the plugin directory and logs `old plugin file removed` [27](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/platform.go#L274-L290); that also hits an older file of another plugin left next to its successor.


## Decisions in the app
- A browser tab served by a local binary, not a window of its own and not a viewer inside the proxy.
- Go with the standard library for plugin and app server, the interface embedded with `go:embed`; vanilla JavaScript without framework and without build step, with three libraries in the repo.
- The request log files stay on the server until the purge. The app shows their number and size all the time and deletes them on request, the wire log with them: it is pseudonymized, but code, prompts and thinking are readable in it.
- The wire log records thinking with its text, since it goes over the wire anyway; the tab shows it open on a muted background.
- After a reconnect, when the ssh connection dropped after a long pause for instance, the app replays the current file from the start. Until it reaches the size from the beginning of the connection, no messages go to the tab, then a single one, and the tab reloads once. One message per chunk would overflow the buffer of 512 messages per tab and make the tab reconnect in a loop.
- The audit log is on only while the app runs. The app switches it with a reload of the configuration, which needs no restart, and removes it at exit together with its files.
- Names, hidden sessions, the language and the widths of the columns live in a state file and not in the browser's storage, because the port is random on every start and `localStorage` hangs on the origin including the port. Deleting single sessions on the server is not offered: wiretap keeps the current file open and writes each text only once per file, so rotated files would have to be rewritten filtered and the current one only after its rotation.
- Chains, the sequences of requests with the longest common run of positions, serve only the prefix check. As navigation they are no use, because every compaction and every changed tool list starts a new one. Where a request continues no earlier one, the timeline marks it “Fresh start”.
- Harness attachments are recognized by the beginning of a text block in role user: `<system-reminder>`, `[SYSTEM NOTIFICATION` and `<task-notification>`, “Note: … changed on disk” in the first line, `CRITICAL: Respond with TEXT ONLY` as compaction order, “This session is being continued from a previous conversation” as the summary after it, `[Request interrupted by user`, `<local-command-caveat>` and `<local-command-stdout>`. A command the user types, such as `/compact`, comes as a block of its own with `<command-name>` and stays user. A new form from Claude Code appears as user until it is in `harnessMarks`.
- Where the prefix breaks, the app reads from the digests of the wire log, so for the state after the hooks and before the executor; whether the break comes from the client or from the filter, it reads from the digests of the event `client`, without the request log. After a restart of the proxy these digests no longer match those before it; for the first request of each chain the app then shows whether the prefix broke, but not by whom.
- Pseudonyms are recognized the same way in the server's counts and in the tab's marks. By form only where no real value has it: a prefix with twelve hex digits, or an address of pseudonymizer's marker ranges with its tag, as pseudonymizer's own `ShapedSpans` does. A bare address of `100.64.0.0/10` or a MAC beginning with `02:` can just as well be a Tailscale node or a Docker container. Names of people, MAC addresses, addresses without tag and the whole of a domain, file name or e-mail address come from the list of replacements, so the tab knows them only once the audit log has named them. That list counts for all sessions, as it always did for the tooltips, although pseudonymizer keeps one table per conversation: a name that is a pseudonym in one session is marked in another as well, even where it is a real name there, and in the plain text it then counts as a pseudonym the way back missed. A letter, digit or mark of any script next to a pseudonym makes it part of a word. pseudonymizer takes every byte of a multi-byte character for a letter, which would hide a pseudonym in „quotation marks“ or behind a dash, and so from the red count of the plain text.
- The export of the replacements is JSON with the explanation of its fields inside, so an agent can read it without this document. Originals and session names go in only with a box that starts unticked: the agent session does run through pseudonymizer, but what pseudonymizer recognized only from context, a path segment, a file name or a person, it may miss in a bare list, and a session name can come from the plain text of the request log. The server builds the file and sends it as an attachment. If the tab created it as a `blob:` URL, the CSP would have to allow that, and Firefox blocks such downloads under a strict CSP at least in iframes [28](https://github.com/arberosmani/workaround-csp-frame-src-blocked-on-firefox).


## Alternatives not taken
- A viewer plugin for the management center such as request-viewer [29](https://github.com/sfhsu/cpa_request_viewer): a third-party native library in the proxy's process, which holds all plain text and OAuth tokens, with its own port, according to its README without sorting by Claude Code session and also only with the finished answer.
- Local intercepting proxies such as claude-tap [30](https://github.com/liaohch3/claude-tap), LLMSpy [31](https://github.com/piyook/llmspy) and AGENTIC [32](https://github.com/Bipbop11/AGENTIC): live and mature, but they sit in front of CLIProxyAPI and show the plain text, not what the filter makes of it.
- Recording inside the privacy plugin: a recording is a task of its own and belongs neither in the filter nor in its pull requests.
- A pager in the terminal such as `less -R +F`: shows pages instead of a stream.
- Python for the app server: plugin and app share the format of the wire log as a Go package, so writer and reader cannot drift apart, and several ssh streams and browser connections at once are simpler in Go.
- A frontend framework with an npm build: it pulls in a dependency tree nobody reviews.
- shfmt for the layout of Bash commands, in the browser as the npm package sh-syntax, compiled to WebAssembly [36](https://github.com/mvdan/sh#javascript): a fourth library, and on a page with a CSP the browser blocks WebAssembly unless `script-src` allows `'wasm-unsafe-eval'` [37](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src). A formatter also takes a quoted script, such as the remote command of `ssh`, for a string and leaves it as it is.
- A counter per session in the plugin, with the number of messages written and a hash over the beginning of the history: Claude Code moves the `cache_control` markers every round, so a hash over the raw beginning almost never matches, and the exception “the whole history once more” would become the rule. Subagents and side requests also run under the same session and form chains of their own that would fight over one counter.
- A plain hash over the plain text, SHA-256 without a key for instance: the same log holds the pseudonymized text. Whoever has the file substitutes candidates for a pseudonym, hashes and compares, and so resolves it without the mapping table. With short messages and known file contents that is quick.
- The comparison inside the plugin, writing only the verdict “client same” or “client changed”: it would need state per chain again, which the position digests just made unnecessary.


## Host behaviour
Observed in the lab with CLIProxyAPI 8.0.77 and access by API key:
- The ID in the file name of the request log is the last eight characters of the `TraceID`, also for the files `error-…`.
- The executor changes the body after the hooks: it sets `output_config` with `"effort":"medium"`, turns `thinking` with a budget into `{"type":"adaptive"}` and removes the thinking blocks of earlier answers; for a side request it only sets `cache_control` on the system prompt. The OAuth path is not checked, so neither are cloaking and signature.
- The plugin picks traffic by the source format of the request. `count_tokens` runs in the Claude format through all hooks and appears in the app as an entry of its own under its conversation; the model list runs with `openai` through the response hook and drops out. A request in the Claude format to another provider would be recorded.
- Before and after authentication the hooks carry the same `RequestID` and `TraceID`. The hook after authentication ran once per execution, checked with a single credential only. The first call per stream comes with `ChunkIndex` −1 and an empty body, an abort ends with `Outcome` `canceled` and status 0, and at start the host registers the plugin about eleven times.
- The host rejects the registration if `Author` or `GitHubRepository` is empty.
- A configuration reload does not load a new plugin, only a restart does. Writing the configuration back without the block detaches the plugin from the hooks without the host logging `plugin unloaded`. The plugin opens its file only with the first request, so an acceptance check that wants a file after the restart fails as long as nobody uses the proxy.
- A configuration reload switches pseudonymizer's audit log on and off without a restart; pseudonymizer creates `audit.log` on reload and logs “pseudonymizer: audit log on”.
- The host loads each library from a copy [33](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/shadow.go#L56-L59) [34](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/loader_unix.go#L179-L187), in the lab in `plugins/linux/amd64/.shadow`, and passes no `plugin_dir`; pseudonymizer derives its directory with `dladdr` from the path of the loaded library. In the lab it resolves relative paths against `.shadow`, at start and on reload, and a relative `terms_file` with the file in the plugin directory put it into its blocking state both times.

On a production host with the same 8.0.77 release, pseudonymizer loaded the same relative `terms_file` from the real plugin directory, at start and across four configuration reloads, three of them switching the audit log on, and never entered the blocking state. Why the lab finds `.shadow` instead is not known.


## Open questions
- The cause of the difference between lab and production host in resolving relative paths.
- Whether the hook after authentication runs more than once per execution when a retry takes another credential. The core calls it at several places [35](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/cliproxy/auth/conductor_execution.go#L1012) that are not read; the lab has a single credential. If it did, one `req` would have several `request` events in the log.
- A good value for `max_age_days`; the seven days are a placeholder.
- An update path for the plugin; [build/rollout.sh](build/rollout.sh) handles only the first rollout.

---


# Sources
1. [router-for-me/CLIProxyAPI on GitHub](https://github.com/router-for-me/CLIProxyAPI)
2. [ToS0/cpa-plugin-pseudonymizer](https://github.com/ToS0/cpa-plugin-pseudonymizer)
3. [CLIProxyAPI v8.0.77, config.example.yaml: base-url for a Claude endpoint of one's own](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/config.example.yaml#L849)
4. [CLIProxyAPI config.example.yaml, section observability.logs with request-log](https://raw.githubusercontent.com/router-for-me/CLIProxyAPI/main/config.example.yaml)
5. [CLIProxyAPI v8.0.77, adapters_interceptors.go: request hooks run over activeRecords()](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/adapters_interceptors.go#L144)
6. [CLIProxyAPI v8.0.77, adapters_interceptors.go: stream chunks run over the same list](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/adapters_interceptors.go#L367)
7. [CLIProxyAPI v8.0.77, snapshot.go: sortRecords by priority descending, then plugin ID](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/snapshot.go#L158-L165)
8. [CLIProxyAPI v8.0.77, host.go: the snapshot is sorted with sortRecords](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/host.go#L453)
9. [CLIProxyAPI v8.0.77, types.go: RequestInterceptor with BeforeAuth and AfterAuth](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1384-L1387)
10. [CLIProxyAPI v8.0.77, adapters_interceptors.go: requestInterceptorOmitsBody, body left out only at the plugin's request](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/adapters_interceptors.go#L461-L470)
11. [CLIProxyAPI v8.0.77, claude_executor_stream.go: the executor restores tool and model names per line before the event goes on](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/runtime/executor/claude_executor_stream.go#L426-L438)
12. [CLIProxyAPI v8.0.77, types.go: RequestInterceptRequest.Headers, the current headers of the request to the provider](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1463-L1464)
13. [CLIProxyAPI v8.0.77, claude_executor_stream.go: with Claude as target format, complete SSE events go on as one chunk each](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/runtime/executor/claude_executor_stream.go#L403-L424)
14. [CLIProxyAPI v8.0.77, types.go: StreamChunkHeaderInitIndex = -1, a call with headers only](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1409-L1410)
15. [CLIProxyAPI v8.0.77, types.go: RequestLifecyclePlugin, completion after success, error, rejection or abort](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1389-L1392)
16. [CLIProxyAPI v8.0.77, types.go: RequestCompletionOutcome and the fields of RequestCompletion](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1523-L1551)
17. [CLIProxyAPI v8.0.77, pluginabi/types.go: SchemaVersion 10 and the thresholds 3 and 5](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginabi/types.go#L41-L68)
18. [CLIProxyAPI v8.0.77, types.go: HistoryChunks, at most 64 chunks and 1 MiB, left out on payload chunks from schema 5](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/pluginapi/types.go#L1598-L1605)
19. [CLIProxyAPI v8.0.77, handlers_interceptors.go: the RequestID per execution, a new UUID if need be](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/api/handlers/handlers_interceptors.go#L120-L133)
20. [CLIProxyAPI v8.0.77, handlers_stream.go: executeStreamWithAuthManagerFormats passes the same lifecycle.requestID() to the hooks before and after authentication](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/api/handlers/handlers_stream.go#L401-L418)
21. [CLIProxyAPI v8.0.77, handlers_interceptors.go: TraceID from logging.GetRequestID(ctx)](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/api/handlers/handlers_interceptors.go#L645-L647)
22. [CLIProxyAPI v8.0.77, request_logger_writer.go: generateFilename appends ShortRequestID to the file name](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/logging/request_logger_writer.go#L305-L315)
23. [CLIProxyAPI v8.0.77, request_logging.go: the logger gets the ID from GetGinRequestID](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/api/middleware/request_logging.go#L437)
24. [CLIProxyAPI v8.0.77, handlers.go: the execution context takes the ID of the request or the one from Gin](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/api/handlers/handlers.go#L704-L709)
25. [CLIProxyAPI v8.0.77, platform.go: selectPluginFilesWithCandidates takes only regular files with the platform's extension per candidate directory](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/platform.go#L131-L147)
26. [CLIProxyAPI v8.0.77, events.go: the watcher watches config.yaml and the directory of the credentials](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/watcher/events.go#L30-L38)
27. [CLIProxyAPI v8.0.77, platform.go: after loading, the host removes all other files of the same plugin ID](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/platform.go#L274-L290)
28. [arberosmani/workaround-csp-frame-src-blocked-on-firefox: Firefox blocks the download of a blob: URL through a link when the CSP does not allow frame-src](https://github.com/arberosmani/workaround-csp-frame-src-blocked-on-firefox)
29. [sfhsu/cpa_request_viewer: request viewer plugin for CLIProxyAPI v8+](https://github.com/sfhsu/cpa_request_viewer)
30. [liaohch3/claude-tap: local proxy and trace viewer for coding agents](https://github.com/liaohch3/claude-tap)
31. [piyook/llmspy: local LLM traffic viewer](https://github.com/piyook/llmspy)
32. [Bipbop11/AGENTIC: proxy with a session sidebar](https://github.com/Bipbop11/AGENTIC)
33. [CLIProxyAPI v8.0.77, shadow.go: acquireShadowPluginLoad always loads through a copy, first in .shadow next to the original](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/shadow.go#L56-L59)
34. [CLIProxyAPI v8.0.77, loader_unix.go: Open opens only the copy with dlopen](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/internal/pluginhost/loader_unix.go#L179-L187)
35. [CLIProxyAPI v8.0.77, conductor_execution.go: applyRequestAfterAuthInterceptor is called in lines 1012 and 1233, also in conductor_stream.go and conductor_home_execution.go](https://github.com/router-for-me/CLIProxyAPI/blob/v8.0.77/sdk/cliproxy/auth/conductor_execution.go#L1012)
36. [mvdan/sh README: parser and formatter as the npm package sh-syntax, which bundles the library compiled to WASM](https://github.com/mvdan/sh#javascript)
37. [MDN, CSP script-src: without 'wasm-unsafe-eval' a page with a CSP blocks WebAssembly from loading and executing](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/script-src)
38. [Claude API docs, thinking blocks: on Claude Opus 5.6 and Claude Sonnet 5.6 the summary arrives after the reasoning ends](https://platform.claude.com/docs/en/build-with-claude/thinking/reference/blocks#summaries-that-dont-stream)
39. [Claude API docs, thinking blocks: estimated_tokens in thinking_delta events, each value since the last estimate](https://platform.claude.com/docs/en/build-with-claude/thinking/reference/blocks#showing-progress)
