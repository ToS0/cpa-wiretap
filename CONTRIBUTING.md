# Contributing
Issues and pull requests are welcome. For a larger change, please open an issue first, so that the approach is agreed on before you spend time on it. Code, comments, documentation and commit messages are in English. Contributions are licensed under the MIT License of the project, see [LICENSE](LICENSE).

---


# Setup
What you need is listed under [Requirements](README.md#requirements) in the README: Go 1.26, and Podman for the plugin build and the lab. The tests and the lab need neither a server nor an Anthropic account.

---


# Checks
Before a pull request, these run clean:
```
gofmt -l .        # prints nothing
go vet ./...
go test -race ./...
node --check web/app.js && node --check web/i18n.js && node --check web/pseudonym.js
```
A change to the plugin or to what it records also goes through the [Lab](README.md#lab): `build/plugin.sh <version>`, then `lab/run.sh up` and `lab/run.sh client`. The client checks, among other things, that no pseudonym reaches the client.

Tests build their own data. Please do not add real logs, wire files, audit logs or session contents, not even pseudonymized ones. Values in privacyfilter's pseudonym form are assembled at run time, as in the existing tests.

---


# Conventions
- `internal/hostapi` mirrors the plugin contract of CLIProxyAPI at a fixed tag. A change there names the source file and the tag in its comment.
- Texts of the tab are keys in [web/i18n/en.json](web/i18n/en.json), and messages from the server travel as a key with arguments, see `internal/msg`. A new key goes into `en.json` and, where you can, into the other files; a missing one falls back to English. How to add a language is described under [Languages](README.md#languages).
- Commit messages start with a gitmoji [1](https://gitmoji.dev/) and usually name the part they touch, such as `🐛 lab: readiness check no longer misses the plugin registration`.

---


# Sources
1. [gitmoji, an emoji guide for commit messages](https://gitmoji.dev/)
