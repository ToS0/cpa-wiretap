# Security policy
Please report vulnerabilities privately, through “Report a vulnerability” on the repository's Security tab [1](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability), and not in a public issue. A report helps most with the version of the plugin or the commit of the app, the steps that show the problem, and what an attacker gains. Only the newest state of the default branch is supported.

Flaws in CLIProxyAPI [2](https://github.com/router-for-me/CLIProxyAPI) or in privacyfilter belong to those projects.

---


# Scope
Reports that matter most:
- wiretap writes headers or plain text of a request before authentication, or creates a file with a mode other than 0600;
- a web page other than the app's own tab reads data from cpa-wiretap or makes it act;
- text from a request or an answer runs as script in the tab;
- a value from the browser reaches a command line on the server;
- a secret leaves the cpa-wiretap process as more than its length.

The protections of the app are listed under [Security](README.md#security) in the README.

---


# Known by design
- The wire log holds in plain text what the upstream got. Whoever can read it on the server reads the conversations, pseudonymized if privacyfilter runs in front of wiretap.
- While cpa-wiretap runs, privacyfilter's audit log holds originals and their pseudonyms in plain text, owned by root with mode 0600.
- The server account cpa-wiretap uses has passwordless `sudo` for `tail`, `find`, `cat`, `rm` and `python3`, which amounts to root on the server, see [Server account](README.md#server-account).

---


# Sources
1. [GitHub Docs: Privately reporting a security vulnerability](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
2. [CLIProxyAPI on GitHub](https://github.com/router-for-me/CLIProxyAPI)
