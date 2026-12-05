# Changelog

## 1.0.0
First packaged release.

* Tabs: System, Diagnose, Speed, Host tests, DNS, Network (Ethernet, Wi-Fi, Routing, Firewall, Checks), Monitor.
* Works on Windows, Linux and WSL (Windows host data is read through PowerShell under WSL).
* Streaming results with Cancel, HTML report export, notes for missing tools, rotating `netts.log`.
* Offline mode (`--offline`, `NETTS_OFFLINE`, System-tab switch) and a documented list of online services.
* Flet pinned to the tested minor version with a startup warning; `requirements.lock`; CI matrix, lock check,
  early-warning job and a tag-gated release workflow.
* WSL 2: listens on 0.0.0.0 (private NAT network) by default so Windows' localhost forwarding works, checks
  reachability from Windows and prints fixes; web client files are served locally (no CDN).
* Start-up: the window is drawn before slow adapter lookups finish; the browser opens only once the server
  is listening; `netts --doctor` diagnoses Windows-to-WSL connectivity.
* WSL: diagnostics from both the WSL distro and the Windows host ("Run on" selector), Windows-host checks via
  PowerShell, `netts --doctor` checks the interop.
* Fix: `netts --web` now forces Flet's HTTP web server (Flet started a non-HTTP socket server when a display
  such as WSLg was present, so browsers got no answer).
* CI: hash-agnostic checkout (works for SHA-256 repositories).
* `netts` command, `--web` mode bound to localhost by default, MIT licence.
