# NetTS – Network Troubleshooter

A Flet (>= 1.0) app for real network troubleshooting on **Windows, Linux and WSL**. It uses only open tools
and free, key-less services, so it works out of the box.

| Tab            | What it does                                                                                                                                                                                                                                                                                            |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **System**     | Hostname, adapters, gateway, DNS servers, public IP (+ ISP / country)                                                                                                                                                                                                                                   |
| **Diagnose**   | Layered check (adapter → gateway → internet → DNS → HTTPS) with a plain-language conclusion                                                                                                                                                                                                             |
| **Speed**      | Download / upload / latency cards per environment, server and ISP details, unit switch, session history                                                                                                                                                                                                 |
| **Host tests** | Address lookup, ping, traceroute, packet loss & jitter, path MTU, TCP port, common ports, TLS certificate, HTTP(S), WHOIS/RDAP. Results appear as each test finishes; **Cancel** stops the run                                                                                                          |
| **DNS**        | Compare resolvers (system, Cloudflare, Google, Quad9) and list common record types                                                                                                                                                                                                                      |
| **Network**    | **Ethernet** (link, speed, duplex, errors + findings), **Wi-Fi** (signal, nearby networks, channel crowding), **Routing** (routes, ARP/neighbours, gateway check), **Firewall** (status, listening ports, allowed outbound ports), **Checks** (NTP clock, captive portal, proxy, VPN, IPv6, DHCP lease) |
| **Monitor**    | Continuous ping of the gateway, 1.1.1.1, 8.8.8.8 and an optional host; last-minute latency bars, loss and jitter. Catches intermittent drops                                                                                                                                                            |

The document icon next to the app name exports everything from the session as one **HTML report**.

**WSL:** the Linux side only sees a virtual adapter, so the Network and System tabs also read the real Windows
host (adapters, Wi-Fi, routes, firewall) through PowerShell. Windows data uses JSON cmdlets, so it does not
depend on the Windows display language. Only Wi-Fi uses `netsh` text; on non-English Windows the app recognises
values by shape and shows the raw output when it cannot.

## Troubleshooting

**`netts: command not found`**: the command exists only in the virtual environment where NetTS was installed.
Use one environment: `deactivate`, then `source .venv/bin/activate` in the project folder (created by
`setup.sh`), or run `pip install -e .` inside the environment you prefer. `python main.py --web` also works.

**Browser times out on WSL** (the page never loads). First run the built-in check, which separates NetTS problems
from WSL / Windows networking problems:

    netts --doctor

It checks, in order: import speed, a test server, whether Windows can reach WSL, and then the real NetTS web server
(page load, the ~12 MB web client, and the WebSocket) from both WSL and Windows. Each line says OK, SLOW or FAILED.

Then start with `netts --web` and wait for the line `NetTS is ready (Ns). Open http://127.0.0.1:8550`: the browser
opens by itself only after that. If the first start takes more than about 10 s, your project and `.venv` are
probably on the Windows drive (`/mnt/c/...`), where Python is very slow. Keep them inside WSL (`~/NetTS`):
`git clone` or copy the project there, then run `bash setup.sh`. Other steps:

1. Check the server itself: `curl -I http://127.0.0.1:8550` inside WSL should print `HTTP/1.1 200`. If it does not,
   the port may be taken by an old run: `ss -ltnp | grep 8550`, then `fuser -k 8550/tcp`, or use `--port 8551`.
2. Open **http://127.0.0.1:8550**, not `localhost` (Windows browsers may try IPv6 `::1` first).
3. NetTS checks this itself on WSL and prints a warning with the fix. Usual fixes: run `wsl --shutdown` in
   PowerShell and restart WSL; make sure `localhostForwarding=true` in `%UserProfile%\.wslconfig`; turn off VPN
   software that blocks it; or open `http://<WSL IP>:8550` (`hostname -I`) with `netts --web --host 0.0.0.0`.
4. On WSL 2 (NAT mode) NetTS listens on `0.0.0.0` inside WSL by default because some setups only forward
   those ports. That network is private to your PC. In _mirrored_ networking mode the default stays `127.0.0.1`.

**Page stuck on the Flet logo**: the web client used to load files from a CDN. NetTS now serves them locally
(`no_cdn`), so this should not happen; if it does, check `netts.log` and your browser console.

## Licence and credit

NetTS is free and open source under the [MIT licence](LICENSE): use it, change it and share it freely, for
any purpose. The one condition is **credit**: keep the copyright notice and licence text in copies or
substantial portions, and when you redistribute or build on NetTS, say so, for example:

> Based on NetTS by Konark Mittal (https://github.com/konarkm68/netts).

The About dialog (info icon) and every exported report carry the same credit line.

## Running in WSL: Windows host and WSL side by side

When NetTS runs inside WSL (for example Ubuntu) it reports on **both systems**, because a WSL guest and its Windows
host often behave differently (VPN, firewall, proxy, DNS, Wi-Fi, clock drift):

- **System** and **Network** (Ethernet, Wi-Fi, Routing, Firewall, Checks) always show both, in separate sections
  labelled `WSL (Ubuntu): ...` and `Windows host: ...`. Checks also compares the Windows and WSL clocks.
- **Diagnose, Speed, Host tests, DNS and Monitor** run on every environment ticked under **Run on** (both by
  default), and show the same test from both side by side. Pings and traceroutes use `ping.exe` / `tracert.exe`;
  TCP, ports, TLS, HTTP, DNS, NTP and speed tests run in Windows PowerShell. Speed tests run one after the other.
- How it works: WSL can start Windows programs ("interop"). Nothing is installed on Windows. If
  `powershell.exe` is not found, NetTS shows the WSL side only and says how to fix it (`[interop] enabled=true`
  and `appendWindowsPath=true` in `/etc/wsl.conf`, then `wsl --shutdown`). `NETTS_INTEROP=0` turns it off.
- NetTS reports on the distro it runs in. To check another distro, run NetTS inside it.
- Check your setup with `netts --doctor`: it lists every Windows program and script it needs, with timings.

## Online services used (privacy)

NetTS has **no telemetry**, no account and no API key. Results stay on your computer. Most checks only talk to
the host you type in. A few use public services, and those services see **the host or IP you are testing and
your public IP address**:

| Feature                                           | Service                                                | What it receives                 |
| ------------------------------------------------- | ------------------------------------------------------ | -------------------------------- |
| ISP / ASN / country of an IP (lookup, traceroute) | Team Cymru IP-to-ASN (DNS)                             | the IP address (public IPs only) |
| WHOIS / RDAP                                      | rdap.org (redirects to the registry)                   | the domain or IP                 |
| Public IP detection                               | OpenDNS `myip` (DNS), ipify as fallback                | your public IP                   |
| Speed test                                        | speedtest.net servers, Cloudflare as fallback          | your public IP, test traffic     |
| Diagnose, Monitor, DNS comparison                 | Cloudflare 1.1.1.1, Google 8.8.8.8, Quad9, example.com | queries and pings from your IP   |
| Outbound ports (Firewall)                         | portquiz.net                                           | connections from your IP         |
| Clock check                                       | pool.ntp.org                                           | an NTP request                   |
| Captive portal check                              | connectivitycheck.gstatic.com                          | an HTTP request                  |

**Offline mode** disables every service above: start with `netts --offline` (or set `NETTS_OFFLINE=1`), or use
the switch on the System tab. Local checks (adapters, gateway, routes, ping / traceroute / ports of a host you
choose, logs, reports) keep working. Private-network IPs are never sent anywhere, with or without offline mode.

## Install

Linux / WSL (Debian / Ubuntu):

    bash setup.sh
    source .venv/bin/activate
    netts --web                # then open http://localhost:8550

Windows (PowerShell):

    pip install -e .
    netts

Reproducible install of the exact tested versions (Linux, Python 3.12):

    pip install -r requirements.lock && pip install -e . --no-deps

Flet is pinned to the tested minor version (`>=1.1.4,<1.2`). If another version is installed, NetTS warns at
startup and on the System tab instead of failing silently.

`--web` is the easiest option on WSL. Without it, a desktop window opens (on WSL this needs WSLg and
`sudo apt install libgtk-3-0 libmpv-dev`).

    netts --help
    netts --web --port 9000 --log-dir ~/netts-data
    python -m netts            # same thing

## Where things are saved

| What                                   | Where                                                                       |
| -------------------------------------- | --------------------------------------------------------------------------- |
| CSV results, HTML reports, `netts.log` | Linux/WSL `~/.local/share/netts/logs` · Windows `%LOCALAPPDATA%\NetTS\logs` |
| Change it                              | `--log-dir PATH` or the `NETTS_LOG_DIR` environment variable                |

CSV files add `datetimestamp` and `target` columns. If a test's columns change, the file is rewritten with all
columns instead of becoming misaligned. Problems the app cannot fix itself (a missing tool, no network) are
shown under **Notes** next to the results and written to `netts.log`.

## Security notes

- `--web` listens on **127.0.0.1** by default. NetTS can ping, trace and probe ports, so do not expose it to a
  network you do not trust. The app warns if you bind another address.
- Host names are validated (no leading `-`, no shell characters) and commands never run through a shell.
- Only scan or probe hosts you own or are allowed to test.
- Some data needs root / administrator rights (Linux firewall rules, other users' process names). The app says
  so instead of failing.

## Development

    pip install -e ".[dev]"
    ruff check .
    pytest

Tests are offline. CI (`.github/workflows/ci.yml`) runs lint and tests on Ubuntu and Windows (Python 3.10, 3.12,
3.13, 3.14), re-tests from `requirements.lock`, and has a non-blocking job against the newest Flet as an early
warning. `release.yml` runs the same checks, then builds and publishes a release only for a `vX.Y.Z` tag that
matches `netts.__version__`.

CI uses its own checkout step instead of `actions/checkout`, because that action cannot fetch a
SHA-256 Git repository; the step works for SHA-1 and SHA-256 repositories alike.

Releasing: bump `__version__` and `CHANGELOG.md`, push, wait for green CI, then `git tag vX.Y.Z && git push --tags`.
When you upgrade Flet, re-run the tests, update `TESTED_FLET` in `netts/compat.py`, the ranges in
`pyproject.toml` and `requirements.lock` together.

Layout: `netts/{platform_info,proc,log,config,storage,intel,parsers,winhost,diagnostics,netinfo,checks,runner,report,cli}.py`
contain no UI code; `netts/gui/` is the Flet front end.

## Known limitations

- The Windows paths (PowerShell JSON, `netsh`) are covered by unit tests against sample output, not by a Windows
  CI runner that has Wi-Fi, a firewall and real adapters.
- Path MTU for IPv6 is supported on Linux only.
- Open data sources: Team Cymru IP-to-ASN (DNS), RDAP via rdap.org, OpenDNS `myip`, Cloudflare speed endpoints,
  portquiz.net (outbound port test), connectivitycheck.gstatic.com (captive portal), pool.ntp.org.
