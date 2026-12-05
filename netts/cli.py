"""Command line entry point:  netts  |  netts --web  |  python -m netts"""
import argparse
import ipaddress
import http.server
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser

from . import __version__, config
from . import proc
from .compat import flet_warning
from .log import log, setup
from .platform_info import IS_WSL


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def wsl_networking_mode() -> str:
    """'nat' or 'mirrored' (WSL 2). Older WSL builds have no `wslinfo`, and are always NAT."""
    return proc.run_text(["wslinfo", "--networking-mode"], 5, False).strip().lower() or "nat"


def default_host() -> str:
    """127.0.0.1, except on WSL 2 in NAT mode.

    Some WSL setups only forward Windows' localhost to ports that listen on all interfaces. In NAT mode the
    WSL network is private to this PC (other computers cannot reach it), so listening on 0.0.0.0 is safe.
    """
    return "0.0.0.0" if IS_WSL and wsl_networking_mode() != "mirrored" else "127.0.0.1"


def wait_until_listening(port: int, timeout: float = 120.0) -> float:
    """Seconds until something accepts connections on 127.0.0.1:port, or -1 if it never does."""
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return time.monotonic() - start
        except OSError:
            time.sleep(0.3)
    return -1.0


def after_start(url: str, port: int, open_it: bool) -> None:
    """Background helper: report readiness, then open the browser and (on WSL) check Windows can reach us."""
    took = wait_until_listening(port)
    if took < 0:
        print(f"WARNING: the server is not accepting connections on port {port} after 2 minutes. "
              "Run `netts --doctor` and check netts.log.")
        return
    print(f"NetTS is ready ({took:.0f}s). Open {url}")
    if open_it:
        open_browser(url)
    if IS_WSL:
        wsl_probe(port, delay=0)


def wsl_probe(port: int, delay: float = 4.0) -> None:
    """On WSL: check that Windows can reach 127.0.0.1:port, and print what to try if it cannot."""
    time.sleep(delay)
    exe = shutil.which("powershell.exe")
    if not exe:
        return
    script = (f"try {{ $c = New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1', {port}); "
              "$c.Close(); 'REACHABLE' } catch { 'BLOCKED' }")
    if proc.run_text([exe, "-NoProfile", "-Command", script], 20, False).strip().endswith("REACHABLE"):
        return
    ips = proc.run_text(["hostname", "-I"], 5, False).split()
    print(f"\nWARNING: Windows cannot reach 127.0.0.1:{port} (WSL localhost forwarding is off or blocked).\n"
          f"  1. In PowerShell run `wsl --shutdown`, reopen WSL and start NetTS again.\n"
          f"  2. Check localhostForwarding=true in %UserProfile%\\.wslconfig; some VPNs also block it.\n"
          + (f"  3. Or open http://{ips[0]}:{port} (start with `netts --web --host 0.0.0.0`).\n" if ips else ""))


def _local_get(url: str, timeout: float = 10) -> bytes:
    """GET without proxies: a proxy from HTTP_PROXY would otherwise break tests of 127.0.0.1."""
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return opener.open(url, timeout=timeout).read()


def _powershell(script: str, timeout: float = 60) -> str:
    return proc.run_text(["powershell.exe", "-NoProfile", "-Command", script], timeout, False).strip()


def _largest_web_asset() -> tuple:
    """(URL path, size in MB) of the biggest file the web client has to download (main.dart.js, ~12 MB)."""
    import flet_web

    root = flet_web.get_package_web_dir()
    best = max(((os.path.getsize(os.path.join(r, f)), os.path.join(r, f)) for r, _, fs in os.walk(root)
                for f in fs), default=(0, ""))
    return "/" + os.path.relpath(best[1], root).replace(os.sep, "/"), best[0] / 1e6


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _check_real_app(host: str) -> bool:
    """Start the real NetTS web server and time what a browser has to do: load the page, download the
    ~12 MB web client and open the WebSocket. Done from WSL and, on WSL, from Windows too."""
    import tempfile

    port = _free_port()
    log_file = tempfile.TemporaryFile()
    child = subprocess.Popen([sys.executable, "-m", "netts", "--web", "--no-browser", "--host", host,
                              "--port", str(port)], stdout=log_file, stderr=subprocess.STDOUT,
                             env={**os.environ, "FLET_LOG_LEVEL": "debug", "DISPLAY": os.environ.get("DISPLAY", ":0")})
    ok = True
    try:
        took = wait_until_listening(port, 90)
        if took < 0:
            log_file.seek(0)
            output = log_file.read().decode(errors="replace")[-1500:]
            print("FAILED  the NetTS web server did not start. Its output:\n" + output)
            return False
        print(f"OK      the NetTS web server started in {took:.0f}s on {host}:{port}")
        asset, size_mb = _largest_web_asset()
        base = f"http://127.0.0.1:{port}"
        for label, path in (("page", "/"), ("web client", asset)):
            t0 = time.monotonic()
            try:
                body = _local_get(base + path, 60)
                print(f"OK      WSL loads the {label} ({len(body) / 1e6:.1f} MB) in {time.monotonic() - t0:.1f}s")
            except OSError as e:
                ok = False
                print(f"FAILED  WSL cannot load the {label}: {e}")
        if IS_WSL and shutil.which("powershell.exe"):
            for label, path in (("page", "/"), (f"web client ({size_mb:.0f} MB)", asset)):
                out = _powershell(
                    "$sw=[Diagnostics.Stopwatch]::StartNew(); try { $r=Invoke-WebRequest -UseBasicParsing "
                    "-TimeoutSec 90 " + base + path + "; 'OKAY ' + $r.StatusCode + ' ' + "
                    "[math]::Round($sw.Elapsed.TotalSeconds,1) } catch { 'BAD ' + $_.Exception.Message }", 120)
                good = out.startswith("OKAY 200")
                ok &= good
                secs = out.split()[-1] if good else ""
                slow = good and float(secs.replace(",", ".")) > 20
                print(f"{'OK' if good and not slow else 'SLOW' if slow else 'FAILED':7} Windows loads the {label}: "
                      f"{secs + 's' if good else out[:150]}")
            out = _powershell(
                "try { $ws = New-Object System.Net.WebSockets.ClientWebSocket; "
                f"$null = $ws.ConnectAsync([Uri]'ws://127.0.0.1:{port}/ws', [Threading.CancellationToken]::None)"
                ".Wait(10000); $ws.State } catch { 'BAD ' + $_.Exception.Message }", 40)
            good = out.endswith("Open")
            ok &= good
            print(f"{'OK' if good else 'FAILED':7} Windows opens the WebSocket the page needs: {out[:150]}")
    finally:
        child.terminate()
        try:
            child.wait(10)
        except subprocess.TimeoutExpired:
            child.kill()
        if not ok:
            log_file.seek(0)
            tail = log_file.read().decode(errors="replace").splitlines()[-40:]
            print("---- what the NetTS server printed (last lines) ----\n" + "\n".join(tail) + "\n----")
        log_file.close()
    return ok


def _check_windows_interop() -> bool:
    """On WSL: can NetTS reach the Windows host? Each Windows program and script is tried and timed."""
    from . import envs, winexec, winhost

    print("...      checking the Windows host (programs started from WSL)")
    ok = True
    for exe, needed in (("powershell.exe", True), ("ping.exe", True), ("tracert.exe", True), ("netsh.exe", False)):
        found = shutil.which(exe)
        ok &= bool(found) or not needed
        print(f"{'OK' if found else 'FAILED' if needed else 'SKIP':7} {exe}: " + (found or "not found in PATH"
              + ("" if needed else " (only the Wi-Fi view needs it)")))
    if not shutil.which("powershell.exe"):
        print("        " + (envs.interop_problem() or "Windows interop is off."))
        return False

    def timed(label, fn):
        start = time.monotonic()
        try:
            result = fn()
        except Exception as e:  # noqa: BLE001
            print(f"FAILED  {label}: {e!r}")
            return None
        print(f"OK      {label} ({time.monotonic() - start:.1f}s)")
        return result

    ps = timed("PowerShell answers", lambda: winhost.powershell_json(
        "[pscustomobject]@{V=$PSVersionTable.PSVersion.ToString()} | ConvertTo-Json -Compress", 30))
    if not ps:
        print("FAILED  PowerShell did not return data. Run `powershell.exe -NoProfile -Command 1+1` to see why.")
        return False
    print(f"        Windows PowerShell {ps[0].get('V')}")
    adapters = timed("Windows adapters (Get-NetIPConfiguration)", winhost.adapters)
    if adapters is not None:
        print(f"        {len(adapters)} adapter(s), gateway {winexec.default_gateway(adapters) or 'none'}")
    rtt = timed("ping.exe to 127.0.0.1", lambda: winexec.ping_once("127.0.0.1"))
    ok &= rtt is not None
    skew = timed("Windows vs WSL clock", winexec.clock_skew_vs_wsl)
    if skew is not None:
        print(f"        {skew.iloc[0]['Detail']}")
    return ok


def doctor(host: str, port: int, full: bool = True) -> int:
    """Check, step by step, whether a browser on this PC can use NetTS. Separates NetTS problems from
    WSL / Windows networking problems."""
    from . import compat

    print(f"NetTS {__version__} | Python {sys.version.split()[0]} | Flet {compat.flet_version()} | "
          f"{'WSL ' + wsl_networking_mode() if IS_WSL else sys.platform}")
    stack = []
    for pkg in ("flet-web", "fastapi", "starlette", "uvicorn", "httptools", "h11", "websockets", "anyio"):
        try:
            stack.append(f"{pkg} {compat.metadata.version(pkg)}")
        except compat.metadata.PackageNotFoundError:
            stack.append(f"{pkg} -")
    print("        " + ", ".join(stack))
    proxy_names = ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
    proxies = {k: v for k, v in os.environ.items() if k.lower() in proxy_names}
    if proxies:
        print(f"        proxy settings in the environment: {proxies} (local tests ignore them)")
    started = time.monotonic()
    try:
        import netts.gui.app  # noqa: F401  (how long do the heavy imports take on this disk?)
    except Exception as e:  # noqa: BLE001
        print(f"FAILED  importing the UI: {e!r}")
        return 1
    took = time.monotonic() - started
    print(f"OK      importing the UI took {took:.1f}s"
          + ("  (slow: keep the project and .venv inside WSL, e.g. ~/NetTS, not /mnt/c)" if took > 8 else ""))

    interop_ok = _check_windows_interop() if IS_WSL else True

    class Hello(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"NetTS doctor OK")

        def log_message(self, *args):
            pass

    try:
        server = http.server.ThreadingHTTPServer((host, port), Hello)
    except OSError as e:
        print(f"FAILED  cannot listen on {host}:{port}: {e}  (port in use? try --port 8551)")
        return 1
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ok = interop_ok
    try:
        _local_get(f"http://127.0.0.1:{port}", 3)
        print(f"OK      this machine reaches its own test server on {host}:{port}")
    except OSError as e:
        print(f"FAILED  even this machine cannot reach {host}:{port}: {e}")
        ok = False
    if IS_WSL and ok and shutil.which("powershell.exe"):
        out = _powershell(f"try {{ (Invoke-WebRequest -UseBasicParsing -TimeoutSec 6 http://127.0.0.1:{port})"
                          ".StatusCode } catch { 'BLOCKED: ' + $_.Exception.Message }", 30)
        if out.strip() == "200":
            print("OK      Windows reaches WSL on 127.0.0.1")
        else:
            ok = False
            print(f"FAILED  Windows cannot reach WSL on 127.0.0.1:{port} ({out[:150]})")
            print("        Run `wsl --shutdown` in PowerShell, check localhostForwarding=true in "
                  "%UserProfile%\\.wslconfig, and disable VPN software that blocks it.")
    server.shutdown()
    if ok and full:
        print("...      now testing the real NetTS web server (about 10-30 s)")
        ok = _check_real_app(host)
    print("RESULT  everything a browser needs works. If the page still fails, tell me what the browser shows "
          "(press F12, open Console, copy the red lines)." if ok else
          "RESULT  see the FAILED / SLOW lines above for the cause")
    return 0 if ok else 1


def open_browser(url: str) -> bool:
    """Open url in the default browser. On WSL this uses the Windows browser (gio / xdg-open do not work)."""
    try:
        if IS_WSL:
            for cmd in (["wslview", url], ["explorer.exe", url]):  # explorer.exe exits 1 even on success
                if shutil.which(cmd[0]):
                    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
                                   check=False)
                    return True
        return webbrowser.open(url)
    except (OSError, subprocess.SubprocessError, webbrowser.Error):
        return False


def cli(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="netts", description="NetTS - network troubleshooter")
    ap.add_argument("--web", action="store_true", help="serve in a browser instead of a desktop window")
    ap.add_argument("--host", default=None,
                    help="address to listen on with --web (default: 127.0.0.1, or 0.0.0.0 on WSL 2 NAT)")
    ap.add_argument("--port", type=int, default=8550, help="web port (default 8550)")
    ap.add_argument("--offline", action="store_true",
                    help="never contact third-party services (no ASN/WHOIS lookups, speed test, NTP, ...)")
    ap.add_argument("--no-browser", action="store_true", help="with --web: do not open a browser automatically")
    ap.add_argument("--log-dir", help=f"where logs, CSV files and reports go (default {config.LOG_DIR})")
    ap.add_argument("--doctor", action="store_true",
                    help="test whether a browser on this PC can reach a web server here, then exit")
    ap.add_argument("--version", action="version", version=f"NetTS {__version__}")
    args = ap.parse_args(argv)

    if args.doctor:
        sys.exit(doctor(args.host or default_host(), args.port))
    if args.offline:
        config.set_offline(True)
    if args.log_dir:
        config.set_log_dir(args.log_dir)
    setup(config.LOG_DIR)
    log.info(f"NetTS {__version__} starting")
    if warning := flet_warning():
        print(f"WARNING: {warning}")
        log.warning(warning)

    import flet as ft  # imported late so --help / --version stay instant

    from .gui.app import main

    if args.web:
        host = args.host or default_host()
        if args.host and not _is_loopback(host):
            print(f"WARNING: NetTS can probe networks and ports. Listening on {host} lets anyone who "
                  "can reach this port use it. Prefer the default.")
        elif not args.host and host == "0.0.0.0":
            print("WSL 2 detected: listening on 0.0.0.0 inside WSL (private to this PC) so Windows' "
                  "localhost forwarding works.")
        # 127.0.0.1, not "localhost": Windows browsers may try ::1 first, which WSL's forwarding ignores
        url = f"http://{host if not _is_loopback(host) and host != '0.0.0.0' else '127.0.0.1'}:{args.port}"
        print(f"Starting NetTS... the address is {url} (a browser opens when the server is ready)")
        threading.Thread(target=after_start, args=(url, args.port, not args.no_browser), daemon=True).start()
        # Flet only starts its HTTP web server when it believes it is on a headless server. On a PC (WSL with
        # WSLg, Windows, macOS) it would start the socket server meant for the desktop client instead, which
        # accepts connections but never answers a browser. FLET_FORCE_WEB_SERVER makes the choice explicit; it
        # also stops Flet from opening a browser itself (we open one once the server is ready).
        # no_cdn: serve the web client's files locally instead of loading them from a CDN.
        os.environ["FLET_FORCE_WEB_SERVER"] = "true"
        ft.run(main, view=ft.AppView.WEB_BROWSER, host=host, port=args.port, no_cdn=True)
    else:
        ft.run(main)


if __name__ == "__main__":
    cli()
