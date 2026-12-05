"""Network diagnostics (Windows, Linux, WSL; best effort on macOS).

Every public function returns a pandas DataFrame (empty on failure) unless noted. Problems that the
user can fix (a missing tool, no network) are reported with log.warning(), which the UI shows as notes.
"""
import ipaddress
import json
import re
import shutil
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import dns.exception
import dns.resolver
import pandas as pd
import psutil
import requests
import speedtest

from . import config, proc, winhost
from .config import COMMON_TCP_PORTS, REQUEST_TIMEOUT, USER_AGENT
from .intel import ip_info
from .log import log
from .parsers import parse_ipconfig, parse_ping, parse_tracepath, parse_traceroute, parse_tracert
from .platform_info import IS_LINUX, IS_MAC, IS_WINDOWS, IS_WSL, SYSTEM  # noqa: F401

_HOST_RE = re.compile(r"^[A-Za-z0-9:][A-Za-z0-9._:\-]*$")  # no leading "-": it could be read as an option


def validate_host(host: str) -> str:
    """Return a clean host name / IP address or raise ValueError."""
    host = (host or "").strip()
    if not host or len(host) > 253 or not _HOST_RE.fullmatch(host):
        raise ValueError(f"Invalid host name or IP address: {host!r}")
    return host


def is_ipv6(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).version == 6
    except ValueError:
        return False


def require_tool(tool: str, package: str) -> bool:
    """True if `tool` is installed; otherwise log an install hint and return False."""
    if shutil.which(tool):
        return True
    log.warning(f"'{tool}' was not found. Install it, for example: sudo apt install {package}")
    return False


# ---- system info -----------------------------------------------------
def _psutil_adapters() -> pd.DataFrame:
    """Fallback adapter list from psutil (no gateway information)."""
    rows = []
    for name, addrs in psutil.net_if_addrs().items():
        rows.append({
            "Adapter": name, "Description": "",
            "Physical Address": next((a.address for a in addrs if a.family == psutil.AF_LINK), ""),
            "IPv4 Address": "; ".join(a.address for a in addrs if a.family == socket.AF_INET),
            "IPv6 Address": "; ".join(a.address.split("%")[0] for a in addrs if a.family == socket.AF_INET6),
            "Default Gateway": "", "DNS Servers": ""})
    return pd.DataFrame(rows)


def _linux_system_info() -> pd.DataFrame:
    def read(path: str) -> str:
        try:
            return Path(path).read_text()
        except OSError:
            return ""

    dns_servers = [ln.split()[1] for ln in read("/etc/resolv.conf").splitlines()
                   if ln.startswith("nameserver") and len(ln.split()) > 1]
    if not shutil.which("ip"):
        log.warning("'ip' was not found (sudo apt install iproute2); gateway details are unavailable.")
        df = _psutil_adapters()
        df["DNS Servers"] = "; ".join(dns_servers)
        return df
    try:
        addrs = json.loads(proc.run_text(["ip", "-j", "addr"]))
        routes = json.loads(proc.run_text(["ip", "-j", "route", "show", "default"]) or "[]")
    except ValueError as e:
        log.warning(f"Could not read the network configuration: {e}")
        return _psutil_adapters()
    gateways: dict = {}
    for r in routes:
        gateways.setdefault(r.get("dev", ""), []).append(r.get("gateway", ""))
    rows = []
    for a in addrs:
        info = a.get("addr_info", [])
        rows.append({
            "Adapter": a["ifname"], "Description": f"{a.get('link_type', '')} ({a.get('operstate', '').lower()})",
            "Physical Address": a.get("address", ""),
            "IPv4 Address": "; ".join(x["local"] for x in info if x["family"] == "inet"),
            "IPv6 Address": "; ".join(x["local"] for x in info if x["family"] == "inet6"),
            "Default Gateway": "; ".join(gateways.get(a["ifname"], [])),
            "DNS Servers": "; ".join(dns_servers)})
    return pd.DataFrame(rows)


def system_info() -> tuple:
    """(host_info dict, adapters DataFrame)."""
    host = {"Host Name": socket.gethostname()}
    if IS_WINDOWS:
        df = winhost.adapters()
        if df.empty:  # PowerShell unavailable: fall back to parsing ipconfig (English Windows only)
            _, rows = parse_ipconfig(proc.run_text(["ipconfig", "/all"]))
            df = pd.DataFrame(rows)
        return host, df
    if IS_LINUX:
        return host, _linux_system_info()
    return host, _psutil_adapters()


def default_gateway(adapters: pd.DataFrame) -> Optional[str]:
    """First IPv4 default gateway found in the adapters table."""
    if adapters.empty or "Default Gateway" not in adapters:
        return None
    for value in adapters["Default Gateway"].dropna():
        for token in str(value).split(";"):
            try:
                if ipaddress.ip_address(token.strip()).version == 4:
                    return token.strip()
            except ValueError:
                continue
    return None


# ---- lookups ---------------------------------------------------------
def lookup_fqdn_ip(fqdns: list) -> pd.DataFrame:
    """Resolve names to IPv4/IPv6 and add ASN / ISP / country."""
    rows = []
    for fqdn in fqdns:
        now = datetime.now().isoformat(sep=" ")
        try:
            addrs = [i[4][0] for i in socket.getaddrinfo(fqdn, 443)]
        except socket.gaierror as e:
            rows.append({"datetimestamp": now, "FQDN": fqdn, "Error": str(e)})
            continue
        info = ip_info(addrs[-1])
        rows.append({
            "datetimestamp": now, "FQDN": fqdn,
            "IPv4": "; ".join(dict.fromkeys(a for a in addrs if "." in a)),
            "IPv6": "; ".join(dict.fromkeys(a for a in addrs if ":" in a)),
            "ASN": info["asn"], "ISP": info["isp"], "Country": info["country"]})
    return pd.DataFrame(rows)


# ---- ping ------------------------------------------------------------
def ping_command(host: str, *args: str) -> list:
    """Build a ping command line that works for IPv4 and IPv6 targets on this OS."""
    v6 = is_ipv6(host)
    base = ["ping6"] if (IS_MAC and v6) else ["ping", *(["-6"] if v6 else [])]
    return [*base, *args, host]


def _count_timeout_flags(timeout: float) -> list:
    if IS_WINDOWS:
        return ["-n", "1", "-w", str(int(timeout * 1000))]
    return ["-c", "1", "-W", str(int(timeout * 1000)) if IS_MAC else str(max(1, int(timeout)))]


def ping_once(host: str, timeout: float = 2, cancellable: bool = True) -> Optional[float]:
    """One ping. Returns the RTT in ms, or None for no reply (or ping missing)."""
    try:
        r = proc.run(ping_command(validate_host(host), *_count_timeout_flags(timeout)),
                     timeout + 4, cancellable)
    except (FileNotFoundError, OSError):
        return None
    return parse_ping(r.stdout)


def ping(host: str, attempts: int = 4) -> pd.DataFrame:
    """Uses the system `ping` (no root needed). Lost packets get an empty RTT."""
    host = validate_host(host)
    if not require_tool("ping", "iputils-ping"):
        return pd.DataFrame()
    try:
        ip = socket.getaddrinfo(host, None)[0][4][0]
    except socket.gaierror:
        ip = None
    rows = []
    for n in range(1, attempts + 1):
        if proc.CANCEL.is_set():
            break
        rows.append({"FQDN/IP": host, "IP": ip, "Attempt #": n,
                     "datetimestamp": datetime.now().isoformat(sep=" "), "RTT (ms)": ping_once(host)})
    return pd.DataFrame(rows)


# ---- traceroute ------------------------------------------------------
def _rdns(ip: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return None


def traceroute(host: str) -> pd.DataFrame:
    """tracert (Windows); traceroute, falling back to tracepath (Linux/macOS)."""
    host = validate_host(host)
    v6 = ["-6"] if is_ipv6(host) else []
    now = datetime.now()
    try:
        if IS_WINDOWS:
            out = proc.run(["tracert", *v6, "-d", "-h", "25", "-w", "2000", host], 240).stdout
            return parse_tracert(now, out, rdns=_rdns)
        if shutil.which("traceroute"):
            out = proc.run(["traceroute", "-n", *v6, "-q", "3", "-w", "2", "-m", "25", host], 240).stdout
            return parse_traceroute(now, out, rdns=_rdns)
        if shutil.which("tracepath"):
            out = proc.run(["tracepath", "-n", *v6, "-m", "25", host], 240).stdout
            return parse_tracepath(now, out, rdns=_rdns)
    except OSError as e:
        log.warning(f"Traceroute could not run: {e}")
        return pd.DataFrame()
    require_tool("traceroute", "traceroute")
    return pd.DataFrame()


# ---- TCP / ports / TLS / HTTP ---------------------------------------
def tcp_test(host: str, port: int, timeout: float = 3.0) -> pd.DataFrame:
    """Cross-platform TCP connect test."""
    host, port = validate_host(host), int(port)
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    row = {"datetimestamp": datetime.now().isoformat(sep=" "), "ComputerName": host,
           "RemoteAddress": None, "RemotePort": port,
           "TcpTestSucceeded": False, "LatencyMs": None, "Error": ""}
    try:
        row["RemoteAddress"] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
        start = time.perf_counter()
        with socket.create_connection((host, port), timeout=timeout):
            pass
        row.update(TcpTestSucceeded=True, LatencyMs=round((time.perf_counter() - start) * 1000, 3))
    except OSError as e:  # includes gaierror, timeout, refused
        row["Error"] = str(e)
    return pd.DataFrame([row])


def port_scan(host: str, ports: Optional[list] = None, timeout: float = 1.5) -> pd.DataFrame:
    """Check well-known TCP ports. Only scan hosts you are allowed to test."""
    host = validate_host(host)
    ports = ports or sorted(COMMON_TCP_PORTS)
    try:
        ip = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
    except socket.gaierror as e:
        return pd.DataFrame([{"Port": "-", "Service": "-", "State": f"DNS error: {e}", "LatencyMs": None}])

    def probe(port: int) -> dict:
        start = time.perf_counter()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                state, ms = "open", round((time.perf_counter() - start) * 1000, 2)
        except ConnectionRefusedError:
            state, ms = "closed", None
        except OSError:
            state, ms = "filtered / timeout", None
        return {"Port": port, "Service": COMMON_TCP_PORTS.get(port, ""), "State": state, "LatencyMs": ms}

    with ThreadPoolExecutor(max_workers=32) as pool:
        return pd.DataFrame(list(pool.map(probe, ports)))


def tls_check(host: str, port: int = 443) -> pd.DataFrame:
    """Inspect the TLS certificate and negotiated protocol of a server."""
    host, port = validate_host(host), int(port)
    row = {"Host": host, "Port": port, "Valid": False, "Subject": None, "Issuer": None,
           "Expires": None, "DaysLeft": None, "Protocol": None, "Cipher": None, "Error": ""}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=REQUEST_TIMEOUT) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
            subject = dict(x[0] for x in cert.get("subject", ()))
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            expires = ssl.cert_time_to_seconds(cert["notAfter"])
            row.update(
                Valid=True, Subject=subject.get("commonName"),
                Issuer=issuer.get("organizationName") or issuer.get("commonName"),
                Expires=datetime.fromtimestamp(expires, timezone.utc).strftime("%Y-%m-%d"),
                DaysLeft=int((expires - time.time()) // 86400),
                Protocol=tls.version(), Cipher=tls.cipher()[0])
    except ssl.SSLCertVerificationError as e:
        row["Error"] = e.verify_message
    except (OSError, ssl.SSLError) as e:
        row["Error"] = str(e)
    return pd.DataFrame([row])


def http_check(url: str) -> pd.DataFrame:
    """Fetch a URL (https:// assumed) and report status, redirects and timing."""
    url = url.strip()
    if "://" not in url:
        url = "https://" + url
    row = {"URL": url, "Status": None, "Final URL": None, "Redirects": 0,
           "TimeMs": None, "Server": None, "Error": ""}
    try:
        r = requests.get(url, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
        row.update(Status=r.status_code, **{"Final URL": r.url}, Redirects=len(r.history),
                   TimeMs=round(r.elapsed.total_seconds() * 1000, 1), Server=r.headers.get("Server"))
    except requests.RequestException as e:
        row["Error"] = str(e)[:200]
    return pd.DataFrame([row])


# ---- speed test ------------------------------------------------------
def _http_speed_test(on_phase) -> dict:
    """Fallback using Cloudflare's public speed endpoints (no extra library)."""
    headers = {"User-Agent": USER_AGENT}
    on_phase("Measuring latency...")
    pings = []
    for _ in range(5):
        r = requests.get("https://speed.cloudflare.com/__down?bytes=0", headers=headers, timeout=10)
        pings.append(r.elapsed.total_seconds() * 1000)

    on_phase("Testing download...")
    start, total = time.perf_counter(), 0
    with requests.get("https://speed.cloudflare.com/__down?bytes=25000000",
                      stream=True, timeout=15, headers=headers) as r:
        r.raise_for_status()
        for chunk in r.iter_content(65536):
            total += len(chunk)
    down = total * 8 / (time.perf_counter() - start)

    on_phase("Testing upload...")
    payload = b"0" * 10_000_000
    start = time.perf_counter()
    requests.post("https://speed.cloudflare.com/__up", data=payload, timeout=30,
                  headers=headers).raise_for_status()
    up = len(payload) * 8 / (time.perf_counter() - start)
    return {"download_bps": round(down, 2), "upload_bps": round(up, 2), "ping_ms": round(min(pings), 1),
            "server": "Cloudflare (speed.cloudflare.com)", "isp": None, "ip": None,
            "method": "Cloudflare HTTP test"}


def speed_test(on_phase=None) -> Optional[dict]:
    """Run a speed test. Returns a dict (bits per second, ms) or None if every method fails.

    `on_phase(text)` is called from the worker thread as the test moves between phases.
    """
    on_phase = on_phase or (lambda _text: None)
    if config.is_offline():
        log.warning("Speed test skipped: offline mode (it contacts public speed-test servers).")
        return None
    try:
        on_phase("Finding the best server...")
        st = speedtest.Speedtest(secure=True)
        st.get_servers()
        best = st.get_best_server()
        on_phase("Testing download...")
        st.download()
        on_phase("Testing upload...")
        st.upload()
        r = st.results.dict()
        return {
            "download_bps": round(r["download"], 2), "upload_bps": round(r["upload"], 2),
            "ping_ms": round(r["ping"], 1),
            "server": f"{best['sponsor']} ({best['name']}, {best['country']})",
            "isp": r["client"].get("isp"), "ip": r["client"].get("ip"), "method": "speedtest-cli",
        }
    except (speedtest.SpeedtestException, OSError, KeyError) as e:
        log.info(f"speedtest-cli failed ({e}); trying the Cloudflare fallback")
    try:
        return _http_speed_test(on_phase)
    except (requests.RequestException, OSError) as e:
        log.warning(f"Speed test failed: {e}")
        return None


# ---- DNS -------------------------------------------------------------
_ROOT_TYPES = ["NS", "SOA", "MX", "TXT"]
_NAME_TYPES = ["CNAME", "A", "AAAA", "SRV"]
_EMAIL_TXT_PREFIXES = ["_spf", "google._domainkey", "_dmarc", "_mta-sts", "_smtp._tls"]
RESOLVERS = {
    "System default": None,
    "Cloudflare (1.1.1.1)": "1.1.1.1",
    "Google (8.8.8.8)": "8.8.8.8",
    "Quad9 (9.9.9.9)": "9.9.9.9",
}


def _resolve(name: str, rtype: str) -> list:
    try:
        return [r.to_text() for r in dns.resolver.resolve(name, rtype)]
    except dns.exception.DNSException as e:
        return [f"Error: {e.__class__.__name__}"]


def dns_lookup(root_domain: str, sub_domain: str = "") -> pd.DataFrame:
    """Query common record types (+ email-security TXT records)."""
    root_domain = validate_host(root_domain)
    name = f"{sub_domain}.{root_domain}" if sub_domain else root_domain
    rows = [{"Record Type": t, "Records": "; ".join(_resolve(root_domain, t))} for t in _ROOT_TYPES]
    rows += [{"Record Type": t, "Records": "; ".join(_resolve(name, t))} for t in _NAME_TYPES]
    for prefix in _EMAIL_TXT_PREFIXES:
        recs = [r for r in _resolve(f"{prefix}.{root_domain}", "TXT") if not r.startswith("Error")]
        if recs:
            rows.append({"Record Type": f"TXT ({prefix})", "Records": "; ".join(recs)})
    return pd.DataFrame(rows)


def dns_compare(domain: str) -> pd.DataFrame:
    """Resolve a name through several resolvers to spot DNS-specific problems."""
    domain = validate_host(domain)
    rows = []
    for label, server in RESOLVERS.items():
        if server and config.is_offline():
            continue  # public resolvers are third parties
        resolver = dns.resolver.Resolver(configure=server is None)
        if server:
            resolver.nameservers = [server]
        resolver.lifetime = 3
        start = time.perf_counter()
        try:
            answer = [r.to_text() for r in resolver.resolve(domain, "A")]
            rows.append({"Resolver": label, "Status": "OK", "Answer": "; ".join(answer),
                         "TimeMs": round((time.perf_counter() - start) * 1000, 1)})
        except dns.exception.DNSException as e:
            rows.append({"Resolver": label, "Status": "FAIL", "Answer": e.__class__.__name__,
                         "TimeMs": round((time.perf_counter() - start) * 1000, 1)})
    return pd.DataFrame(rows)


# ---- guided diagnosis ------------------------------------------------
def summarize(r: dict) -> str:
    """Turn check results (True / False / None=unknown) into a plain-language conclusion."""
    if r.get("adapter") is False:
        return "No usable IPv4 address: check the cable / Wi-Fi connection and DHCP."
    if r.get("internet") is False:
        if r.get("gateway") is False:
            return "Local network problem: the default gateway (router) is unreachable."
        return "Gateway reachable but no internet access: check the router uplink, ISP or firewall."
    if r.get("dns") is False:
        return "Internet works by IP address but DNS fails: check or change your DNS servers."
    if r.get("http") is False:
        return "Network and DNS work but HTTPS failed: check proxy, firewall or TLS inspection."
    return "All checks passed."


def dns_resolve(name: str = "example.com") -> tuple:
    """(ok, detail): resolve a name with this machine's resolver and time it."""
    start = time.perf_counter()
    try:
        answer = dns.resolver.resolve(name, "A", lifetime=4)[0].to_text()
        return True, f"{answer} in {(time.perf_counter() - start) * 1000:.0f} ms"
    except dns.exception.DNSException as e:
        return False, e.__class__.__name__


class _LocalBackend:
    """What quick_diagnosis() uses by default: this environment's own functions (looked up at call time)."""
    system_info = staticmethod(lambda: system_info())
    ping = staticmethod(lambda host, attempts=4: ping(host, attempts))
    tcp_test = staticmethod(lambda host, port: tcp_test(host, port))
    dns_resolve = staticmethod(lambda name="example.com": dns_resolve(name))
    http_check = staticmethod(lambda url: http_check(url))


def quick_diagnosis(backend=None) -> pd.DataFrame:
    """Layered check: adapter -> gateway -> internet -> DNS -> HTTPS.

    `backend` supplies system_info / ping / tcp_test / dns_resolve / http_check, so the same logic can run
    against another environment (for example the Windows host, from WSL).
    """
    b = backend or _LocalBackend
    _, adapters = b.system_info()
    results: dict = {}
    rows = []

    def add(key, step, target, ok, detail):
        results[key] = ok
        rows.append({"Step": step, "Target": target, "Detail": detail,
                     "Result": "SKIP" if ok is None else "PASS" if ok else "FAIL"})

    # 1. adapter with a usable address
    ips = [t.strip() for v in adapters.get("IPv4 Address", pd.Series(dtype=object)).dropna()
           for t in str(v).split(";") if t.strip()]
    usable = [i for i in ips if not i.startswith(("127.", "169.254."))]
    if adapters.empty:
        add("adapter", "1. Network adapter", "local", None, "Adapter details unavailable on this OS")
    else:
        add("adapter", "1. Network adapter", "local", bool(usable),
            ", ".join(usable) or "No usable IPv4 address (link-local or none)")

    # 2. default gateway
    gateway = default_gateway(adapters)
    if gateway:
        gw = b.ping(gateway, 2)
        ok = bool(not gw.empty and gw["RTT (ms)"].notna().any())
        add("gateway", "2. Default gateway", gateway, ok,
            "Replied to ping" if ok else "No reply (the router may block ping)")
    else:
        add("gateway", "2. Default gateway", "-", False if not adapters.empty else None,
            "No default gateway configured")

    if config.is_offline():
        for key, step in (("internet", "3. Internet (by IP)"), ("dns", "4. DNS resolution"),
                          ("http", "5. HTTPS request")):
            add(key, step, "-", None, "Skipped: offline mode (this check contacts public servers)")
        rows.append({"Step": "Diagnosis", "Target": "", "Result": "",
                     "Detail": "Offline mode: only the local checks (adapter, gateway) were run."})
        return pd.DataFrame(rows)

    # 3. internet by IP (no DNS involved)
    tcp = b.tcp_test("1.1.1.1", 443)
    reachable = bool(not tcp.empty and tcp.loc[0, "TcpTestSucceeded"])
    if not reachable:
        p = b.ping("1.1.1.1", 2)
        reachable = bool(not p.empty and p["RTT (ms)"].notna().any())
    add("internet", "3. Internet (by IP)", "1.1.1.1", reachable,
        "Reachable" if reachable else "Unreachable via TCP 443 and ping")

    # 4. DNS
    ok, detail = b.dns_resolve("example.com")
    add("dns", "4. DNS resolution", "example.com", ok, detail)

    # 5. HTTPS
    web = b.http_check("https://example.com")
    status = web.loc[0, "Status"] if not web.empty else None
    add("http", "5. HTTPS request", "example.com", status is not None and pd.notna(status),
        f"HTTP {int(status)} in {web.loc[0, 'TimeMs']} ms" if status is not None and pd.notna(status)
        else (web.loc[0, "Error"] if not web.empty else "no result"))

    # a blocked ping is only a warning when the internet works
    if results["gateway"] is False and results["internet"]:
        rows[1]["Result"], rows[1]["Detail"] = "WARN", "No ping reply, but the internet works"
    rows.append({"Step": "Diagnosis", "Target": "", "Detail": summarize(results), "Result": ""})
    return pd.DataFrame(rows)
