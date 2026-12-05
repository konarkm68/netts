"""Environment checks: clock (NTP), captive portal, proxy, VPN, IPv6 and DHCP."""
import os
import re
import socket
import struct
import time
from pathlib import Path

import pandas as pd
import psutil
import requests

from . import config, proc, winexec, winhost
from .config import REQUEST_TIMEOUT, USER_AGENT
from .log import log
from .platform_info import HAS_WINDOWS_SIDE, IS_LINUX, IS_WINDOWS, IS_WSL, LINUX_LABEL

NTP_EPOCH_OFFSET = 2208988800  # seconds between 1900 (NTP) and 1970 (Unix)


def ntp_offset(server: str = "pool.ntp.org", timeout: float = 3.0) -> tuple:
    """Return (clock offset in seconds, round-trip delay in seconds) using a plain SNTP query."""
    packet = b"\x1b" + 47 * b"\0"  # version 3, client mode
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t1 = time.time()
        s.sendto(packet, (server, 123))
        data, _ = s.recvfrom(512)
        t4 = time.time()
    secs, frac = struct.unpack("!II", data[40:48])
    server_time = secs - NTP_EPOCH_OFFSET + frac / 2**32
    return server_time - (t1 + t4) / 2, t4 - t1


def _skipped(check: str) -> pd.DataFrame:
    return pd.DataFrame([{"Check": check, "Result": "skipped",
                          "Detail": "Offline mode: this check contacts a public server."}])


def clock_check() -> pd.DataFrame:
    if config.is_offline():
        return _skipped("Clock vs NTP")
    try:
        offset, delay = ntp_offset()
    except (OSError, struct.error) as e:
        return pd.DataFrame([{"Check": "Clock vs NTP", "Result": "unavailable", "Detail": str(e)}])
    bad = abs(offset) > 5
    return pd.DataFrame([{
        "Check": "Clock vs NTP", "Result": "problem" if bad else "OK",
        "Detail": f"Offset {offset * 1000:+.0f} ms (round trip {delay * 1000:.0f} ms)." + (
            " A clock this far off breaks TLS, Kerberos and token logins." if bad else "")}])


def captive_portal() -> pd.DataFrame:
    """A known URL that must answer 204 with no redirect; anything else suggests a portal."""
    if config.is_offline():
        return _skipped("Captive portal")
    url = "http://connectivitycheck.gstatic.com/generate_204"
    try:
        r = requests.get(url, allow_redirects=False, timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT})
    except requests.RequestException as e:
        return pd.DataFrame([{"Check": "Captive portal", "Result": "unavailable", "Detail": str(e)[:150]}])
    if r.status_code == 204:
        return pd.DataFrame([{"Check": "Captive portal", "Result": "none", "Detail": "Direct internet access."}])
    where = r.headers.get("Location", "")
    return pd.DataFrame([{"Check": "Captive portal", "Result": "likely",
                          "Detail": f"HTTP {r.status_code} {where}. Open a browser and sign in to the network."}])


def proxy_info(scope: str = "auto") -> pd.DataFrame:
    """scope: "local" = environment variables of this system, "windows" = Windows settings, "auto" = both."""
    rows = []
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        value = os.environ.get(var) or os.environ.get(var.lower())
        if value and scope != "windows":
            rows.append({"Source": "environment", "Setting": var, "Value": value})
    if HAS_WINDOWS_SIDE and scope != "local":
        s = winhost.proxy_settings()
        if s.get("ProxyEnable"):
            rows.append({"Source": "Windows", "Setting": "ProxyServer", "Value": s.get("ProxyServer")})
        if s.get("AutoConfigURL"):
            rows.append({"Source": "Windows", "Setting": "PAC script", "Value": s.get("AutoConfigURL")})
    if not rows:
        rows.append({"Source": "-", "Setting": "none", "Value": "No proxy configured."})
    return pd.DataFrame(rows)


_VPN_NAME = re.compile(r"^(tun|tap|wg|ppp|utun|ipsec|zt|tailscale)|vpn|wireguard|openvpn|zerotier", re.I)


def vpn_interfaces(scope: str = "auto") -> pd.DataFrame:
    rows = []
    for name, st in psutil.net_if_stats().items():
        if _VPN_NAME.search(name) and scope != "windows" and not IS_WINDOWS:
            rows.append({"Source": "this system", "Interface": name, "State": "up" if st.isup else "down"})
    if HAS_WINDOWS_SIDE and scope != "local":
        links = winhost.links()
        for _, r in links.iterrows():
            if _VPN_NAME.search(f"{r['Adapter']} {r['Description']}") and "Wi-Fi" not in str(r["Type"]):
                rows.append({"Source": "Windows host", "Interface": r["Adapter"], "State": r["Status"]})
    if not rows:
        rows.append({"Source": "-", "Interface": "none", "State": "No VPN / tunnel interface found."})
    return pd.DataFrame(rows)


def ipv6_check() -> pd.DataFrame:
    if config.is_offline():
        return _skipped("IPv6 reachability")
    has_global = any(
        a.family == socket.AF_INET6 and not a.address.startswith(("fe80", "::1"))
        for addrs in psutil.net_if_addrs().values() for a in addrs)
    try:
        with socket.create_connection(("2606:4700:4700::1111", 443), timeout=3):
            reach = "reachable"
    except OSError as e:
        reach = f"not reachable ({e.__class__.__name__})"
    try:
        socket.getaddrinfo("ipv6.google.com", 443, socket.AF_INET6)
        dns_ok = "AAAA records resolve"
    except OSError:
        dns_ok = "AAAA lookup failed"
    verdict = ("IPv6 works." if has_global and reach == "reachable" else
               "No global IPv6 address: IPv4 only (normal on many networks)." if not has_global else
               "Has an IPv6 address but cannot reach the internet over it: can cause slow connections.")
    return pd.DataFrame([{"Global IPv6 address": "yes" if has_global else "no", "Internet over IPv6": reach,
                          "DNS": dns_ok, "Verdict": verdict}])


def _linux_dhcp() -> pd.DataFrame:
    rows, current = [], None
    for line in proc.run_text(["nmcli", "-t", "dev", "show"]).splitlines():
        key, _, value = line.partition(":")
        if key == "GENERAL.DEVICE":
            current = {"Adapter": value}
        elif current is not None and key.startswith("DHCP4.OPTION"):
            name, _, val = value.partition(" = ")
            label = {"dhcp_server_identifier": "DHCP server", "dhcp_lease_time": "Lease (s)",
                     "routers": "Router", "ip_address": "Address"}.get(name.strip())
            if label:
                current[label] = val
                if current not in rows:
                    rows.append(current)
    leases = Path("/run/systemd/netif/leases")
    if not rows and leases.is_dir():
        for f in leases.iterdir():
            try:
                kv = dict(ln.split("=", 1) for ln in f.read_text().splitlines() if "=" in ln)
                rows.append({"Adapter": socket.if_indextoname(int(f.name)), "Address": kv.get("ADDRESS"),
                             "DHCP server": kv.get("SERVER_ADDRESS"), "Router": kv.get("ROUTER")})
            except (OSError, ValueError):
                continue
    return pd.DataFrame(rows)


def dhcp_info(scope: str = "auto"):
    """DHCP lease details. scope: "local" (this system), "windows" (the Windows host), or "auto"."""
    use_windows = IS_WINDOWS or (HAS_WINDOWS_SIDE and scope == "windows")
    df = winhost.dhcp() if use_windows else _linux_dhcp() if IS_LINUX and scope != "windows" else pd.DataFrame()
    if df.empty:
        return "No DHCP lease information found (static address, WSL, or unsupported here)."
    return df


def lan_checks() -> dict:
    """All environment checks, as {title: DataFrame | str}."""
    log.info("Running environment checks")
    return {"Clock (NTP)": clock_check(), "Captive portal": captive_portal(), "Proxy": proxy_info(),
            "VPN / tunnel interfaces": vpn_interfaces(), "IPv6": ipv6_check(), "DHCP lease": dhcp_info()}


def lan_checks_all() -> dict:
    """The environment checks for every environment: this system and, under WSL, the Windows host too."""
    if not (IS_WSL and winexec.available()):
        return lan_checks()
    log.info("Running environment checks (WSL and Windows host)")
    local = {"Clock (NTP)": clock_check(), "Captive portal": captive_portal(),
             "Proxy": proxy_info("local"), "VPN / tunnel interfaces": vpn_interfaces("local"),
             "IPv6": ipv6_check(), "DHCP lease": dhcp_info("local")}
    windows = {"Clock (NTP)": winexec.clock_check(), "Captive portal": winexec.captive_portal(),
               "Proxy": proxy_info("windows"), "VPN / tunnel interfaces": vpn_interfaces("windows"),
               "IPv6": winexec.ipv6_check(), "DHCP lease": dhcp_info("windows")}
    out = {f"{LINUX_LABEL}: {k}": v for k, v in local.items()}
    out.update({f"{winexec.WINDOWS_LABEL}: {k}": v for k, v in windows.items()})
    out["Windows vs WSL clock"] = winexec.clock_skew_vs_wsl()
    return out
