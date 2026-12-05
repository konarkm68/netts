"""Link, Wi-Fi, routing and firewall diagnostics, plus path-MTU and packet-loss tests.

Works on Linux, Windows and WSL. Under WSL the Linux side only sees a virtual adapter, so the real
Ethernet / Wi-Fi / routing / firewall state is read from the Windows host through PowerShell
(locale-independent JSON) and `netsh` (Wi-Fi only, which has no JSON interface).

Each *_report() returns {title: DataFrame | str}; strings are shown as plain text.
"""
import json
import re
import shutil
import socket
import time
from pathlib import Path
from typing import Optional

import pandas as pd
import psutil

from . import config, parsers, proc, winhost
from .diagnostics import is_ipv6, ping_command, ping_once, port_scan, require_tool, validate_host
from .log import log
from .platform_info import (HAS_WINDOWS_SIDE, IS_LINUX, IS_MAC, IS_WINDOWS, IS_WSL, LINUX_LABEL,
                            win_exe)

OUTBOUND_TEST_HOST = "portquiz.net"  # free service that answers on every TCP port
OUTBOUND_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3389, 8080]


def _label(title: str, source: str) -> str:
    """Prefix a section title with its source when more than one source is shown (WSL + Windows host)."""
    if not (IS_WSL and HAS_WINDOWS_SIDE):
        return title
    return f"{LINUX_LABEL if source == 'WSL' else source}: {title}"


def _findings_title(source: str = "Windows host") -> str:
    return f"Findings ({source})" if IS_WSL and HAS_WINDOWS_SIDE else "Findings"


def _bullets(lines: list) -> str:
    return "\n".join(f"• {line}" for line in lines) if lines else "No problems found."


def _speed_mbps(text) -> Optional[float]:
    """'1 Gbps' / '866.7 Mbps' -> Mbps."""
    m = re.match(r"\s*([\d.]+)\s*([GMK]?)bps", str(text), re.I)
    if not m:
        return None
    return float(m[1]) * {"G": 1000, "M": 1, "K": 0.001, "": 1e-6}[m[2].upper()]


# ---- Ethernet / links ------------------------------------------------
def _link_type(name: str) -> str:
    base = Path("/sys/class/net") / name
    if not base.exists():
        return "Other"
    if (base / "wireless").exists() or (base / "phy80211").exists():
        return "Wi-Fi"
    return "Virtual" if "/virtual/" in str(base.resolve()) else "Ethernet"


def local_links() -> pd.DataFrame:
    """Link state, speed, duplex, MTU and error counters of this OS's interfaces (via psutil)."""
    duplex = {psutil.NIC_DUPLEX_FULL: "full", psutil.NIC_DUPLEX_HALF: "half"}
    io = psutil.net_io_counters(pernic=True)
    addrs = psutil.net_if_addrs()
    rows = []
    for name, st in sorted(psutil.net_if_stats().items()):
        if name == "lo" or name.lower().startswith("loopback"):
            continue
        c = io.get(name)
        rows.append({
            "Interface": name, "Type": _link_type(name), "State": "up" if st.isup else "down",
            "Speed (Mbps)": st.speed or "", "Duplex": duplex.get(st.duplex, ""), "MTU": st.mtu,
            "MAC": next((a.address for a in addrs.get(name, []) if a.family == psutil.AF_LINK), ""),
            "RX errors": c.errin if c else "", "RX dropped": c.dropin if c else "",
            "TX errors": c.errout if c else "", "TX dropped": c.dropout if c else ""})
    return pd.DataFrame(rows)


def link_findings(df: pd.DataFrame, speed_of, up_of, name_col: str) -> str:
    """Plain-language problems for wired adapters. speed_of / up_of extract values from a row."""
    if df.empty or "Type" not in df:
        return _bullets([])
    notes = []
    for _, r in df[df["Type"] == "Ethernet"].iterrows():
        name = r[name_col]
        if not up_of(r):
            notes.append(f"{name}: no link. Check the cable, the switch port and the adapter.")
            continue
        speed = speed_of(r)
        if speed is not None and 0 < speed < 1000:
            notes.append(f"{name}: running at {speed:g} Mbps. On a gigabit network this usually "
                         "means a bad cable or port.")
        if str(r.get("Duplex", "")).lower() == "half":
            notes.append(f"{name}: half duplex. Look for a duplex mismatch with the switch.")
        for col in ("RX errors", "TX errors", "RX discarded", "TX discarded"):
            try:
                if int(r.get(col) or 0) > 0:
                    notes.append(f"{name}: {col} = {int(r[col])}. Errors point to a faulty cable, "
                                 "connector or driver.")
            except (TypeError, ValueError):
                pass
    return _bullets(notes)


def ethernet_report() -> dict:
    out = {}
    if IS_WINDOWS:
        df = winhost.links()
        out["Adapters (status, speed, errors)"] = df
        out["Findings"] = link_findings(df, lambda r: _speed_mbps(r["Link speed"]),
                                        lambda r: r["Status"] == "Up", "Adapter")
        return out
    df = local_links()
    out[_label("Interfaces (link, speed, errors)", "WSL")] = df
    if not IS_WSL:  # the virtual WSL adapter says nothing about cables
        out["Findings"] = link_findings(
            df, lambda r: float(r["Speed (Mbps)"]) if r["Speed (Mbps)"] != "" else None,
            lambda r: r["State"] == "up", "Interface")
    if IS_WSL and HAS_WINDOWS_SIDE:
        wdf = winhost.links()
        out["Windows host: Adapters (status, speed, errors)"] = wdf
        out[_findings_title()] = link_findings(
            wdf, lambda r: _speed_mbps(r["Link speed"]), lambda r: r["Status"] == "Up", "Adapter")
    return out


# ---- Wi-Fi -----------------------------------------------------------
_CHANNEL_KEYS = ("Channel", "Kanal", "Canal", "Canale", "Kanaal")


def _signal_pct_from_dbm(dbm: float) -> float:
    return max(0.0, min(100.0, 2 * (dbm + 100)))  # common dBm -> % approximation


def wifi_findings(connected: list, nearby: pd.DataFrame) -> str:
    """connected: [{'name', 'signal_pct', 'channel'}]."""
    notes = []
    for c in connected:
        pct = c.get("signal_pct")
        if pct is not None and pct < 70:
            verdict = "weak" if pct < 45 else "fair"
            notes.append(f"{c['name']}: {verdict} signal ({pct:.0f}%). Move closer to the access point "
                         "or reduce obstacles.")
        if not nearby.empty and c.get("channel") and "Channel" in nearby:
            same = nearby[nearby["Channel"].astype(str) == str(c["channel"])]
            if "In use" in same:
                same = same[same["In use"] != "yes"]
            if len(same) >= 3:
                notes.append(f"{len(same)} other networks use channel {c['channel']}. "
                             "Pick a less crowded channel in the router settings.")
    return _bullets(notes)


def channel_summary(nearby: pd.DataFrame) -> pd.DataFrame:
    if nearby.empty or "Channel" not in nearby:
        return pd.DataFrame()
    s = nearby.assign(_sig=pd.to_numeric(nearby["Signal (%)"], errors="coerce"))
    g = s.groupby("Channel").agg(Networks=("BSSID", "count"), Strongest=("_sig", "max")).reset_index()
    g["Strongest"] = g["Strongest"].map(lambda v: "" if pd.isna(v) else f"{v:.0f}%")
    return g.sort_values("Networks", ascending=False)


def _linux_wifi() -> dict:
    ifaces = [n for n in sorted(psutil.net_if_stats()) if _link_type(n) == "Wi-Fi"]
    if not ifaces:
        return {_label("Wi-Fi", "WSL"): "No wireless interface found on the Linux side."}
    out, rows, connected = {}, [], []
    for iface in ifaces:
        text = proc.run_text(["iw", "dev", iface, "link"])
        if not text:
            require_tool("iw", "iw")
        info = parsers.parse_iw_link(text) if text else {"Connected": False}
        rows.append({"Interface": iface, **info})
        if info.get("Connected") and "Signal (dBm)" in info:
            freq = float(info.get("Frequency (MHz)") or 0)
            chan = (int((freq - 2407) / 5) if 2400 < freq < 2500 else int((freq - 5000) / 5)) if freq else None
            connected.append({"name": iface, "channel": chan,
                              "signal_pct": _signal_pct_from_dbm(float(info["Signal (dBm)"]))})
    out["Current connection"] = pd.DataFrame(rows)
    nearby = parsers.parse_nmcli_wifi(proc.run_text(
        ["nmcli", "-t", "-f", "IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY", "dev", "wifi", "list"]))
    if nearby.empty:
        out["Nearby networks"] = "No scan data (install NetworkManager's nmcli, or run `sudo iw dev <if> scan`)."
    else:
        out["Nearby networks"] = nearby.drop(columns=["Frequency"], errors="ignore")
        out["Channel usage"] = channel_summary(nearby)
    out["Findings"] = wifi_findings(connected, nearby)
    return out


def _wlan_value(d: dict, keys: tuple) -> Optional[str]:
    return next((v for k, v in d.items() if k in keys), None)


def _windows_wifi() -> dict:
    """netsh text is localised, so values are recognised by their shape (e.g. '82%'), not by label."""
    raw = proc.run_text([win_exe("netsh"), "wlan", "show", "interfaces"])
    ifaces = parsers.parse_netsh_wlan_interfaces(raw)
    if not ifaces:
        return {_label("Wi-Fi", "Windows host"): "No Wi-Fi adapter found (or the WLAN service is off)."}
    out, connected = {}, []
    for i in ifaces:
        pct = next((float(v.rstrip("%")) for v in i.values() if re.fullmatch(r"\d{1,3}%", v)), None)
        connected.append({"name": i.get("SSID") or i.get("Name") or "Wi-Fi", "signal_pct": pct,
                          "channel": _wlan_value(i, _CHANNEL_KEYS)})
    out[_label("Current connection", "Windows host")] = pd.DataFrame(ifaces).dropna(how="all", axis=1)
    if any(c["signal_pct"] is None for c in connected):
        out["Raw netsh output"] = raw[:3000]  # unknown language: show it rather than hide it
    nearby = parsers.parse_netsh_wlan_networks(
        proc.run_text([win_exe("netsh"), "wlan", "show", "networks", "mode=bssid"]))
    if not nearby.empty:
        out[_label("Nearby networks", "Windows host")] = nearby
        out[_label("Channel usage", "Windows host")] = channel_summary(nearby)
    out[_findings_title()] = wifi_findings(connected, nearby)
    return out


def wifi_report() -> dict:
    out = {}
    if not IS_WINDOWS:
        out.update(_linux_wifi())
    if HAS_WINDOWS_SIDE:
        out.update(_windows_wifi())
    return out


# ---- routing ---------------------------------------------------------
def _ip_json(*args) -> list:
    try:
        return json.loads(proc.run_text(["ip", "-j", *args]) or "[]")
    except ValueError:
        return []


def _linux_routing() -> dict:
    out = {}
    if not require_tool("ip", "iproute2"):
        return {_label("Routing", "WSL"): "The 'ip' command is not installed (sudo apt install iproute2)."}
    routes = [{**r, "Family": fam} for fam, flag in (("IPv4", "-4"), ("IPv6", "-6"))
              for r in _ip_json(flag, "route")]
    rt = pd.DataFrame([{
        "Family": r["Family"], "Destination": r.get("dst", ""), "Gateway": r.get("gateway", ""),
        "Interface": r.get("dev", ""), "Metric": r.get("metric", ""),
        "Protocol": r.get("protocol", ""), "Scope": r.get("scope", "")} for r in routes])
    nb = pd.DataFrame([{"IP": n.get("dst", ""), "MAC": n.get("lladdr", ""), "Interface": n.get("dev", ""),
                        "State": ", ".join(n.get("state", []))} for n in _ip_json("neigh")])
    out[_label("Routing table", "WSL")] = rt
    out[_label("Neighbours (ARP / NDP)", "WSL")] = nb
    notes = []
    defaults = rt[rt["Destination"] == "default"] if not rt.empty else rt
    if defaults.empty:
        notes.append("No default route: traffic to the internet has nowhere to go.")
    elif len(defaults) > 1:
        notes.append(f"{len(defaults)} default routes. The lowest metric wins; check they are intended.")
    if not nb.empty and not defaults.empty:
        for gw in defaults["Gateway"].replace("", pd.NA).dropna().unique():
            state = nb[nb["IP"] == gw]["State"]
            if state.empty or state.str.contains("FAILED|INCOMPLETE").any():
                notes.append(f"Gateway {gw} has no resolved MAC address (layer-2 problem: cable, "
                             "Wi-Fi association or VLAN).")
    out["Findings"] = _bullets(notes)
    return out


def routing_report() -> dict:
    out = {}
    if not IS_WINDOWS:
        out.update(_linux_routing() if IS_LINUX else {})
    if HAS_WINDOWS_SIDE:
        rt = winhost.routes()
        out[_label("Routing table", "Windows host")] = rt
        out[_label("Neighbours (ARP / NDP)", "Windows host")] = winhost.neighbors()
        if not rt.empty and not rt["Destination"].isin(["0.0.0.0/0"]).any():
            out[_findings_title()] = _bullets(["No IPv4 default route: the host has no path to the internet."])
    return out


# ---- firewall --------------------------------------------------------
def _linux_firewall_status() -> pd.DataFrame:
    rows = []

    def add(tool, status):
        rows.append({"Tool": tool, "Status": status})

    if shutil.which("ufw"):
        text = proc.run_text(["ufw", "status"]).strip()
        add("ufw", "needs root: run `sudo ufw status`" if "root" in text.lower() or not text
            else text.splitlines()[0])
    if shutil.which("firewall-cmd"):
        add("firewalld", proc.run_text(["firewall-cmd", "--state"]).strip() or "unknown")
    for tool, args in (("nftables", ["nft", "list", "ruleset"]), ("iptables", ["iptables", "-S"])):
        if shutil.which(args[0]):
            text = proc.run_text(args).strip()
            denied = not text or "permission" in text.lower() or "root" in text.lower()
            add(tool, "needs root: run it with sudo" if denied else f"{len(text.splitlines())} rule lines")
    try:
        tables = Path("/proc/net/ip_tables_names").read_text().strip()
        if tables:
            add("kernel iptables tables", tables.replace("\n", ", "))
    except OSError:
        pass
    if not rows:
        add("-", "No firewall tool found (ufw, firewalld, nft, iptables).")
    return pd.DataFrame(rows)


def local_listening() -> pd.DataFrame:
    """Listening TCP / bound UDP sockets (via psutil). Process names need rights over that process."""
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as e:
        log.warning(f"Listing sockets needs administrator / root rights here: {e}")
        return pd.DataFrame()
    rows = []
    for c in conns:
        is_tcp = c.type == socket.SOCK_STREAM and c.status == psutil.CONN_LISTEN
        is_udp = c.type == socket.SOCK_DGRAM and not c.raddr
        if not (is_tcp or is_udp) or not c.laddr:
            continue
        try:
            name = psutil.Process(c.pid).name() if c.pid else ""
        except (psutil.Error, OSError):
            name = ""
        rows.append({"Protocol": "TCP" if is_tcp else "UDP", "Address": c.laddr.ip, "Port": c.laddr.port,
                     "Process": name})
    return pd.DataFrame(rows).drop_duplicates().sort_values(["Protocol", "Port"]) if rows else pd.DataFrame()


def outbound_ports() -> pd.DataFrame:
    """Which outgoing TCP ports are allowed? Uses portquiz.net, which listens on all ports."""
    if config.is_offline():
        return pd.DataFrame([{"Port": "-", "Service": "-", "Outbound": "skipped: offline mode"}])
    df = port_scan(OUTBOUND_TEST_HOST, OUTBOUND_PORTS, timeout=3)
    if "State" in df:
        df["State"] = df["State"].replace({"open": "allowed", "filtered / timeout": "blocked / filtered",
                                           "closed": "refused"})
        df = df.rename(columns={"State": "Outbound"})
    return df


def firewall_report(include_outbound: bool = True) -> dict:
    out = {}
    if IS_LINUX:
        out[_label("Firewall status", "WSL")] = _linux_firewall_status()
    if not IS_WINDOWS:
        ls = local_listening()
        out[_label("Listening ports", "WSL")] = ls if not ls.empty else "No listening sockets found."
    if HAS_WINDOWS_SIDE:
        fw = winhost.firewall_profiles()
        out[_label("Firewall profiles", "Windows host")] = fw
        if not fw.empty and (fw["Enabled"].astype(str).str.lower() == "false").any():
            off = ", ".join(fw[fw["Enabled"].astype(str).str.lower() == "false"]["Profile"])
            out[_findings_title()] = _bullets([f"Windows Firewall is OFF for: {off}."])
        out[_label("Listening ports", "Windows host")] = winhost.listening()
    if include_outbound:
        out[f"Outbound ports (via {OUTBOUND_TEST_HOST})"] = outbound_ports()
    return out


# ---- host tests: loss / jitter and path MTU -------------------------
def ping_quality(host: str, count: int = 20, pinger=None) -> pd.DataFrame:
    """Packet loss, latency and jitter over `count` single pings (works in any OS language).

    `pinger(host, timeout)` defaults to this environment's ping; the Windows host passes its own."""
    host = validate_host(host)
    if pinger is None and not require_tool("ping", "iputils-ping"):
        return pd.DataFrame()
    rtts = []
    for _ in range(count):
        if proc.CANCEL.is_set():
            break
        rtts.append((pinger or ping_once)(host, 2))
        time.sleep(0.2)
    if not rtts:
        return pd.DataFrame()
    ok = [r for r in rtts if r is not None]
    loss = 100 * (len(rtts) - len(ok)) / len(rtts)
    jitter = (sum(abs(a - b) for a, b in zip(ok, ok[1:])) / (len(ok) - 1)) if len(ok) > 1 else None
    avg = sum(ok) / len(ok) if ok else None
    verdict = ("No replies: host down, or ICMP is blocked." if not ok else
               "Excellent" if loss == 0 and avg < 50 else "Good" if loss <= 1 else
               "Poor: packet loss above 1% hurts calls and streaming" if loss < 5 else "Bad: heavy packet loss")
    return pd.DataFrame([{
        "Host": host, "Sent": len(rtts), "Received": len(ok), "Loss (%)": round(loss, 1),
        "Min (ms)": min(ok) if ok else None, "Avg (ms)": round(avg, 2) if avg is not None else None,
        "Max (ms)": max(ok) if ok else None,
        "Jitter (ms)": round(jitter, 2) if jitter is not None else None, "Verdict": verdict}])


def _df_ping(host: str, size: int, timeout: int = 2) -> Optional[bool]:
    """Ping with the Don't-Fragment bit. True = reply, False = none, None = unsupported here."""
    v6 = is_ipv6(host)
    if IS_WINDOWS:
        if v6:
            return None  # Windows ping -f is IPv4 only
        args = ["-n", "1", "-w", str(timeout * 1000), "-f", "-l", str(size)]
    elif IS_MAC:
        if v6:
            return None
        args = ["-c", "1", "-W", str(timeout * 1000), "-D", "-s", str(size)]
    else:
        args = ["-c", "1", "-W", str(timeout), "-M", "do", "-s", str(size)]
    try:
        r = proc.run(ping_command(host, *args), timeout + 4)
    except OSError:
        return False
    return parsers.parse_ping(r.stdout) is not None


def path_mtu(host: str, df_ping=None) -> pd.DataFrame:
    """Largest packet that reaches the host without fragmentation (ICMP, DF bit set).

    `df_ping(host, size)` returns True / False / None (unsupported); the Windows host passes its own."""
    host = validate_host(host)
    if df_ping is None and not require_tool("ping", "iputils-ping"):
        return pd.DataFrame()
    df_ping = df_ping or _df_ping
    overhead, lo, hi = (48, 1232, 1452) if is_ipv6(host) else (28, 548, 1472)
    first = df_ping(host, lo)
    if first is None:
        return pd.DataFrame([{"Host": host, "Path MTU": "", "Verdict": "Not supported for IPv6 on this OS."}])
    if not first:
        return pd.DataFrame([{"Host": host, "Path MTU": "",
                              "Verdict": "Could not determine (host unreachable or ICMP blocked)."}])
    if df_ping(host, hi):
        lo = hi
    else:
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (mid, hi) if df_ping(host, mid) else (lo, mid)
    mtu = lo + overhead
    verdict = ("Standard Ethernet MTU." if mtu >= 1500 else
               "PPPoE-sized MTU (common on DSL)." if mtu == 1492 else
               "Reduced MTU: a VPN, tunnel or PPPoE link is likely on the path. "
               "Fragmentation can slow or break some traffic.")
    return pd.DataFrame([{"Host": host, "Path MTU": mtu, "Verdict": verdict}])


# ---- Windows host adapters (for the System tab under WSL) -----------
def windows_host_adapters() -> pd.DataFrame:
    return winhost.adapters() if IS_WSL and HAS_WINDOWS_SIDE else pd.DataFrame()
