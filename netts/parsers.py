"""Pure text parsers for ipconfig / tracert / traceroute / tracepath / ping output."""
import datetime
import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Optional

import pandas as pd

from .intel import ip_info

_SKIP_KEYS = {
    "DHCPv6 IAID", "DHCPv6 Client DUID",
    "Temporary IPv6 Address", "Link-local IPv6 Address",
}


def parse_ipconfig(stdout: str) -> tuple[dict, list[dict]]:
    """Parse Windows `ipconfig /all` -> (host_info, [adapter dicts])."""
    host, adapters = {}, []
    current, last_key = host, None

    for raw in stdout.splitlines():
        line = raw.strip()
        if not line or "IP Configuration" in line:
            continue
        if line.endswith(":") and " : " not in line and "adapter" in line:
            current = {"Interface #": len(adapters) + 1, "Adapter": line[:-1]}
            adapters.append(current)
            last_key = None
        elif " : " in line:
            key, value = line.split(" : ", 1)
            key, value = key.rstrip(" ."), value.rstrip(" .")
            if key in _SKIP_KEYS:
                last_key = None
                continue
            current[key] = value.removesuffix("(Preferred)")
            last_key = key
        elif last_key:  # continuation line (extra gateway / DNS server)
            current[last_key] += f"; {line}"
    return host, adapters


# ---- traceroute ------------------------------------------------------
# A raw hop is {"hop": int, "rtts": [str|None] * 3, "result": str, "fqdn": str|None, "ip": str|None}

# the unit after the number ("ms") is localised on some Windows versions, so match any word
_TRACERT_RE = re.compile(
    r"^(\d+)\s+(?:(<?\d+)\s*[^\W\d]\S*|\*)\s+(?:(<?\d+)\s*[^\W\d]\S*|\*)"
    r"\s+(?:(<?\d+)\s*[^\W\d]\S*|\*)\s+(.+)$"
)
_HOST_BRACKET_RE = re.compile(r"(.+)\s\[(.+)\]")


def _is_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
        return True
    except ValueError:
        return False


def _raw_hops_windows(stdout: str) -> list[dict]:
    hops = []
    for line in (ln.strip() for ln in stdout.splitlines()):
        m = _TRACERT_RE.match(line)
        if not m:
            continue
        hop_no, *rtts, result = m.groups()
        hop = {"hop": int(hop_no), "rtts": rtts, "result": result, "fqdn": None, "ip": None}
        if any(rtts):
            bm = _HOST_BRACKET_RE.match(result)
            if bm:
                hop["fqdn"], hop["ip"] = bm.groups()
            elif _is_ip(result):
                hop["ip"] = result
            else:
                hop["fqdn"] = result
        hops.append(hop)
    return hops


def _raw_hops_unix(stdout: str) -> list[dict]:
    """Parse `traceroute -n -q 3` output."""
    hops = []
    for line in stdout.splitlines():
        m = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not m:
            continue
        rest = m.group(2)
        found = [float(x) for x in re.findall(r"(\d+(?:\.\d+)?)\s*ms", rest)][:3]
        rtts = [f"{x:g}" for x in found] + [None] * (3 - len(found))
        ip = next((tok for tok in rest.split() if _is_ip(tok)), None)
        hops.append({
            "hop": int(m.group(1)), "rtts": rtts,
            "result": ip if found and ip else "Request timed out.",
            "fqdn": None, "ip": ip if found else None,
        })
    return hops


def _raw_hops_tracepath(stdout: str) -> list[dict]:
    """Parse `tracepath -n` output (iputils; works without root)."""
    hops: dict[int, dict] = {}
    for line in stdout.splitlines():
        m = re.match(r"^\s*(\d+)\??:\s+(.*)$", line)
        if not m or "[LOCALHOST]" in m.group(2):
            continue
        n, rest = int(m.group(1)), m.group(2).strip()
        h = hops.setdefault(n, {"rtts": [], "ip": None})
        h["rtts"] += re.findall(r"(\d+(?:\.\d+)?)ms", rest)
        token = rest.split()[0] if rest else ""
        if h["ip"] is None and _is_ip(token):
            h["ip"] = token

    out = []
    for n in sorted(hops):
        rtts = [f"{float(x):g}" for x in hops[n]["rtts"][:3]]
        rtts += [None] * (3 - len(rtts))
        replied = any(rtts)
        ip = hops[n]["ip"] if replied else None
        out.append({"hop": n, "rtts": rtts, "result": ip or "Request timed out.",
                    "fqdn": None, "ip": ip})
    return out


def _hops_to_df(log_time, raw_hops, rdns: Optional[Callable[[str], Optional[str]]] = None):
    rows = []
    ips = sorted({h["ip"] for h in raw_hops if h["ip"]})
    with ThreadPoolExecutor(max_workers=8) as pool:  # one slow lookup must not stall every hop
        infos = dict(zip(ips, pool.map(ip_info, ips)))
        names = dict(zip(ips, pool.map(rdns, ips))) if rdns else {}
    for h in raw_hops:
        nums = [float(r.lstrip("<")) for r in h["rtts"] if r]
        if nums:
            log_time += datetime.timedelta(milliseconds=sum(nums) / len(nums))
        ip, fqdn = h["ip"], h["fqdn"]
        if ip and not fqdn:
            fqdn = names.get(ip)
        info = infos.get(ip) or {"asn": None, "isp": None, "country": None}
        rows.append({
            "Hop #": str(h["hop"]),
            "RTT #1": h["rtts"][0] or "*", "RTT #2": h["rtts"][1] or "*", "RTT #3": h["rtts"][2] or "*",
            "Result": h["result"], "datetimestamp": log_time.isoformat(sep=" "),
            "FQDN": fqdn, "IP": ip,
            "ASN": info["asn"], "ISP": info["isp"], "Country": info["country"],
        })
    return pd.DataFrame(rows)


def parse_tracert(log_time, stdout: str, rdns=None) -> pd.DataFrame:
    """Windows `tracert` output -> DataFrame."""
    return _hops_to_df(log_time, _raw_hops_windows(stdout), rdns)


def parse_traceroute(log_time, stdout: str, rdns=None) -> pd.DataFrame:
    """Linux/macOS `traceroute -n -q 3` output -> DataFrame."""
    return _hops_to_df(log_time, _raw_hops_unix(stdout), rdns)


def parse_tracepath(log_time, stdout: str, rdns=None) -> pd.DataFrame:
    """Linux `tracepath -n` output -> DataFrame."""
    return _hops_to_df(log_time, _raw_hops_tracepath(stdout), rdns)


# ---- ping ------------------------------------------------------------
# "time=10.4 ms", "time<1ms", and localised words ("Zeit=", "temps=") with comma decimals
_PING_RE = re.compile(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*(?:ms|мс|мсек)\b", re.IGNORECASE)


def parse_ping(stdout: str) -> Optional[float]:
    """RTT in ms from one `ping` run (Windows or Linux/macOS); None if no reply."""
    m = _PING_RE.search(stdout)
    return float(m.group(1).replace(",", ".")) if m else None


# ---- Wi-Fi -----------------------------------------------------------
def parse_iw_link(stdout: str) -> dict:
    """`iw dev <if> link` -> dict (empty 'Connected': False when not associated)."""
    if "Not connected" in stdout:
        return {"Connected": False}
    d = {"Connected": True}
    patterns = {
        "BSSID": r"Connected to ([0-9a-f:]{17})", "SSID": r"SSID: (.+)",
        "Frequency (MHz)": r"freq: ([\d.]+)", "Signal (dBm)": r"signal: (-?\d+)",
        "Receive rate": r"rx bitrate: (.+?)(?:\s{2,}|$)", "Transmit rate": r"tx bitrate: (.+?)(?:\s{2,}|$)",
    }
    for key, pat in patterns.items():
        if m := re.search(pat, stdout, re.M):
            d[key] = m.group(1).strip()
    return d


def _split_terse(line: str) -> list:
    """Split nmcli -t output on unescaped colons."""
    return [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", line)]


def parse_nmcli_wifi(stdout: str) -> pd.DataFrame:
    """`nmcli -t -f IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY dev wifi list`."""
    rows = []
    for line in stdout.splitlines():
        f = _split_terse(line)
        if len(f) < 8:
            continue
        rows.append({"In use": "yes" if f[0].strip() == "*" else "", "SSID": f[1] or "(hidden)",
                     "BSSID": f[2], "Channel": f[3], "Frequency": f[4], "Rate": f[5],
                     "Signal (%)": f[6], "Security": f[7] or "open"})
    return pd.DataFrame(rows)


_KV_RE = re.compile(r"^\s*([^:]+?)\s+:\s+(.*)$")


def parse_netsh_wlan_interfaces(stdout: str) -> list:
    """`netsh wlan show interfaces` -> list of dicts (one per wireless adapter)."""
    interfaces, current = [], None
    for line in stdout.splitlines():
        m = _KV_RE.match(line)
        if not m:
            continue
        key, value = m[1].strip(), m[2].strip()
        if key == "Name":
            current = {}
            interfaces.append(current)
        if current is not None:
            current[key] = value
    return interfaces


def parse_netsh_wlan_networks(stdout: str) -> pd.DataFrame:
    """`netsh wlan show networks mode=bssid` -> one row per access point."""
    rows, ssid, auth, row = [], "", "", None
    for raw in stdout.splitlines():
        line = raw.strip()
        if m := re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line):
            ssid, row = m[1] or "(hidden)", None
        elif m := re.match(r"^Authentication\s*:\s*(.*)$", line):
            auth = m[1]
        elif m := re.match(r"^BSSID\s+\d+\s*:\s*(.*)$", line):
            row = {"SSID": ssid, "BSSID": m[1], "Signal (%)": "", "Channel": "",
                   "Band": "", "Radio": "", "Security": auth}
            rows.append(row)
        elif row is not None and (m := re.match(r"^(Signal|Channel|Band|Radio type)\s*:\s*(.*)$", line)):
            key = {"Signal": "Signal (%)", "Radio type": "Radio"}.get(m[1], m[1])
            row[key] = m[2].rstrip("%")
    return pd.DataFrame(rows)
