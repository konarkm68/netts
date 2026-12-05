"""Free, open lookups that need no API key.

* ASN / ISP / country: Team Cymru IP-to-ASN mapping (plain DNS TXT queries).
* WHOIS: RDAP (the JSON successor of WHOIS) via the public rdap.org bootstrap.
* Public IP: OpenDNS "myip" DNS trick, falling back to api.ipify.org.
"""
import ipaddress
import time
from functools import lru_cache
from typing import Optional

import dns.exception
import dns.resolver
import pandas as pd
import requests

from . import config
from .config import REQUEST_TIMEOUT, USER_AGENT

_EMPTY = {"asn": None, "isp": None, "country": None, "prefix": None}


_failures = 0
_offline_until = 0.0


def _txt(name: str) -> Optional[str]:
    """TXT lookup with a short timeout. After 3 consecutive network failures lookups pause for
    60 s, so an offline machine does not wait on every hop of a traceroute."""
    global _failures, _offline_until
    if time.monotonic() < _offline_until:
        return None
    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=1.5)
        _failures = 0
        return b"".join(answer[0].strings).decode()
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None  # a real "no such record" answer: the network works
    except (dns.exception.DNSException, IndexError):
        _failures += 1
        if _failures >= 3:
            _offline_until = time.monotonic() + 60
        return None


def ip_info(ip: str) -> dict:
    """Return {asn, isp, country, prefix} for an IP address (Nones if unknown or in offline mode)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return dict(_EMPTY)
    if not addr.is_global:
        return {**_EMPTY, "isp": "Private network"}
    if config.is_offline():
        return dict(_EMPTY)
    return _ip_info(ip)


@lru_cache(maxsize=512)
def _ip_info(ip: str) -> dict:
    addr = ipaddress.ip_address(ip)

    if addr.version == 4:
        query = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        query = ".".join(reversed(addr.exploded.replace(":", ""))) + ".origin6.asn.cymru.com"

    origin = _txt(query)  # "15169 | 8.8.8.0/24 | US | arin | 2023-12-28"
    if not origin:
        return dict(_EMPTY)
    fields = [f.strip() for f in origin.split("|")]
    asn = fields[0].split()[0]
    detail = _txt(f"AS{asn}.asn.cymru.com") or ""  # "15169 | US | arin | date | GOOGLE, US"
    parts = [f.strip() for f in detail.split("|")]
    return {
        "asn": f"AS{asn}",
        "isp": parts[4] if len(parts) > 4 else None,
        "country": fields[2] if len(fields) > 2 else None,
        "prefix": fields[1] if len(fields) > 1 else None,
    }


ip_info.cache_clear = _ip_info.cache_clear


def public_ip() -> Optional[str]:
    """Detect the public IPv4 address."""
    if config.is_offline():
        return None
    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["208.67.222.222"]  # OpenDNS
        resolver.lifetime = 3
        return resolver.resolve("myip.opendns.com", "A")[0].to_text()
    except (dns.exception.DNSException, IndexError):
        pass
    try:
        rsp = requests.get("https://api.ipify.org", timeout=REQUEST_TIMEOUT)
        rsp.raise_for_status()
        return rsp.text.strip()
    except requests.RequestException:
        return None


def _vcard_name(entity: dict) -> Optional[str]:
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == "fn":
            return item[3]
    return None


def rdap_lookup(target: str) -> pd.DataFrame:
    """WHOIS-style registration data for a domain or IP via RDAP."""
    if config.is_offline():
        return pd.DataFrame([{"Field": "Offline mode", "Value": "WHOIS / RDAP needs a third-party service."}])
    try:
        ipaddress.ip_address(target)
        candidates = [("ip", target)]
    except ValueError:
        labels = target.strip(".").split(".")
        # www.example.com -> try www.example.com, then example.com
        candidates = [("domain", ".".join(labels[i:])) for i in range(max(len(labels) - 1, 1))]

    last_error = "No RDAP data found"
    for kind, name in candidates:
        try:
            rsp = requests.get(
                f"https://rdap.org/{kind}/{name}", timeout=10, allow_redirects=True,
                headers={"Accept": "application/rdap+json", "User-Agent": USER_AGENT},
            )
            if rsp.status_code == 404:
                last_error = f"{name}: not found"
                continue
            rsp.raise_for_status()
            return _rdap_to_df(rsp.json())
        except (requests.RequestException, ValueError) as e:
            last_error = str(e)
    return pd.DataFrame([{"Field": "Error", "Value": last_error}])


def _rdap_to_df(d: dict) -> pd.DataFrame:
    rows = []

    def add(field, value):
        if value:
            rows.append({"Field": field, "Value": value})

    add("Name", d.get("ldhName") or d.get("name"))
    add("Handle", d.get("handle"))
    add("Status", "; ".join(d.get("status", [])))
    for ev in d.get("events", []):
        add(ev.get("eventAction", "event").title(), ev.get("eventDate"))
    add("Name servers", "; ".join(n.get("ldhName", "") for n in d.get("nameservers", [])))
    for ent in d.get("entities", []):
        if "registrar" in ent.get("roles", []):
            add("Registrar", _vcard_name(ent))
    add("Country", d.get("country"))
    if d.get("startAddress"):
        add("Range", f"{d['startAddress']} - {d.get('endAddress', '')}")
    return pd.DataFrame(rows)
