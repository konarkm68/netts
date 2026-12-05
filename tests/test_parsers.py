import datetime

import pandas as pd
import pytest

from netts import diagnostics, intel, parsers

T0 = datetime.datetime(2026, 1, 1)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """Never touch the network in unit tests."""
    monkeypatch.setattr(parsers, "ip_info",
                        lambda ip: {"asn": None, "isp": "x", "country": None, "prefix": None})


TRACERT = """
Tracing route to dns.google [8.8.8.8]
over a maximum of 30 hops:

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     *        *        *     Request timed out.
  3    10 ms    12 ms    11 ms  dns.google [8.8.8.8]

Trace complete.
"""

TRACEROUTE = """traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 60 byte packets
 1  172.20.0.1  0.412 ms  0.380 ms  0.371 ms
 2  * * *
 3  8.8.8.8  10.2 ms  10.5 ms  10.1 ms
"""

TRACEPATH = """ 1?: [LOCALHOST]                      pmtu 1500
 1:  172.20.0.1                                            0.412ms
 1:  172.20.0.1                                            0.380ms
 2:  no reply
 2:  no reply
 3:  8.8.8.8                                              10.200ms reached
     Resume: pmtu 1500 hops 3 back 3
"""

IPCONFIG = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : PC1
   IP Routing Enabled. . . . . . . . : No

Ethernet adapter Ethernet:

   Description . . . . . . . . . . . : Intel(R) Ethernet adapter I219
   IPv4 Address. . . . . . . . . . . : 192.168.1.5(Preferred)
   Default Gateway . . . . . . . . . : 192.168.1.1
                                       192.168.1.2
   DNS Servers . . . . . . . . . . . : 1.1.1.1
                                       8.8.8.8
"""


def test_tracert():
    df = parsers.parse_tracert(T0, TRACERT)
    assert list(df["Hop #"]) == ["1", "2", "3"]
    assert df.loc[0, "IP"] == "192.168.1.1" and df.loc[0, "RTT #1"] == "<1"
    assert df.loc[1, "Result"] == "Request timed out."
    assert df.loc[2, "FQDN"] == "dns.google" and df.loc[2, "IP"] == "8.8.8.8"


def test_traceroute_unix():
    df = parsers.parse_traceroute(T0, TRACEROUTE)
    assert list(df["Hop #"]) == ["1", "2", "3"]
    assert df.loc[1, "RTT #1"] == "*" and pd.isna(df.loc[1, "IP"])
    assert df.loc[2, "IP"] == "8.8.8.8"


def test_tracepath():
    df = parsers.parse_tracepath(T0, TRACEPATH, rdns=lambda ip: "host-" + ip)
    assert list(df["Hop #"]) == ["1", "2", "3"]
    assert df.loc[0, "RTT #2"] == "0.38" and df.loc[0, "FQDN"] == "host-172.20.0.1"
    assert df.loc[1, "Result"] == "Request timed out."


def test_ping():
    assert parsers.parse_ping("64 bytes from x: icmp_seq=1 ttl=117 time=10.4 ms") == 10.4
    assert parsers.parse_ping("Reply from 1.1.1.1: bytes=32 time<1ms TTL=57") == 1.0
    assert parsers.parse_ping("100% packet loss") is None


def test_ipconfig():
    host, adapters = parsers.parse_ipconfig(IPCONFIG)
    assert host["Host Name"] == "PC1"
    assert len(adapters) == 1
    a = adapters[0]
    assert a["IPv4 Address"] == "192.168.1.5"
    assert a["Default Gateway"] == "192.168.1.1; 192.168.1.2"
    assert a["DNS Servers"] == "1.1.1.1; 8.8.8.8"


def test_asn_lookup(monkeypatch):
    answers = {
        "8.8.8.8.origin.asn.cymru.com".replace("8.8.8.8", "8.8.8.8"): "15169 | 8.8.8.0/24 | US | arin | 2023-12-28",
        "AS15169.asn.cymru.com": "15169 | US | arin | 2000-03-30 | GOOGLE, US",
    }
    monkeypatch.setattr(intel, "_txt", lambda name: answers.get(name))
    intel.ip_info.cache_clear()
    assert intel.ip_info("8.8.8.8") == {"asn": "AS15169", "isp": "GOOGLE, US",
                                        "country": "US", "prefix": "8.8.8.0/24"}
    assert intel.ip_info("192.168.1.1")["isp"] == "Private network"


def test_rdap_parse():
    df = intel._rdap_to_df({
        "ldhName": "EXAMPLE.COM", "status": ["active"],
        "events": [{"eventAction": "registration", "eventDate": "1995-08-14"}],
        "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "RESERVED"]]]}],
    })
    values = dict(zip(df["Field"], df["Value"]))
    assert values["Registration"] == "1995-08-14" and values["Registrar"] == "RESERVED"


def test_validate_host_and_gateway():
    import pandas as pd
    assert diagnostics.validate_host(" example.com ") == "example.com"
    with pytest.raises(ValueError):
        diagnostics.validate_host("example.com; rm -rf /")
    ad = pd.DataFrame([{"Default Gateway": "fe80::1; 192.168.1.1"}])
    assert diagnostics.default_gateway(ad) == "192.168.1.1"


def test_summarize():
    assert "gateway" in diagnostics.summarize({"adapter": True, "gateway": False, "internet": False})
    assert "DNS" in diagnostics.summarize({"internet": True, "dns": False})
    assert diagnostics.summarize({"adapter": True, "internet": True, "dns": True, "http": True}) \
        == "All checks passed."


def test_locale_tolerant_ping_and_tracert():
    assert parsers.parse_ping("Antwort von 1.1.1.1: Bytes=32 Zeit=12ms TTL=57") == 12.0
    assert parsers.parse_ping("Réponse de 1.1.1.1 : octets=32 temps=10,4 ms TTL=57") == 10.4
    assert parsers.parse_ping("Antwort von 1.1.1.1: Bytes=32 Zeit<1ms TTL=57") == 1.0
    assert parsers.parse_ping("Zeitüberschreitung der Anforderung.") is None
    german = "  1    <1 ms    <1 ms    <1 ms  192.168.1.1\n  2     *        *        *     Zeitüberschreitung.\n"
    df = parsers.parse_tracert(T0, german)
    assert list(df["Hop #"]) == ["1", "2"] and df.loc[0, "IP"] == "192.168.1.1"
    russian = "  1    1 мс    2 мс    1 мс  10.0.0.1\n"
    assert parsers.parse_tracert(T0, russian).loc[0, "IP"] == "10.0.0.1"
