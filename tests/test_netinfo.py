import pandas as pd

from netts import netinfo, parsers

IW_LINK = """Connected to aa:bb:cc:dd:ee:ff (on wlan0)
\tSSID: HomeNet
\tfreq: 5180
\tsignal: -52 dBm
\trx bitrate: 866.7 MBit/s VHT-MCS 9
\ttx bitrate: 780.0 MBit/s VHT-MCS 8
"""
NMCLI = ("*:HomeNet:AA\\:BB\\:CC\\:DD\\:EE\\:FF:36:5180 MHz:540 Mbit/s:78:WPA2\n"
         " :Cafe:11\\:22\\:33\\:44\\:55\\:66:6:2437 MHz:130 Mbit/s:40:WPA2\n")
WLAN_IF = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201
    Physical address       : aa:bb:cc:dd:ee:ff
    State                  : connected
    SSID                   : HomeNet
    BSSID                  : 11:22:33:44:55:66
    Channel                : 36
    Signal                 : 82%
"""
WLAN_NETS = """
SSID 1 : HomeNet
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 82%
         Radio type         : 802.11ac
         Band               : 5 GHz
         Channel            : 36
SSID 2 : Cafe
    Authentication          : Open
    BSSID 1                 : 77:88:99:aa:bb:cc
         Signal             : 40%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 6
"""


def test_wifi_parsers():
    iw = parsers.parse_iw_link(IW_LINK)
    assert iw["SSID"] == "HomeNet" and iw["Signal (dBm)"] == "-52"
    assert parsers.parse_iw_link("Not connected.") == {"Connected": False}
    nm = parsers.parse_nmcli_wifi(NMCLI)
    assert list(nm["BSSID"]) == ["AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"]
    assert nm.loc[0, "In use"] == "yes" and nm.loc[1, "Security"] == "WPA2"
    ifaces = parsers.parse_netsh_wlan_interfaces(WLAN_IF)
    assert ifaces[0]["SSID"] == "HomeNet" and ifaces[0]["Physical address"] == "aa:bb:cc:dd:ee:ff"
    nets = parsers.parse_netsh_wlan_networks(WLAN_NETS)
    assert list(nets["Channel"]) == ["36", "6"] and nets.loc[1, "Security"] == "Open"


def test_link_findings():
    df = pd.DataFrame([
        {"Adapter": "Ethernet", "Type": "Ethernet", "Status": "Up", "Link speed": "100 Mbps", "RX errors": 5},
        {"Adapter": "Cable2", "Type": "Ethernet", "Status": "Disconnected", "Link speed": "0 bps"}])
    text = netinfo.link_findings(df, lambda r: netinfo._speed_mbps(r["Link speed"]),
                                 lambda r: r["Status"] == "Up", "Adapter")
    assert "100 Mbps" in text and "RX errors" in text and "no link" in text
    assert netinfo._speed_mbps("1 Gbps") == 1000 and netinfo._speed_mbps("866.7 Mbps") == 866.7
    assert netinfo.link_findings(pd.DataFrame(), None, None, "x") == "No problems found."


def test_wifi_findings():
    nearby = parsers.parse_netsh_wlan_networks(WLAN_NETS)
    assert "weak" in netinfo.wifi_findings([{"name": "HomeNet", "signal_pct": 30, "channel": "36"}], nearby)
    assert netinfo.wifi_findings([{"name": "HomeNet", "signal_pct": 90, "channel": "36"}], nearby) \
        == "No problems found."


def test_ping_quality(monkeypatch):
    replies = iter([10.0, 12.0, None, 11.0, 10.0])
    monkeypatch.setattr(netinfo, "require_tool", lambda *a: True)
    monkeypatch.setattr(netinfo, "ping_once", lambda *a, **k: next(replies))
    monkeypatch.setattr(netinfo.time, "sleep", lambda s: None)
    row = netinfo.ping_quality("example.com", count=5).iloc[0]
    assert row["Sent"] == 5 and row["Received"] == 4 and row["Loss (%)"] == 20.0
    assert row["Min (ms)"] == 10.0 and row["Max (ms)"] == 12.0 and row["Verdict"].startswith("Bad")


def test_path_mtu_search(monkeypatch):
    limit = 1400  # largest payload that passes
    monkeypatch.setattr(netinfo, "require_tool", lambda *a: True)
    monkeypatch.setattr(netinfo, "_df_ping", lambda host, size, timeout=2: size <= limit)
    row = netinfo.path_mtu("example.com").iloc[0]
    assert row["Path MTU"] == limit + 28 and "Reduced" in row["Verdict"]
    monkeypatch.setattr(netinfo, "_df_ping", lambda host, size, timeout=2: size <= 1472)
    assert netinfo.path_mtu("example.com").iloc[0]["Path MTU"] == 1500
    monkeypatch.setattr(netinfo, "_df_ping", lambda host, size, timeout=2: False)
    assert "Could not determine" in netinfo.path_mtu("example.com").iloc[0]["Verdict"]
    monkeypatch.setattr(netinfo, "_df_ping", lambda host, size, timeout=2: size <= 1400)
    assert netinfo.path_mtu("2606:4700:4700::1111").iloc[0]["Path MTU"] == 1400 + 48


def test_local_links_and_listening_run():
    df = netinfo.local_links()
    assert {"Interface", "Type", "State", "Speed (Mbps)", "RX errors"} <= set(df.columns)
    netinfo.local_listening()  # must not raise even without privileges
