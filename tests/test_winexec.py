"""Windows-host diagnostics from WSL: the mapping from PowerShell JSON / ping.exe text to our tables."""
import pytest

from netts import config, proc, winexec


def fake_ps(monkeypatch, data):
    """Make every PowerShell call return `data` (a list of dicts) and remember the script that was sent."""
    sent = []
    monkeypatch.setattr(winexec.winhost, "powershell_json", lambda script, timeout=40: sent.append(script) or data)
    return sent


def test_script_is_one_line_with_tokens_filled():
    s = winexec._script("a = __X__;\n  b = '__Y__'\n", X=1, Y="h")
    assert "\n" not in s and s == "a = 1; b = 'h'"


def test_tcp_and_port_scan_mapping(monkeypatch):
    sent = fake_ps(monkeypatch, [{"Addr": "93.184.216.34", "Ok": True, "Ms": 12.5, "Err": ""}])
    row = winexec.tcp_test("example.com", 443).iloc[0]
    assert row["TcpTestSucceeded"] and row["RemoteAddress"] == "93.184.216.34" and row["LatencyMs"] == 12.5
    assert "ConnectAsync('example.com', 443)" in sent[0]
    fake_ps(monkeypatch, [{"Addr": None, "Ok": False, "Ms": None, "Err": "actively refused"}])
    assert winexec.tcp_test("example.com", 1).iloc[0]["Error"] == "actively refused"
    fake_ps(monkeypatch, None)  # PowerShell failed entirely
    assert "no result" in winexec.tcp_test("example.com", 1).iloc[0]["Error"]
    fake_ps(monkeypatch, [{"Port": 443, "State": "open", "Ms": 20}, {"Port": 22, "State": "closed", "Ms": None}])
    df = winexec.port_scan("example.com", [443, 22])
    assert list(df["State"]) == ["open", "closed"] and df.loc[0, "Service"].startswith("HTTP")


def test_tls_and_http_mapping(monkeypatch):
    fake_ps(monkeypatch, [{"Valid": True, "Subject": "example.com", "Issuer": "CA", "Expires": "2027-01-01",
                           "Days": 30, "Protocol": "Tls13", "Cipher": "Aes256", "Err": ""}])
    t = winexec.tls_check("example.com").iloc[0]
    assert t["Valid"] and t["DaysLeft"] == 30 and t["Protocol"] == "Tls13"
    fake_ps(monkeypatch, [{"Status": 200, "Final": "https://example.com/", "Ms": 80.1, "Server": "nginx", "Err": ""}])
    h = winexec.http_check("example.com").iloc[0]
    assert h["Status"] == 200 and h["URL"] == "https://example.com" and h["TimeMs"] == 80.1
    for bad in ("ftp://example.com", "https://exa mple.com", "https://example.com/'; calc"):
        with pytest.raises(ValueError):
            winexec.http_check(bad)


def test_lookup_dns_records_and_compare(monkeypatch):
    fake_ps(monkeypatch, [{"Ip": "93.184.216.34", "Type": "A"}, {"Ip": "2606:2800::1", "Type": "AAAA"}])
    r = winexec.lookup_fqdn_ip(["example.com"]).iloc[0]
    assert r["IPv4"] == "93.184.216.34" and r["IPv6"] == "2606:2800::1"
    fake_ps(monkeypatch, [{"Err": "DNS name does not exist"}])
    assert winexec.lookup_fqdn_ip(["nope.example"]).iloc[0]["Error"] == "DNS name does not exist"
    fake_ps(monkeypatch, [])
    assert winexec.lookup_fqdn_ip(["10.1.2.3"]).iloc[0]["IPv4"] == "10.1.2.3"   # an IP literal needs no DNS

    fake_ps(monkeypatch, [{"Name": "example.com", "Type": "NS", "Recs": ["ns1.example.com"], "Err": ""},
                          {"Name": "example.com", "Type": "MX", "Recs": [], "Err": "no such record"},
                          {"Name": "_dmarc.example.com", "Type": "TXT", "Recs": ["v=DMARC1; p=none"], "Err": ""}])
    df = winexec.dns_lookup("example.com")
    by = dict(zip(df["Record Type"], df["Records"]))
    assert by["NS"] == "ns1.example.com" and by["MX"] == "Error: no such record"
    assert by["TXT (_dmarc)"] == "v=DMARC1; p=none" and "TXT (_spf)" not in by

    sent = fake_ps(monkeypatch, [{"Server": "", "Ok": True, "Ans": "1.2.3.4", "Ms": 5.0},
                                 {"Server": "1.1.1.1", "Ok": False, "Ans": "Timeout", "Ms": 3000.0}])
    df = winexec.dns_compare("example.com")
    assert list(df["Status"]) == ["OK", "FAIL"] and "$null,'1.1.1.1','8.8.8.8','9.9.9.9'" in sent[0]
    config.set_offline(True)
    try:
        sent = fake_ps(monkeypatch, [{"Server": "", "Ok": True, "Ans": "1.2.3.4", "Ms": 5.0}])
        assert list(winexec.dns_compare("example.com")["Resolver"]) == ["System default"]
        assert "'1.1.1.1'" not in sent[0]            # public resolvers are never contacted in offline mode
    finally:
        config.set_offline(False)


def test_speed_and_checks(monkeypatch):
    fake_ps(monkeypatch, [{"Down": 200e6, "Up": 50e6, "Ping": 14.2, "Err": ""}])
    r = winexec.speed_test()
    assert r["download_bps"] == 200e6 and r["ping_ms"] == 14.2 and "PowerShell" in r["method"]
    fake_ps(monkeypatch, [{"Down": None, "Up": None, "Ping": None, "Err": "The remote name could not be resolved"}])
    assert winexec.speed_test() is None
    fake_ps(monkeypatch, [{"Off": 0.12, "Delay": 0.03, "Err": ""}])
    assert winexec.clock_check().iloc[0]["Result"] == "OK"
    fake_ps(monkeypatch, [{"Off": 42.0, "Delay": 0.03, "Err": ""}])
    assert winexec.clock_check().iloc[0]["Result"] == "problem"
    fake_ps(monkeypatch, [{"Code": 302, "Loc": "http://login/", "Err": ""}])
    assert winexec.captive_portal().iloc[0]["Result"] == "likely"
    fake_ps(monkeypatch, [{"Global": True, "Reach": "reachable", "Dns": "AAAA records resolve"}])
    assert winexec.ipv6_check().iloc[0]["Verdict"] == "IPv6 works."
    config.set_offline(True)
    try:
        for fn in (winexec.speed_test, winexec.clock_check, winexec.captive_portal, winexec.ipv6_check):
            fake_ps(monkeypatch, pytest.fail)
            out = fn()
            assert out is None or out.iloc[0]["Result"] == "skipped"
    finally:
        config.set_offline(False)


def test_clock_skew_between_windows_and_wsl(monkeypatch):
    import time
    now = time.time()
    monkeypatch.setattr(winexec.winhost, "powershell_json", lambda s, t=40: [{"Ms": int((time.time() - 0.1) * 1000)}])
    assert winexec.clock_skew_vs_wsl().iloc[0]["Result"] == "OK"
    monkeypatch.setattr(winexec.winhost, "powershell_json", lambda s, t=40: [{"Ms": int((now - 120) * 1000)}])
    out = winexec.clock_skew_vs_wsl().iloc[0]
    assert out["Result"] == "problem" and "WSL's clock drifted" in out["Detail"]
    monkeypatch.setattr(winexec.winhost, "powershell_json", lambda s, t=40: None)
    assert winexec.clock_skew_vs_wsl().iloc[0]["Result"] == "unavailable"


def test_ping_tracert_and_mtu_use_the_windows_programs(monkeypatch):
    calls = []

    def fake_run(cmd, timeout=30, cancellable=True):
        calls.append(cmd)
        if cmd[0].startswith("tracert"):
            return proc.Result("  1    <1 ms    <1 ms    <1 ms  192.168.1.1\n  2    10 ms    12 ms    11 ms  10.0.0.1\n", "", 0)
        if "-f" in cmd and int(cmd[cmd.index("-l") + 1]) > 1400:
            return proc.Result("Packet needs to be fragmented but DF set.", "", 0)
        return proc.Result("Pinging example.com [93.184.216.34] with 32 bytes of data:\nReply from 93.184.216.34: bytes=32 time=12ms TTL=117", "", 0)

    monkeypatch.setattr(winexec.proc, "run", fake_run)
    monkeypatch.setattr(winexec.netinfo.proc, "run", fake_run)
    df = winexec.ping("example.com", 2)
    assert list(df["RTT (ms)"]) == [12.0, 12.0] and df.loc[0, "IP"] == "93.184.216.34"
    assert calls[0][:3] == [winexec.win_exe("ping"), "-n", "1"]
    tr = winexec.traceroute("example.com")
    assert list(tr["IP"]) == ["192.168.1.1", "10.0.0.1"]
    assert winexec.path_mtu("example.com").iloc[0]["Path MTU"] == 1428
    assert winexec.path_mtu("2606:4700:4700::1111").iloc[0]["Verdict"] == "Not supported for IPv6 on this OS."
    assert winexec.ping_quality("example.com", 3).iloc[0]["Received"] == 3


def test_ipv4_mapped_addresses_are_unwrapped(monkeypatch):
    assert winexec._unmap("::ffff:127.0.0.1") == "127.0.0.1"
    assert winexec._unmap("::FFFF:10.1.2.3") == "10.1.2.3"
    assert winexec._unmap("2606:4700::1111") == "2606:4700::1111" and winexec._unmap(None) is None
    fake_ps(monkeypatch, [{"Addr": "::ffff:93.184.216.34", "Ok": True, "Ms": 5.0, "Err": ""}])
    assert winexec.tcp_test("example.com", 443).iloc[0]["RemoteAddress"] == "93.184.216.34"


def test_port_scan_waits_long_enough_for_windows_to_report_refused_ports(monkeypatch):
    sent = fake_ps(monkeypatch, [{"Port": 1, "State": "closed", "Ms": None}])
    winexec.port_scan("example.com", [1])
    assert "-lt 3500" in sent[0] and "__WAIT__" not in sent[0]
