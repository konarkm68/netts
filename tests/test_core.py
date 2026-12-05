import datetime
import json
import struct
import threading
import time

import pandas as pd
import pytest

from netts import checks, cli, config, diagnostics, envs, intel, proc, report, runner, storage, winhost


# ---- safety ----------------------------------------------------------
@pytest.mark.parametrize("bad", ["-f", "--help", "-c1", "", "a b", "example.com; rm -rf /", "$(id)", "x" * 300])
def test_validate_host_rejects(bad):
    with pytest.raises(ValueError):
        diagnostics.validate_host(bad)


@pytest.mark.parametrize("good", ["example.com", "8.8.8.8", "2606:4700:4700::1111", "::1", "my-host_1.local"])
def test_validate_host_accepts(good):
    assert diagnostics.validate_host(good) == good


def test_ping_command_ipv6():
    assert diagnostics.ping_command("example.com", "-c", "1")[-1] == "example.com"
    assert "-6" in diagnostics.ping_command("::1", "-c", "1") or diagnostics.ping_command("::1")[0] == "ping6"


def test_normalize_host():
    assert runner.normalize_host("https://example.com/a/b") == "example.com"
    with pytest.raises(ValueError):
        runner.normalize_host("-oProxyCommand=x")


# ---- storage ---------------------------------------------------------
def test_csv_columns_can_change():
    storage.append_csv(pd.DataFrame([{"a": 1, "b": 2}]), "t.csv")
    storage.append_csv(pd.DataFrame([{"a": 3, "b": 4}]), "t.csv")           # same columns: plain append
    storage.append_csv(pd.DataFrame([{"Error": "boom"}]), "t.csv")          # new columns: union rewrite
    df = pd.read_csv(config.LOG_DIR / "t.csv")
    assert len(df) == 3 and {"a", "b", "Error", "datetimestamp"} <= set(df.columns)
    assert df["Error"].iloc[-1] == "boom" and df["a"].iloc[0] == 1


def test_csv_corrupt_file_is_kept_aside():
    config.LOG_DIR.mkdir(parents=True, exist_ok=True)
    (config.LOG_DIR / "bad.csv").write_text('a,b\n"unterminated\n1,2,3,4\n')
    storage.append_csv(pd.DataFrame([{"x": 1}]), "bad.csv")
    assert list(pd.read_csv(config.LOG_DIR / "bad.csv").columns)[-1] == "x"


# ---- processes / cancellation ---------------------------------------
def test_proc_timeout_and_cancel():
    import sys
    sleeper = [sys.executable, "-c", "import time; time.sleep(30)"]
    start = time.monotonic()
    assert proc.run(sleeper, timeout=0.5).returncode is None
    assert time.monotonic() - start < 5
    proc.CANCEL.clear()
    threading.Timer(0.5, proc.CANCEL.set).start()
    start = time.monotonic()
    assert proc.run(sleeper, timeout=30).returncode is None
    assert time.monotonic() - start < 5
    proc.CANCEL.clear()
    with pytest.raises(FileNotFoundError):
        proc.run(["definitely-not-a-real-program"])


def test_iter_tests_streams_and_cancels():
    calls = []

    def boom(h, p):
        raise RuntimeError("boom")

    env = envs.Env(key="local", label="Test", tests={
        "ping": lambda h, p: calls.append("ping") or pd.DataFrame([{"x": 1}]), "tcp": boom},
        system_info=None, quick_diagnosis=None, dns_lookup=None, dns_compare=None, speed_test=None, ping_once=None)
    proc.CANCEL.clear()
    it = runner.iter_tests("example.com", 443, ["ping", "tcp", "ping"], envs=[env])
    title, df = next(it)
    assert title == "Ping" and calls == ["ping"]
    title, df = next(it)                       # a failing test is reported, not raised
    assert title == "TCP port test" and "RuntimeError" in df.loc[0, "Error"]
    proc.CANCEL.set()
    assert list(it) == []                      # cancel stops before the next test
    proc.CANCEL.clear()
    saved = pd.read_csv(config.LOG_DIR / "ping.csv")
    assert saved.loc[0, "environment"] == "Test" and saved.loc[0, "target"] == "example.com"


# ---- intel -----------------------------------------------------------
def test_asn_lookup_pauses_when_offline(monkeypatch):
    import dns.resolver
    calls = []

    def fail(*a, **k):
        calls.append(1)
        raise dns.resolver.NoNameservers()

    monkeypatch.setattr(intel.dns.resolver, "resolve", fail)
    monkeypatch.setattr(intel, "_failures", 0)
    monkeypatch.setattr(intel, "_offline_until", 0.0)
    for _ in range(10):
        intel._txt("x.example")
    assert len(calls) == 3                     # breaker opened after 3 failures


# ---- Windows JSON mapping -------------------------------------------
def test_winhost_mapping(monkeypatch):
    data = [{"Name": "Ethernet", "Description": "Intel", "MAC": "AA-BB", "IPv4": "10.0.0.5", "IPv6": "",
             "Gateway": "10.0.0.1", "DNS": "1.1.1.1; 8.8.8.8"}]
    monkeypatch.setattr(winhost, "powershell_json", lambda *a, **k: data)
    df = winhost.adapters()
    assert df.loc[0, "Default Gateway"] == "10.0.0.1" and df.loc[0, "DNS Servers"] == "1.1.1.1; 8.8.8.8"
    assert diagnostics.default_gateway(df) == "10.0.0.1"
    monkeypatch.setattr(winhost, "powershell_json", lambda *a, **k: [
        {"Name": "Wi-Fi", "Description": "AX201", "Status": "Up", "LinkSpeed": "866.7 Mbps",
         "Media": "Native 802.11", "MAC": "A", "MTU": 1500}])
    assert winhost.links().loc[0, "Type"] == "Wi-Fi"
    monkeypatch.setattr(winhost, "powershell_json", lambda *a, **k: [
        {"Destination": "0.0.0.0/0", "Gateway": "10.0.0.1", "Interface": "Ethernet", "Metric": 25},
        {"Destination": "::/0", "Gateway": "fe80::1", "Interface": "Ethernet", "Metric": 25}])
    assert list(winhost.routes()["Family"]) == ["IPv4", "IPv6"]
    monkeypatch.setattr(winhost, "powershell_json", lambda *a, **k: None)
    assert winhost.adapters().empty


# ---- checks ----------------------------------------------------------
def test_ntp_parsing(monkeypatch):
    class FakeSocket:
        def __init__(self, *a): pass
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def settimeout(self, t): pass
        def sendto(self, data, addr): assert len(data) == 48 and data[0] == 0x1b
        def recvfrom(self, n):
            now = time.time() + 2.0  # server clock is 2 s ahead
            secs = int(now) + checks.NTP_EPOCH_OFFSET
            frac = int((now % 1) * 2**32)
            return b"\0" * 40 + struct.pack("!II", secs, frac), ("x", 123)

    monkeypatch.setattr(checks.socket, "socket", FakeSocket)
    offset, delay = checks.ntp_offset()
    assert 1.9 < offset < 2.1 and delay < 1
    assert checks.clock_check().loc[0, "Result"] == "OK"


def test_captive_portal(monkeypatch):
    class R:
        def __init__(self, code, loc=""): self.status_code, self.headers = code, {"Location": loc}
    monkeypatch.setattr(checks.requests, "get", lambda *a, **k: R(204))
    assert checks.captive_portal().loc[0, "Result"] == "none"
    monkeypatch.setattr(checks.requests, "get", lambda *a, **k: R(302, "http://login.example/"))
    assert checks.captive_portal().loc[0, "Result"] == "likely"


def test_lan_checks_have_all_sections(monkeypatch):
    monkeypatch.setattr(checks, "clock_check", lambda: pd.DataFrame())
    monkeypatch.setattr(checks, "captive_portal", lambda: pd.DataFrame())
    monkeypatch.setattr(checks, "ipv6_check", lambda: pd.DataFrame())
    out = checks.lan_checks()
    assert {"Clock (NTP)", "Captive portal", "Proxy", "VPN / tunnel interfaces", "IPv6", "DHCP lease"} <= set(out)


# ---- report ----------------------------------------------------------
def test_report_html_is_escaped_and_saved():
    store = report.ReportStore()
    assert store.empty
    store.add("Host tests", "Ping <b>", pd.DataFrame([{"Host": "<script>alert(1)</script>", "RTT": 1.5}]))
    store.add("Diagnose", "Conclusion", "All checks passed & fine")
    html = report.build_html(store, {"NetTS version": "x"})
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html
    assert "Ping &lt;b&gt;" in html and "All checks passed &amp; fine" in html
    path = report.save(store)
    assert path.exists() and path.parent == config.LOG_DIR and "NetTS network report" in path.read_text(encoding="utf-8")


# ---- CLI / packaging -------------------------------------------------
def test_cli_version_and_data_files(capsys):
    with pytest.raises(SystemExit) as e:
        cli.cli(["--version"])
    assert e.value.code == 0 and "NetTS" in capsys.readouterr().out
    assert config.COMMON_TCP_PORTS[443].startswith("HTTP")
    assert cli._is_loopback("127.0.0.1") and cli._is_loopback("localhost") and not cli._is_loopback("0.0.0.0")


def test_summarize_and_gateway_edge_cases():
    assert diagnostics.summarize({"adapter": True, "internet": False, "gateway": True}).startswith("Gateway reachable")
    assert diagnostics.default_gateway(pd.DataFrame()) is None
    assert json.dumps(diagnostics.summarize({})) == '"All checks passed."'
    assert datetime.datetime.now()


def test_open_browser_uses_windows_browser_on_wsl(monkeypatch):
    calls = []
    monkeypatch.setattr(cli, "IS_WSL", True)
    monkeypatch.setattr(cli.shutil, "which", lambda name: name if name == "explorer.exe" else None)
    monkeypatch.setattr(cli.subprocess, "run", lambda cmd, **k: calls.append(cmd))
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: calls.append(["webbrowser", url]) or True)
    assert cli.open_browser("http://localhost:8550") is True
    assert calls == [["explorer.exe", "http://localhost:8550"]]
    monkeypatch.setattr(cli, "IS_WSL", False)
    assert cli.open_browser("http://localhost:8550") is True and calls[-1][0] == "webbrowser"


def test_default_host_and_wsl_probe(monkeypatch, capsys):
    monkeypatch.setattr(cli, "IS_WSL", False)
    assert cli.default_host() == "127.0.0.1"
    monkeypatch.setattr(cli, "IS_WSL", True)
    monkeypatch.setattr(cli, "wsl_networking_mode", lambda: "nat")
    assert cli.default_host() == "0.0.0.0"
    monkeypatch.setattr(cli, "wsl_networking_mode", lambda: "mirrored")
    assert cli.default_host() == "127.0.0.1"
    # probe: silent when Windows can reach the port, helpful when it cannot
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)
    monkeypatch.setattr(cli.shutil, "which", lambda n: "powershell.exe")
    answers = {"powershell.exe": "REACHABLE", "hostname": "172.20.1.2 "}
    monkeypatch.setattr(cli.proc, "run_text", lambda cmd, *a: answers[cmd[0]])
    cli.wsl_probe(8550)
    assert capsys.readouterr().out == ""
    answers["powershell.exe"] = "BLOCKED"
    cli.wsl_probe(8550)
    out = capsys.readouterr().out
    assert "wsl --shutdown" in out and "172.20.1.2:8550" in out


def test_doctor_reports_ok_on_a_normal_machine(monkeypatch, capsys):
    monkeypatch.setattr(cli, "IS_WSL", False)
    assert cli.doctor("127.0.0.1", 0, full=False) == 0
    out = capsys.readouterr().out
    assert "importing the UI" in out and "reaches its own test server" in out and "RESULT" in out


def test_wait_until_listening():
    import socket
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    assert 0 <= cli.wait_until_listening(srv.getsockname()[1], timeout=3) < 3
    port = srv.getsockname()[1]
    srv.close()
    assert cli.wait_until_listening(port, timeout=0.6) == -1.0


@pytest.mark.skipif(bool(__import__("os").getenv("CI")), reason="starts the real web server; slow on CI")
def test_doctor_full_starts_the_real_app(capsys):
    assert cli.doctor("127.0.0.1", 0, full=True) == 0
    out = capsys.readouterr().out
    assert "the NetTS web server started" in out and "loads the web client" in out


def test_doctor_shows_server_output_when_a_request_fails(monkeypatch, capsys):
    monkeypatch.setattr(cli, "IS_WSL", False)
    monkeypatch.setattr(cli, "_largest_web_asset", lambda: ("/definitely-not-there.js", 1.0))
    assert cli._check_real_app("127.0.0.1") is False
    out = capsys.readouterr().out
    assert "cannot load the web client" in out and "what the NetTS server printed" in out


def test_web_server_answers_http_even_with_a_display(tmp_path):
    """Regression: with DISPLAY set (WSLg, desktops) Flet used to start its non-HTTP socket server."""
    import os
    import socket
    import subprocess
    import sys
    import urllib.request

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "DISPLAY": ":0", "NETTS_LOG_DIR": str(tmp_path)}
    env.pop("FLET_FORCE_WEB_SERVER", None)
    child = subprocess.Popen([sys.executable, "-m", "netts", "--web", "--no-browser", "--port", str(port)],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert cli.wait_until_listening(port, 60) >= 0
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        assert opener.open(f"http://127.0.0.1:{port}/", timeout=10).status == 200
    finally:
        child.terminate()
        child.wait(10)


def test_doctor_checks_the_windows_host_under_wsl(monkeypatch, capsys):
    import pandas as pd

    from netts import winexec
    monkeypatch.setattr(cli.shutil, "which", lambda n: f"/mnt/c/Windows/System32/{n}")
    monkeypatch.setattr(winhost, "powershell_json", lambda s, t=40: [{"V": "5.1.19041.4648"}])
    monkeypatch.setattr(winhost, "adapters", lambda: pd.DataFrame([{"Adapter": "Ethernet", "Default Gateway": "192.168.1.1"}]))
    monkeypatch.setattr(winexec, "ping_once", lambda h, t=2, c=True: 1.0)
    monkeypatch.setattr(winexec, "clock_skew_vs_wsl", lambda: pd.DataFrame([{"Detail": "Windows is -0.1 s from WSL."}]))
    assert cli._check_windows_interop() is True
    out = capsys.readouterr().out
    assert "Windows PowerShell 5.1" in out and "1 adapter(s), gateway 192.168.1.1" in out and "FAILED" not in out
    monkeypatch.setattr(cli.shutil, "which", lambda n: None)
    assert cli._check_windows_interop() is False
    assert "FAILED  powershell.exe: not found in PATH" in capsys.readouterr().out
