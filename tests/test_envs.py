"""Running tests in several environments (WSL + Windows host): planning, titles, logging, availability."""
import pandas as pd
import pytest

from netts import checks, config, envs, runner, winexec


def fake_env(key, label, calls):
    def mk(name):
        return lambda h, p=None: calls.append((label, name)) or pd.DataFrame([{"Host": h, "From": label}])
    return envs.Env(key=key, label=label, tests={k: mk(k) for k in ("ping", "tcp", "http")}, system_info=None,
                    quick_diagnosis=None, dns_lookup=None, dns_compare=None, speed_test=None, ping_once=None)


def test_plan_puts_the_same_test_side_by_side_and_runs_shared_tests_once():
    a, b = fake_env("local", "WSL (Ubuntu)", []), fake_env("windows", "Windows host", [])
    p = runner.plan(["ping", "whois", "tcp"], [a, b])
    assert [(e.key, k) for e, k in p] == [("local", "ping"), ("windows", "ping"), ("local", "whois"),
                                          ("local", "tcp"), ("windows", "tcp")]


def test_titles_and_csv_name_the_environment(monkeypatch):
    calls = []
    a, b = fake_env("local", "WSL (Ubuntu)", calls), fake_env("windows", "Windows host", calls)
    monkeypatch.setattr(runner.intel, "rdap_lookup", lambda h: pd.DataFrame([{"Field": "Name", "Value": h}]))
    out = list(runner.iter_tests("example.com", 443, ["ping", "whois"], envs=[a, b]))
    assert [t for t, _ in out] == ["WSL (Ubuntu): Ping", "Windows host: Ping", "WHOIS / RDAP"]
    assert calls == [("WSL (Ubuntu)", "ping"), ("Windows host", "ping")]
    saved = pd.read_csv(config.LOG_DIR / "ping.csv")
    assert list(saved["environment"]) == ["WSL (Ubuntu)", "Windows host"]
    assert "environment" not in pd.read_csv(config.LOG_DIR / "whois.csv")       # shared: not environment-specific
    single = list(runner.iter_tests("example.com", 443, ["ping"], envs=[a]))     # one environment: no prefix
    assert single[0][0] == "Ping"


def test_available_environments(monkeypatch):
    monkeypatch.setattr(envs.platform_info, "IS_WSL", False)
    assert [e.key for e in envs.available()] == ["local"] and envs.interop_problem() == ""
    monkeypatch.setattr(envs.platform_info, "IS_WSL", True)
    monkeypatch.setattr(envs.winexec, "available", lambda: True)
    got = envs.available()
    assert [e.key for e in got] == ["local", "windows"] and got[1].label == "Windows host"
    monkeypatch.setattr(envs.winexec, "available", lambda: False)
    assert [e.key for e in envs.available()] == ["local"]
    assert "powershell.exe was not found" in envs.interop_problem()
    monkeypatch.setattr(envs.platform_info, "INTEROP", False)
    assert "NETTS_INTEROP=0" in envs.interop_problem()


def test_both_environments_have_every_function_the_ui_calls():
    for env in (envs.local_env(), envs.windows_env()):
        assert set(env.tests) == {k for k, t in runner.TESTS.items() if not t.shared}
        for fn in (env.system_info, env.quick_diagnosis, env.dns_lookup, env.dns_compare, env.speed_test, env.ping_once):
            assert callable(fn)


def test_lan_checks_cover_both_environments_under_wsl(monkeypatch):
    one = pd.DataFrame([{"Check": "x", "Result": "OK", "Detail": ""}])
    for name in ("clock_check", "captive_portal", "ipv6_check"):
        monkeypatch.setattr(checks, name, lambda: one)
        monkeypatch.setattr(winexec, name, lambda: one)
    monkeypatch.setattr(winexec, "clock_skew_vs_wsl", lambda: one)
    monkeypatch.setattr(winexec, "available", lambda: True)
    monkeypatch.setattr(checks, "IS_WSL", True)
    monkeypatch.setattr(checks, "LINUX_LABEL", "WSL (Ubuntu)")
    monkeypatch.setattr(checks, "dhcp_info", lambda scope="auto": f"dhcp:{scope}")
    monkeypatch.setattr(checks, "proxy_info", lambda scope="auto": f"proxy:{scope}")
    monkeypatch.setattr(checks, "vpn_interfaces", lambda scope="auto": f"vpn:{scope}")
    out = checks.lan_checks_all()
    assert out["WSL (Ubuntu): Proxy"] == "proxy:local" and out["Windows host: Proxy"] == "proxy:windows"
    assert out["WSL (Ubuntu): DHCP lease"] == "dhcp:local" and out["Windows host: DHCP lease"] == "dhcp:windows"
    assert out["WSL (Ubuntu): VPN / tunnel interfaces"] == "vpn:local"
    assert "Windows vs WSL clock" in out and len([k for k in out if k.startswith("Windows host:")]) == 6


@pytest.mark.parametrize("fn", [winexec.tcp_test, winexec.tls_check])
def test_windows_scripts_never_receive_unvalidated_text(fn, monkeypatch):
    monkeypatch.setattr(winexec, "_ps", lambda *a, **k: pytest.fail("PowerShell was called"))
    for bad in ("x'; Remove-Item C:\\ -Recurse; '", "a b", '"quote"', "-f", "$(whoami)"):
        with pytest.raises(ValueError):
            fn(bad, 443)
