"""Offline mode must make zero third-party calls; Flet version guard; GUI smoke test."""
import types

import pandas as pd
import pytest

from netts import checks, compat, config, diagnostics, intel, netinfo


@pytest.fixture
def offline(monkeypatch):
    """Offline mode on, and any attempt to touch the network fails the test."""
    def boom(*a, **k):
        raise AssertionError("network access attempted in offline mode")

    config.set_offline(True)
    for mod, name in ((intel.requests, "get"), (checks.requests, "get"), (diagnostics.requests, "get"),
                      (diagnostics.requests, "post"), (intel.dns.resolver, "resolve"),
                      (checks.socket, "create_connection"), (netinfo.socket, "create_connection"),
                      (diagnostics.speedtest, "Speedtest")):
        monkeypatch.setattr(mod, name, boom)
    yield
    config.set_offline(False)


def test_offline_services_make_no_calls(offline):
    assert intel.public_ip() is None
    assert intel.ip_info("8.8.8.8")["asn"] is None            # public IP: no Cymru lookup
    assert intel.ip_info("192.168.1.1")["isp"] == "Private network"
    assert "Offline mode" in intel.rdap_lookup("example.com").loc[0, "Field"]
    assert diagnostics.speed_test() is None
    assert netinfo.outbound_ports().loc[0, "Outbound"].startswith("skipped")
    for fn in (checks.clock_check, checks.captive_portal, checks.ipv6_check):
        assert fn().loc[0, "Result"] == "skipped"


def test_offline_diagnosis_and_dns_compare(offline, monkeypatch):
    monkeypatch.setattr(diagnostics, "system_info", lambda: ({}, pd.DataFrame()))
    monkeypatch.setattr(diagnostics, "ping", lambda *a, **k: pd.DataFrame())
    df = diagnostics.quick_diagnosis()
    assert list(df["Result"][2:5]) == ["SKIP", "SKIP", "SKIP"]
    assert "Offline mode" in df.iloc[-1]["Detail"]
    # only the system resolver is used; the public ones are skipped (and would trip the fixture)
    monkeypatch.setattr(diagnostics.dns.resolver, "Resolver", lambda configure=True: types.SimpleNamespace(
        resolve=lambda *a, **k: [types.SimpleNamespace(to_text=lambda: "93.184.216.34")], lifetime=0, nameservers=[]))
    assert list(diagnostics.dns_compare("example.com")["Resolver"]) == ["System default"]


def test_offline_flag_from_environment(monkeypatch):
    import importlib
    monkeypatch.setenv("NETTS_OFFLINE", "1")
    importlib.reload(config)
    try:
        assert config.is_offline()
    finally:
        monkeypatch.delenv("NETTS_OFFLINE")
        importlib.reload(config)
    assert not config.is_offline()


def test_flet_version_guard(monkeypatch):
    monkeypatch.setattr(compat, "flet_version", lambda: "1.1.9")
    assert compat.flet_warning() is None
    monkeypatch.setattr(compat, "flet_version", lambda: "1.3.0")
    assert "tested with Flet 1.1" in compat.flet_warning()
    monkeypatch.setattr(compat, "flet_version", lambda: "not installed")
    assert compat.flet_warning()


def test_pyproject_pin_matches_tested_version():
    from pathlib import Path
    text = (Path(__file__).resolve().parent.parent / "pyproject.toml").read_text()
    major, minor = compat.TESTED_FLET
    assert f'"flet>={major}.{minor}' in text and f'<{major}.{minor + 1}"' in text


def test_gui_builds_with_installed_flet():
    """Constructs every control with the installed Flet, so API breakage shows up in CI."""
    from netts.gui import app
    added = []
    page = types.SimpleNamespace(window=types.SimpleNamespace(), width=1100, add=lambda *c: added.extend(c),
                                 update=lambda: None, show_dialog=lambda d: None, pop_dialog=lambda: None,
                                 run_task=lambda fn, *a: None)
    app.main(page)
    assert added and callable(page.on_resize)
