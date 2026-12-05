"""Environments: the places a diagnostic can run.

On a normal PC there is one (this machine). When NetTS runs inside WSL there are two: the WSL distro itself
and the Windows host, reached through WSL interop (see winexec.py). The UI runs a test in every selected
environment and shows the results side by side.
"""
from dataclasses import dataclass
from typing import Callable

from . import diagnostics, netinfo, platform_info, winexec


@dataclass(frozen=True)
class Env:
    key: str                  # "local" or "windows"
    label: str                # shown in titles and in the "Run on" selector
    tests: dict               # test key -> callable(host, port) -> DataFrame
    system_info: Callable     # () -> (host info dict, adapters DataFrame)
    quick_diagnosis: Callable  # () -> DataFrame
    dns_lookup: Callable      # (domain, sub_domain) -> DataFrame
    dns_compare: Callable     # (domain) -> DataFrame
    speed_test: Callable      # (on_phase) -> dict | None
    ping_once: Callable       # (host, timeout, cancellable) -> float | None


def local_env() -> Env:
    """This machine (WSL distro, Linux, or Windows). Functions are looked up at call time."""
    d, n = diagnostics, netinfo
    return Env(
        key="local", label=platform_info.LINUX_LABEL if not platform_info.IS_WINDOWS else "Windows",
        tests={
            "lookup": lambda h, p: d.lookup_fqdn_ip([h]), "ping": lambda h, p: d.ping(h),
            "traceroute": lambda h, p: d.traceroute(h), "quality": lambda h, p: n.ping_quality(h),
            "mtu": lambda h, p: n.path_mtu(h), "tcp": lambda h, p: d.tcp_test(h, p),
            "ports": lambda h, p: d.port_scan(h), "tls": lambda h, p: d.tls_check(h, p),
            "http": lambda h, p: d.http_check(h)},
        system_info=lambda: d.system_info(), quick_diagnosis=lambda: d.quick_diagnosis(),
        dns_lookup=lambda dom, sub="": d.dns_lookup(dom, sub), dns_compare=lambda dom: d.dns_compare(dom),
        speed_test=lambda on_phase=None: d.speed_test(on_phase),
        ping_once=lambda h, t=2, c=True: d.ping_once(h, t, c))


def windows_env() -> Env:
    """The Windows host, driven from WSL through PowerShell / ping.exe / tracert.exe."""
    w = winexec
    return Env(
        key="windows", label=w.WINDOWS_LABEL,
        tests={
            "lookup": lambda h, p: w.lookup_fqdn_ip([h]), "ping": lambda h, p: w.ping(h),
            "traceroute": lambda h, p: w.traceroute(h), "quality": lambda h, p: w.ping_quality(h),
            "mtu": lambda h, p: w.path_mtu(h), "tcp": lambda h, p: w.tcp_test(h, p),
            "ports": lambda h, p: w.port_scan(h), "tls": lambda h, p: w.tls_check(h, p),
            "http": lambda h, p: w.http_check(h)},
        system_info=lambda: w.WindowsBackend.system_info(), quick_diagnosis=lambda: w.quick_diagnosis(),
        dns_lookup=lambda dom, sub="": w.dns_lookup(dom, sub), dns_compare=lambda dom: w.dns_compare(dom),
        speed_test=lambda on_phase=None: w.speed_test(on_phase),
        ping_once=lambda h, t=2, c=True: w.ping_once(h, t, c))


def available() -> list:
    """Environments usable here. Under WSL: [WSL distro, Windows host] when Windows interop works."""
    envs = [local_env()]
    if platform_info.IS_WSL and winexec.available():
        envs.append(windows_env())
    return envs


def interop_problem() -> str:
    """Why the Windows host is not available (empty string if it is, or if this is not WSL)."""
    if not platform_info.IS_WSL or winexec.available():
        return ""
    if not platform_info.INTEROP:
        return "Windows host diagnostics are turned off (NETTS_INTEROP=0)."
    return ("The Windows host is not reachable from WSL: powershell.exe was not found. Enable `[interop] enabled=true "
            "appendWindowsPath=true` in /etc/wsl.conf, run `wsl --shutdown`, and start NetTS again. "
            "Only the WSL side is shown meanwhile.")

