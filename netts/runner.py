"""Run selected tests against one host, in one or more environments, and log the results."""
import re
from dataclasses import dataclass
from typing import Iterator, Optional

import pandas as pd

from . import diagnostics as dx
from . import intel, proc
from .log import log
from .storage import append_csv


@dataclass(frozen=True)
class Test:
    title: str
    filename: str          # CSV file the results are appended to
    shared: bool = False   # True: the answer does not depend on the environment (run once)


TESTS: dict = {
    "lookup": Test("Address lookup", "ip_lookup.csv"),
    "ping": Test("Ping", "ping.csv"),
    "traceroute": Test("Traceroute", "traceroute.csv"),
    "quality": Test("Packet loss & jitter", "quality.csv"),
    "mtu": Test("Path MTU", "mtu.csv"),
    "tcp": Test("TCP port test", "tcp_conn.csv"),
    "ports": Test("Common ports", "port_scan.csv"),
    "tls": Test("TLS certificate", "tls.csv"),
    "http": Test("HTTP(S) check", "http.csv"),
    "whois": Test("WHOIS / RDAP", "whois.csv", shared=True),
}


def normalize_host(text: str) -> str:
    """Accept 'https://example.com/path' or 'example.com' and return the bare host."""
    host = re.sub(r"^\w+://", "", (text or "").strip()).split("/")[0]
    return dx.validate_host(host)


def plan(selected: list, envs: list) -> list:
    """[(env, test key)] in run order: each test in every environment before the next test, so the two
    answers to the same question appear next to each other."""
    return [(env, key) for key in selected for env in envs if not (TESTS[key].shared and env is not envs[0])]


def iter_tests(host: str, port: int, selected: list, save: bool = True, envs: Optional[list] = None) -> Iterator:
    """Run the selected tests one at a time, yielding (title, DataFrame) as each finishes.

    One failing test never stops the rest; setting proc.CANCEL stops after the current test.
    """
    from . import envs as envs_module

    envs = envs or [envs_module.local_env()]
    host = normalize_host(host)
    multi = len(envs) > 1
    for env, key in plan(selected, envs):
        if proc.CANCEL.is_set():
            break
        test = TESTS[key]
        try:
            df = intel.rdap_lookup(host) if test.shared else env.tests[key](host, port)
        except Exception as e:  # noqa: BLE001 - any failure is reported in the results table
            log.exception(f"{test.title} failed on {env.label}")
            df = pd.DataFrame([{"Error": f"{e.__class__.__name__}: {e}"}])
        if save:
            append_csv(df, test.filename, target=host, environment=None if test.shared else env.label)
        yield (f"{env.label}: {test.title}" if multi and not test.shared else test.title), df


def run_tests(host: str, port: int, selected: list, save: bool = True, envs: Optional[list] = None) -> dict:
    """Run the selected tests to completion; returns {title: DataFrame}."""
    return dict(iter_tests(host, port, selected, save, envs))
