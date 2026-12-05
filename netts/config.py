"""Central configuration: paths, timeouts and static data. No API keys are needed."""
import json
import os
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REQUEST_TIMEOUT = 5  # seconds
USER_AGENT = "NetTS/1.0 (network troubleshooter)"


OFFLINE = os.getenv("NETTS_OFFLINE", "").strip().lower() in ("1", "true", "yes", "on")


def set_offline(value: bool) -> None:
    """Offline mode: never contact third-party services (see README, "Online services used")."""
    global OFFLINE
    OFFLINE = bool(value)


def is_offline() -> bool:
    return OFFLINE


def _default_log_dir() -> Path:
    if os.name == "nt":
        base = Path(os.getenv("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "NetTS" / "logs"
    base = Path(os.getenv("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "netts" / "logs"


LOG_DIR: Path = Path(os.getenv("NETTS_LOG_DIR") or _default_log_dir())


def set_log_dir(path) -> None:
    """Override where CSV logs, reports and netts.log are written (used by --log-dir)."""
    global LOG_DIR
    LOG_DIR = Path(path).expanduser()


with open(PACKAGE_DIR / "data" / "static_vars.json", encoding="utf-8") as _f:
    PORTS = json.load(_f)["ports"]

COMMON_TCP_PORTS = {int(p): name for p, name in PORTS["tcp"].items()}
