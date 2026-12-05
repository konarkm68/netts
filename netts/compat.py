"""The UI is built and tested against one Flet minor version. Warn (do not crash) on anything else."""
import re
from importlib import metadata
from typing import Optional

TESTED_FLET = (1, 1)  # (major, minor) the UI was tested with; keep in sync with pyproject.toml


def flet_version() -> str:
    try:
        return metadata.version("flet")
    except metadata.PackageNotFoundError:
        return "not installed"


def flet_warning() -> Optional[str]:
    """A user-readable warning if the installed Flet differs from the tested minor version."""
    version = flet_version()
    m = re.match(r"(\d+)\.(\d+)", version)
    if not m:
        return f"Flet is {version}."
    if (int(m[1]), int(m[2])) != TESTED_FLET:
        return (f"Flet {version} is installed but NetTS was tested with Flet {TESTED_FLET[0]}.{TESTED_FLET[1]}.x. "
                "The interface may misbehave; run `pip install -e .` to restore the tested version.")
    return None
