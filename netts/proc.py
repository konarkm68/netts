"""Run external commands with a timeout, a clean environment and cooperative cancellation."""
import os
import subprocess
import threading
import time
from typing import NamedTuple, Optional

CANCEL = threading.Event()  # set by the UI's Cancel button; checked while a command runs


class Result(NamedTuple):
    stdout: str
    stderr: str
    returncode: Optional[int]  # None = timed out or cancelled


def _decode(data: bytes) -> str:
    return (data or b"").decode("utf-8", errors="replace").replace("\r", "")


def run(cmd: list, timeout: float = 30, cancellable: bool = True) -> Result:
    """Run cmd (never through a shell). Raises FileNotFoundError if the program is missing."""
    env = {**os.environ, "LC_ALL": "C", "LANG": "C"}  # stable, English tool output on Unix
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    deadline = time.monotonic() + timeout
    while True:
        try:
            out, err = p.communicate(timeout=0.25)
            return Result(_decode(out), _decode(err), p.returncode)
        except subprocess.TimeoutExpired:
            if (cancellable and CANCEL.is_set()) or time.monotonic() > deadline:
                p.kill()
                out, err = p.communicate()
                return Result(_decode(out), _decode(err), None)


def run_text(cmd: list, timeout: float = 30, cancellable: bool = True) -> str:
    """stdout (or stderr if stdout is empty); '' if the program is missing or fails to start."""
    try:
        r = run(cmd, timeout, cancellable)
    except (FileNotFoundError, OSError):
        return ""
    return r.stdout or r.stderr
