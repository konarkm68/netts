"""Logging: a rotating log file, plus a collector that surfaces warnings to the UI as notes."""
import logging
import logging.handlers
import threading
from pathlib import Path

log = logging.getLogger("netts")
log.setLevel(logging.DEBUG)
_configured = False


class NoteHandler(logging.Handler):
    """Collects WARNING+ messages so the UI can show them next to the results."""

    def __init__(self):
        super().__init__(level=logging.WARNING)
        self._notes: list = []
        self._lock = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        msg = record.getMessage()
        with self._lock:
            if msg not in self._notes:
                self._notes.append(msg)

    def drain(self) -> list:
        with self._lock:
            notes, self._notes = self._notes, []
        return notes


_notes = NoteHandler()
log.addHandler(_notes)


def drain_notes() -> list:
    """Warnings logged since the last call (de-duplicated)."""
    return _notes.drain()


def setup(log_dir: Path) -> None:
    """Write netts.log (rotating) into log_dir. Safe to call more than once."""
    global _configured
    if _configured:
        return
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        handler = logging.handlers.RotatingFileHandler(
            log_dir / "netts.log", maxBytes=512_000, backupCount=3, encoding="utf-8")
        handler.setLevel(logging.INFO)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(handler)
    except OSError:
        pass  # logging must never stop the app from starting
    _configured = True
