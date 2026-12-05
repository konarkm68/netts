"""CSV persistence. Appending never corrupts a file when the columns change between runs."""
from datetime import datetime
from typing import Optional

import pandas as pd

from . import config
from .log import log


def append_csv(df: pd.DataFrame, filename: str, target: Optional[str] = None,
               environment: Optional[str] = None) -> None:
    """Append df to LOG_DIR/filename.

    A `datetimestamp` (and optional `target`) column is added when missing. If the file already
    exists with different columns, the file is rewritten with the union of all columns.
    """
    if df is None or df.empty:
        return
    df = df.copy()
    if "datetimestamp" not in df:
        df.insert(0, "datetimestamp", datetime.now().isoformat(sep=" "))
    if target and "target" not in df:
        df.insert(1, "target", target)
    if environment and "environment" not in df:
        df.insert(2 if target else 1, "environment", environment)
    try:
        config.LOG_DIR.mkdir(parents=True, exist_ok=True)
        path = config.LOG_DIR / filename
        if not path.exists():
            df.to_csv(path, index=False)
            return
        try:
            existing = pd.read_csv(path, nrows=0).columns.tolist()
            if all(c in existing for c in df.columns):
                df.reindex(columns=existing).to_csv(path, mode="a", header=False, index=False)
            else:
                pd.concat([pd.read_csv(path), df], ignore_index=True).to_csv(path, index=False)
        except (pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeDecodeError):
            path.replace(path.with_suffix(".corrupt.csv"))
            log.warning(f"{filename} was unreadable; moved to {path.stem}.corrupt.csv and started a new file.")
            df.to_csv(path, index=False)
    except OSError as e:
        log.warning(f"Could not write {filename}: {e}")
