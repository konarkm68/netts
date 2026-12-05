import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture(autouse=True)
def isolated_log_dir(tmp_path):
    """Never write logs or reports into the real user directory during tests."""
    from netts import config
    old = config.LOG_DIR
    config.set_log_dir(tmp_path / "logs")
    yield
    config.LOG_DIR = old
