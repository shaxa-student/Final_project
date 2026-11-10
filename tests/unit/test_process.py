import sys

import pytest

from services.analysis.process import run_tool


def test_analyzer_timeout(tmp_path):
    with pytest.raises(TimeoutError):
        run_tool([sys.executable, "-c", "import time;time.sleep(5)"], tmp_path, timeout=1)


def test_no_shell_interpolation(tmp_path):
    result = run_tool([sys.executable, "-c", "import sys;print(sys.argv[1])", "$(touch HARMFUL)"], tmp_path)
    assert result.strip() == "$(touch HARMFUL)"
    assert not (tmp_path / "HARMFUL").exists()
