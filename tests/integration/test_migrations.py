import os
import subprocess
from pathlib import Path

import sqlalchemy as sa


def test_fresh_migrations_and_roundtrip(tmp_path):
    root = Path(__file__).resolve().parents[2]
    url = "sqlite:///" + str(tmp_path / "migration.db")
    env = {**os.environ, "DATABASE_URL": url}
    for revision in ["head", "base", "head"]:
        command = "downgrade" if revision == "base" else "upgrade"
        result = subprocess.run(
            [str(root / ".venv/bin/alembic"), command, revision],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
    engine = sa.create_engine(url)
    assert "evidence" in sa.inspect(engine).get_table_names()
    assert "compare_sample_id" in [c["name"] for c in sa.inspect(engine).get_columns("investigations")]
