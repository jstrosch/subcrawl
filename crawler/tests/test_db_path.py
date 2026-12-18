# SUBCRAWL_DB moves the SQLite file (Docker keeps it on a volume), and
# ensure_tables() builds the schema on a new, empty database.
import os
import sqlite3
import subprocess
import sys

CRAWLER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_subcrawl_db_env_creates_tables_at_that_path(tmp_path):
    db_file = tmp_path / "data" / "subcrawl.db"
    db_file.parent.mkdir()
    env = dict(os.environ, SUBCRAWL_DB=str(db_file))
    code = "from utils import ensure_tables; ensure_tables(); ensure_tables()"
    subprocess.run([sys.executable, "-c", code], cwd=CRAWLER_DIR, env=env, check=True)

    names = {r[0] for r in sqlite3.connect(db_file).execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"domain", "url", "extension", "tag", "domaintag"} <= names
