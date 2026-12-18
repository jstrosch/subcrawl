# YARA results: the hash is of the raw bytes, and SQLite storage saves the
# rule names (it used to read a "rules" key the module never wrote).
import hashlib
import os
import sqlite3
import subprocess
import sys
import textwrap

CRAWLER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Non-ASCII bytes: a latin-1 decode and utf-8 re-encode changes them.
CONTENT = b"MZ\x90\x00\xff\xfe marker_for_test \xe9\x80"
RULE = 'rule test_marker { strings: $a = "marker_for_test" condition: $a }\n'


def _run(code, tmp_path):
    env = dict(os.environ, SUBCRAWL_DB=str(tmp_path / "subcrawl.db"))
    out = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], cwd=CRAWLER_DIR,
                         env=env, check=True, capture_output=True, text=True)
    return out.stdout


def test_yara_hash_is_sha256_of_raw_bytes(tmp_path):
    rule_file = tmp_path / "test.yar"
    rule_file.write_text(RULE)
    out = _run(f"""
        import logging
        from processing import YARAProcessing
        res = YARAProcessing({{"crawler": {{"yara_rules": {str(rule_file)!r}}}}}, logging.getLogger("t")).process("http://x/a.exe", {CONTENT!r})
        print(res["hash"], res["matches"])
    """, tmp_path)
    assert out.split()[0] == hashlib.sha256(CONTENT).hexdigest()
    assert "test_marker" in out


def test_sqlite_storage_saves_yara_matches(tmp_path):
    _run("""
        import logging
        from utils import SubCrawlHelpers
        SubCrawlHelpers.fetch_urlhaus_recent = staticmethod(lambda logger: [])
        from storage import SqliteStorage
        result = {"x.test": [{
            "url": "http://x.test/a.exe", "sha256": "abc",
            "data": {"title": None, "resp": {"status_code": 200, "headers": {}}},
            "modules": {"YARAProcessing": {"url": "http://x.test/a.exe", "hash": "abc",
                                           "matches": ["rule_one", "rule_two"]}},
        }]}
        SqliteStorage({}, logging.getLogger("t")).store_result(result)
    """, tmp_path)
    rows = sqlite3.connect(tmp_path / "subcrawl.db").execute(
        "SELECT value FROM extension WHERE key = 'yara' ORDER BY value").fetchall()
    assert [r[0] for r in rows] == ["rule_one", "rule_two"]
