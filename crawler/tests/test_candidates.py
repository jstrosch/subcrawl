# Upload candidates: which files are collected, how they're stored, and the
# submit.py list/skip commands. Runs in a subprocess so SUBCRAWL_DB applies.
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import textwrap

CRAWLER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILE = b"MZ\x90\x00 fake payload for candidate tests"
SHA = hashlib.sha256(FILE).hexdigest()


def _run(tmp_path, code):
    env = dict(os.environ, SUBCRAWL_DB=str(tmp_path / "subcrawl.db"), ABUSECH_AUTH_KEY="k")
    return subprocess.run([sys.executable, "-c", textwrap.dedent(code)], cwd=CRAWLER_DIR, env=env,
                          check=True, capture_output=True, text=True).stdout


def _store(tmp_path, entries):
    """Feed entries to CandidateStorage as one crawl batch."""
    folder = tmp_path / "samples"
    _run(tmp_path, f"""
        import logging
        from storage import CandidateStorage
        CandidateStorage({{"candidates": {{"folder": {str(folder)!r}}}}},
                         logging.getLogger("t")).store_result({{"h.test": {entries!r}}})
    """)
    return folder


def _entry(url, bazaar="Bazaar: not found", payload=True, content=FILE, sha=SHA):
    import base64
    modules = {"ExternalIntelProcessing": {"matches": ["URLhaus: found", bazaar]},
               "ClamAVProcessing": {"matches": "Win.Tool.Test"},
               "YARAProcessing": {"matches": ["rule_a"]}}
    if payload:
        modules["PayloadProcessing"] = {"matches": "pe32 executable"}
    return {"url": url, "sha256": sha, "content_type": "pe32 executable",
            "data": {"text": base64.b64encode(content).decode()}, "modules": modules}


def _rows(tmp_path):
    con = sqlite3.connect(tmp_path / "subcrawl.db")
    return con.execute("SELECT sha256, size, urls, labels, urlhaus, status, reason FROM candidate").fetchall()


def test_payload_missing_from_bazaar_is_saved_and_recorded(tmp_path):
    folder = _store(tmp_path, [_entry("http://h.test/a.exe")])
    assert (folder / SHA).read_bytes() == FILE
    assert oct((folder / SHA).stat().st_mode & 0o777) == "0o640"
    [(sha, size, urls, labels, urlhaus, status, reason)] = _rows(tmp_path)
    assert (sha, size, status, urlhaus) == (SHA, len(FILE), "new", "found")
    assert json.loads(urls) == ["http://h.test/a.exe"]
    assert json.loads(labels) == ["ClamAV: Win.Tool.Test", "YARA: rule_a"]


def test_known_files_and_non_payloads_are_ignored(tmp_path):
    folder = _store(tmp_path, [_entry("http://h.test/a.exe", bazaar="Bazaar: found"),
                               _entry("http://h.test/b.html", payload=False)])
    assert _rows(tmp_path) == []
    assert list(folder.iterdir()) == []


def test_same_file_twice_adds_the_url_once(tmp_path):
    _store(tmp_path, [_entry("http://h.test/a.exe"), _entry("http://g.test/b.exe"),
                      _entry("http://h.test/a.exe")])
    [row] = _rows(tmp_path)
    assert json.loads(row[2]) == ["http://h.test/a.exe", "http://g.test/b.exe"]


def test_content_not_matching_its_hash_is_refused(tmp_path):
    folder = _store(tmp_path, [_entry("http://h.test/a.exe", sha="0" * 64)])
    assert _rows(tmp_path) == []
    assert not (folder / ("0" * 64)).exists()


def test_list_and_skip(tmp_path):
    _store(tmp_path, [_entry("http://h.test/a.exe")])
    listed = _run(tmp_path, "import submit; submit.main(['list'])")
    assert "[1] new" in listed and "hxxp://h[.]test/a.exe" in listed and "Test (ClamAV)" in listed
    shown = _run(tmp_path, "import submit; submit.main(['show', '1'])")
    assert SHA in shown and "ClamAV: Win.Tool.Test" in shown

    out = _run(tmp_path, f"import submit; submit.main(['skip', {SHA[:10]!r}, '--reason', 'goodware'])")
    assert "Skipped [1] " + SHA in out
    assert _rows(tmp_path)[0][5:] == ("skipped", "goodware")
    assert "No candidates waiting" in _run(tmp_path, "import submit; submit.main(['list'])")
    assert "skipped" in _run(tmp_path, "import submit; submit.main(['list', '--all'])")
    assert "goodware" in _run(tmp_path, "import submit; submit.main(['show', '1'])")


def test_skip_needs_a_unique_prefix(tmp_path):
    _store(tmp_path, [_entry("http://h.test/a.exe")])
    env = dict(os.environ, SUBCRAWL_DB=str(tmp_path / "subcrawl.db"))
    short = subprocess.run([sys.executable, "submit.py", "skip", SHA[:4], "--reason", "x"],
                           cwd=CRAWLER_DIR, env=env, capture_output=True, text=True)
    assert short.returncode == 1 and "at least 8" in short.stderr
    by_number = subprocess.run([sys.executable, "submit.py", "skip", "#1", "--reason", "x"],
                               cwd=CRAWLER_DIR, env=env, capture_output=True, text=True)
    assert by_number.returncode == 0 and SHA in by_number.stdout
    assert "[1] " in _run(tmp_path, "import submit; submit.main(['list', '--all'])")


def test_origins_are_kept_per_url(tmp_path):
    first = dict(_entry("http://h.test/a.exe"), reached="seed", source="urlhaus")
    second = dict(_entry("http://g.test/bins/b.exe"), reached="link", source="otx")
    _store(tmp_path, [first, second, _entry("http://h.test/a.exe")])
    con = sqlite3.connect(tmp_path / "subcrawl.db")
    [(origins,)] = con.execute("SELECT origins FROM candidate").fetchall()
    assert json.loads(origins) == {"http://h.test/a.exe": {"reached": "seed", "source": "urlhaus"},
                                   "http://g.test/bins/b.exe": {"reached": "link", "source": "otx"}}
