# Crawl stability (20 Dec): a worker killed for running out of memory froze
# three crawls. Bodies now stay in the worker (new files go straight to disk),
# a dead worker stops the crawl with an error, and a stall is reported.
import hashlib
import json
import os
import signal
import subprocess
import sys
import textwrap
import time
from concurrent.futures import ProcessPoolExecutor

import pytest

from test_limits import CRAWLER_DIR, _data, engine, site  # noqa: F401 (fixtures)
from utils.heartbeat import Heartbeat

BIG = b"MZ" + os.urandom(40000)  # binary, larger than keep_body_max below


class PayloadProcessing:
    def process(self, url, content):
        return {"matches": "pe32 executable"}


class ExternalIntelProcessing:
    def __init__(self, bazaar):
        self.bazaar = bazaar

    def process(self, url, content):
        return {"matches": ["URLhaus file: not found", self.bazaar]}


def _crawl(engine, site, tmp_path, path, body, bazaar="Bazaar: not found", collect=True):
    site.pages[path] = body
    engine.process_cfg["crawler"]["keep_body_max"] = 1000
    engine.process_cfg["candidates"] = {"folder": str(tmp_path / "samples"), "collect": collect}
    engine.process_processing_modules = [PayloadProcessing(), ExternalIntelProcessing(bazaar)]
    [entry] = next(iter(_data(engine.scrape(site.base + path, [])).values()))
    return entry


def test_new_file_is_saved_by_the_worker_and_its_body_not_carried(engine, site, tmp_path):
    entry = _crawl(engine, site, tmp_path, "/payload.bin", BIG)
    sha = hashlib.sha256(BIG).hexdigest()
    assert entry["data"]["text"] == "" and entry["size"] == len(BIG)
    assert entry["data"]["file"] == str(tmp_path / "samples" / sha)
    assert (tmp_path / "samples" / sha).read_bytes() == BIG


def test_known_files_and_runs_without_candidates_save_nothing(engine, site, tmp_path):
    assert _crawl(engine, site, tmp_path, "/k.bin", BIG, bazaar="Bazaar: found (Mirai)")["data"]["file"] is None
    assert _crawl(engine, site, tmp_path, "/n.bin", BIG, collect=False)["data"]["file"] is None
    assert not (tmp_path / "samples").exists() or not list((tmp_path / "samples").iterdir())


def test_small_bodies_still_travel(engine, site, tmp_path):
    entry = _crawl(engine, site, tmp_path, "/small.bin", b"MZ tiny")
    assert entry["data"]["text"] != ""


def test_binaries_are_not_parsed_as_html(engine):
    assert not engine.is_markup("data", b"\x00" * 10)
    assert not engine.is_markup("pe32 executable (gui) intel 80386", b"MZ")
    assert engine.is_markup("html document, ascii text", b"<html></html>")
    assert not engine.is_markup("html document", b"x" * (engine.PARSE_MAX + 1))


def _die():
    os.kill(os.getpid(), signal.SIGKILL)  # what the kernel's out-of-memory killer does


def test_a_killed_worker_is_seen(engine):
    pool = ProcessPoolExecutor(2)
    try:
        pool.submit(_die)
        deadline = time.monotonic() + 15
        while not engine.dead_workers(pool) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert engine.dead_workers(pool)
    finally:
        engine.stop_workers(pool)


def test_abort_stores_the_partial_batch_and_exits_3(tmp_path):
    code = textwrap.dedent(f"""
        import sys; sys.argv = ["subcrawl.py"]
        import subcrawl as sc
        class Keep:
            def store_result(self, data):
                open({str(tmp_path / 'stored.json')!r}, "w").write(repr(data))
        sc.storage_modules[:] = [Keep()]
        sc.abort_crawl({{"scrape_data": {{"h.test": [1]}}}}, [4242], 7)
    """)
    env = dict(os.environ, SUBCRAWL_LOG=str(tmp_path / "subcrawl.log"), SUBCRAWL_DB=str(tmp_path / "db"))
    result = subprocess.run([sys.executable, "-c", code], cwd=CRAWLER_DIR, env=env,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 3, result.stdout + result.stderr
    assert (tmp_path / "stored.json").read_text() == "{'h.test': [1]}"
    log = result.stdout
    assert "worker process(es) 4242 died (out of memory?); 7 host(s)" in log


def test_stall_is_reported_once_until_progress():
    hb = Heartbeat(None, 60, 10, 1)
    hb.STALL_SECONDS = 120  # two quiet beats
    hb.line(); assert not hb.stalled()
    hb.line(); assert hb.stalled()
    hb.line(); assert not hb.stalled()  # said once, not every beat
    hb.host_done(); hb.line(); assert not hb.stalled()
    hb.line(); hb.line(); assert hb.stalled()  # a new stall is reported again


def _store(tmp_path, entries):
    code = textwrap.dedent(f"""
        import logging
        from storage import CandidateStorage
        CandidateStorage({{"candidates": {{"folder": {str(tmp_path / 'samples')!r}}}}},
                         logging.getLogger("t")).store_result({{"h.test": {entries!r}}})
    """)
    env = dict(os.environ, SUBCRAWL_DB=str(tmp_path / "subcrawl.db"), ABUSECH_AUTH_KEY="k")
    subprocess.run([sys.executable, "-c", code], cwd=CRAWLER_DIR, env=env, check=True,
                   capture_output=True, text=True)
    import sqlite3
    return sqlite3.connect(tmp_path / "subcrawl.db").execute(
        "SELECT sha256, size, status FROM candidate").fetchall()


def test_candidate_storage_takes_the_file_the_worker_saved(tmp_path):
    sha = hashlib.sha256(BIG).hexdigest()
    saved = tmp_path / "worker" / sha
    saved.parent.mkdir()
    saved.write_bytes(BIG)
    entry = {"url": "http://h.test/big.bin", "sha256": sha, "size": len(BIG), "content_type": "pe32",
             "data": {"text": "", "file": str(saved)},
             "modules": {"PayloadProcessing": {"matches": "pe32"},
                         "ExternalIntelProcessing": {"matches": ["Bazaar: not found"]}}}
    assert _store(tmp_path, [entry]) == [(sha, len(BIG), "new")]
    assert (tmp_path / "samples" / sha).read_bytes() == BIG


def test_url_lead_without_its_body_is_still_recorded(tmp_path):
    entry = {"url": "http://h.test/big.bin", "sha256": "a" * 64, "size": 123456, "content_type": "elf",
             "data": {"text": "", "file": None},
             "modules": {"PayloadProcessing": {"matches": "elf"},
                         "ExternalIntelProcessing": {"matches": ["Bazaar: found (Mirai)",
                                                                 "URLhaus URL: not listed"]}}}
    assert _store(tmp_path, [entry]) == [("a" * 64, 123456, "on-bazaar")]


def test_list_reports_samples_without_a_candidate(tmp_path):
    (tmp_path / "samples").mkdir()
    (tmp_path / "samples" / ("b" * 64)).write_bytes(b"x")
    (tmp_path / "samples" / ("c" * 64 + ".part")).write_bytes(b"x")  # half-written: not listed
    code = textwrap.dedent(f"""
        import submit
        submit.load_config = lambda *a, **k: {{"candidates": {{"folder": {str(tmp_path / 'samples')!r}}}}}
        submit.main(['list'])
    """)
    env = dict(os.environ, SUBCRAWL_DB=str(tmp_path / "subcrawl.db"), ABUSECH_AUTH_KEY="k")
    out = subprocess.run([sys.executable, "-c", code], cwd=CRAWLER_DIR, env=env, check=True,
                         capture_output=True, text=True).stdout
    assert "1 file(s) in the samples folder have no candidate" in out and "b" * 64 in out


def test_piped_output_survives_the_fast_exit(tmp_path):
    code = "import sys; sys.argv=['x']; import subcrawl as sc; print('LAST LINE'); sc.flush_and_exit(0)"
    out = subprocess.run([sys.executable, "-c", code], cwd=CRAWLER_DIR, capture_output=True, text=True,
                         env=dict(os.environ, SUBCRAWL_DB=str(tmp_path / "db")), timeout=60).stdout
    assert "LAST LINE" in out
