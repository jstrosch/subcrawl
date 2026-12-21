# YARA rule folders (20 Dec): every rule file in the configured folders loads,
# raw bytes are matched (a latin-1 decode used to turn each byte above 0x7F into
# two), compiled rules never travel to workers, and each folder decides what a
# hit reports (name, generic or off).
import json
import logging
import os
import pickle
from concurrent.futures import ProcessPoolExecutor

import pytest
import yara

from processing import yara_processing
from processing.yara_processing import PRIVATE_LABEL, YARAProcessing, rule_folders

CRAWLER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PE_BYTES = b"MZ\x90\x00\xff\xe8 rest of a file"
SECRET = "secret_campaign_rule"


@pytest.fixture(autouse=True)
def _fresh_cache():
    yara_processing._CACHE.clear()
    yield
    yara_processing._CACHE.clear()


def _rule(folder, name, body, rel=None):
    path = folder / (rel or (name + ".yar"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("rule %s { %s }\n" % (name, body))
    return path


def _crawler_cfg():
    """The real crawler section: is_payload needs its *_magics lists."""
    import yaml
    with open(os.path.join(CRAWLER_DIR, "config.yml")) as f:
        return yaml.safe_load(f)["crawler"]


def _module(folders, **extra):
    cfg = {"yara": {"folders": folders, **extra}, "crawler": _crawler_cfg()}
    return YARAProcessing(cfg, logging.getLogger("yara-test"))


def _start_line(caplog):
    return next(r.getMessage() for r in caplog.records if "rule files loaded" in r.getMessage())


# --- loading -----------------------------------------------------------------

def test_nested_folders_and_same_rule_name_in_two_files(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    _rule(tmp_path, "dup", 'strings: $a = "alpha" condition: $a', "a/one.yar")
    _rule(tmp_path, "dup", 'strings: $a = "alpha" condition: $a', "b/deep/two.yara")
    res = _module([{"path": str(tmp_path)}]).process("http://x/", b"..alpha..")
    assert res["matches"] == ["dup", "dup"]
    assert "2 rule files loaded" in _start_line(caplog)


def test_broken_and_unreadable_files_are_listed_apart_and_the_rest_load(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    _rule(tmp_path, "good", 'strings: $a = "alpha" condition: $a')
    (tmp_path / "broken.yar").write_text("rule broken { condition: nonsense_here }\n")
    os.symlink(tmp_path / "missing-target", tmp_path / "gone.yar")  # open() fails, even as root
    res = _module([{"path": str(tmp_path)}]).process("http://x/", b"alpha")
    assert res["matches"] == ["good"]
    line = _start_line(caplog)
    assert "1 rule files loaded" in line
    assert "broken: broken.yar" in line and "unreadable: gone.yar" in line


def test_missing_folder_is_skipped(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    _rule(tmp_path, "good", 'strings: $a = "alpha" condition: $a')
    mod = _module([{"path": str(tmp_path)}, {"path": str(tmp_path / "nope")}])
    assert mod.process("http://x/", b"alpha")["matches"] == ["good"]
    assert any("not found; skipped" in r.getMessage() for r in caplog.records)


def test_empty_folder_set_matches_nothing_and_raises_nothing(tmp_path):
    mod = _module([{"path": str(tmp_path)}])
    assert mod.process("http://x/", b"anything") == {}


def test_a_load_failure_in_a_worker_returns_nothing(tmp_path, monkeypatch):
    mod = _module([{"path": str(tmp_path)}])
    yara_processing._CACHE.clear()  # as in a fresh worker
    def boom(*a):
        raise RuntimeError("compile blew up")
    monkeypatch.setattr(yara_processing, "load_rules", boom)
    assert mod.process("http://x/", b"anything") == {}  # the URL keeps its record


def test_old_key_pointing_at_the_deleted_include_file_loads_its_folder(tmp_path):
    _rule(tmp_path, "good", 'strings: $a = "alpha" condition: $a')
    cfg = {"crawler": {"yara_rules": str(tmp_path / "combined-rules.yar")}}
    assert rule_folders(cfg) == [{"path": str(tmp_path), "private": False, "report": "name"}]
    mod = YARAProcessing(cfg, logging.getLogger("t"))
    assert mod.process("http://x/", b"alpha")["matches"] == ["good"]


def test_old_key_naming_a_single_file_still_loads_it():
    cfg = {"crawler": {"yara_rules": os.path.join(CRAWLER_DIR, "yara-rules", "panels.yar")}}
    assert rule_folders(cfg)[0]["path"].endswith("panels.yar")


def test_no_yara_section_defaults_to_the_public_folder():
    assert rule_folders({"crawler": {}}) == [{"path": "yara-rules", "private": False, "report": "name"}]


def test_every_shipped_rule_file_compiles(caplog):
    caplog.set_level(logging.INFO)
    _module([{"path": os.path.join(CRAWLER_DIR, "yara-rules")}])
    line = _start_line(caplog)
    assert "broken: none" in line and "unreadable: none" in line
    assert not os.path.exists(os.path.join(CRAWLER_DIR, "yara-rules", "combined-rules.yar"))


# --- matching ----------------------------------------------------------------

def test_hex_rule_with_high_bytes_matches_the_raw_bytes(tmp_path):
    _rule(tmp_path, "pe_bytes", "strings: $a = { 4D 5A 90 00 FF E8 } condition: $a at 0")
    assert _module([{"path": str(tmp_path)}]).process("http://x/a", PE_BYTES)["matches"] == ["pe_bytes"]


def test_filesize_is_the_real_size(tmp_path):
    _rule(tmp_path, "size_ok", "condition: filesize == %d" % len(PE_BYTES))
    assert _module([{"path": str(tmp_path)}]).process("http://x/a", PE_BYTES)["matches"] == ["size_ok"]


def test_externals_are_set_per_body(tmp_path):
    _rule(tmp_path, "elf_payload", 'condition: is_payload and file_type contains "elf"')
    _rule(tmp_path, "by_url", 'condition: url contains "/drop/"')
    _rule(tmp_path, "plain", 'strings: $a = "ELF" condition: $a')
    mod = _module([{"path": str(tmp_path)}])
    elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + b"\x02\x00\x3e\x00" + b"\x00" * 200
    assert sorted(mod.process("http://x/drop/a", elf)["matches"]) == ["by_url", "elf_payload", "plain"]
    assert mod.process("http://x/page", b"<html>hello</html>") == {}


def test_a_timeout_counts_as_no_match(tmp_path, caplog):
    _rule(tmp_path, "good", 'strings: $a = "alpha" condition: $a')
    mod = _module([{"path": str(tmp_path)}])

    class SlowRules:
        def match(self, **kwargs):
            assert kwargs["timeout"] == 10
            raise yara.TimeoutError("slow")
    key = next(iter(yara_processing._CACHE))
    yara_processing._CACHE[key] = (SlowRules(), yara_processing._CACHE[key][1])
    assert mod.process("http://x.test/a", b"alpha") == {}
    assert any("timed out" in r.getMessage() and "x[.]test" in r.getMessage() for r in caplog.records)


# --- output per folder ---------------------------------------------------------

def _two_folders(tmp_path, report):
    pub, priv = tmp_path / "pub", tmp_path / "priv"
    _rule(pub, "public_rule", 'strings: $a = "alpha" condition: $a')
    _rule(priv, SECRET, 'strings: $a = "alpha" condition: $a')
    _rule(priv, SECRET + "_2", 'strings: $a = "alpha" condition: $a')
    entry = {"path": str(priv), "private": True}
    if report:
        entry["report"] = report
    return [{"path": str(pub)}, entry]


def test_private_hits_report_one_generic_label_and_never_the_name(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    res = _module(_two_folders(tmp_path, None)).process("http://x/", b"alpha")
    assert res["matches"] == ["public_rule", PRIVATE_LABEL]
    # Every storage module and the summary line get this same dict, so this covers them all.
    assert SECRET not in json.dumps(res)
    assert not any(SECRET in r.getMessage() for r in caplog.records)  # nor the module's log lines
    assert "rules-private 2" in _start_line(caplog)


def test_private_folder_set_to_name_reports_prefixed_names(tmp_path):
    res = _module(_two_folders(tmp_path, "name")).process("http://x/", b"alpha")
    assert res["matches"] == ["public_rule", "private:" + SECRET, "private:" + SECRET + "_2"]


def test_off_rule_that_hits_returns_empty(tmp_path):
    _rule(tmp_path, "quiet", 'strings: $a = "alpha" condition: $a')
    assert _module([{"path": str(tmp_path), "report": "off"}]).process("http://x/", b"alpha") == {}


def test_broken_private_files_are_not_named_in_the_log(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    (tmp_path / (SECRET + ".yar")).write_text("rule %s { condition: nope }\n" % SECRET)
    _module([{"path": str(tmp_path), "private": True}])
    line = _start_line(caplog)
    assert "broken: rules-private/1" in line and SECRET not in line


# --- process model ---------------------------------------------------------------

def _scan_in_worker(task):
    """What scrape_manager gets: a task tuple holding the module instance."""
    mod, url = task
    key = yara_processing._key(mod.folders)
    compiled_here = key not in yara_processing._CACHE
    return os.getpid(), compiled_here, mod.process(url, PE_BYTES)


def test_module_travels_to_workers_and_compiles_at_most_once_per_worker(tmp_path):
    _rule(tmp_path, "pe_bytes", "strings: $a = { 4D 5A 90 00 FF E8 } condition: $a")
    mod = _module([{"path": str(tmp_path)}])
    pickle.dumps(mod)  # compiled rules would make this raise
    with ProcessPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(_scan_in_worker, [(mod, "http://h%d.test/" % i) for i in range(8)]))
    assert all(res["matches"] == ["pe_bytes"] for _, _, res in results)
    per_worker = {}
    for pid, compiled, _ in results:
        per_worker[pid] = per_worker.get(pid, 0) + compiled
    assert all(n <= 1 for n in per_worker.values())


# --- ignore files ----------------------------------------------------------------

def test_private_folder_is_in_both_ignore_files():
    docker = open(os.path.join(CRAWLER_DIR, ".dockerignore")).read().split()
    assert "rules-private/" in docker
    git = os.path.join(os.path.dirname(CRAWLER_DIR), ".gitignore")
    if not os.path.exists(git):  # the test container mounts crawler/ only
        pytest.skip("repository .gitignore not mounted")
    assert "rules-private/" in open(git).read().split()
