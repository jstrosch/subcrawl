# submit.py add: files extracted by hand join the same review and upload path. APIs are faked.
import hashlib
import json

import pytest

import submit
from utils import Candidate, ensure_tables

PE = b"MZ" + b"\x00" * 200  # libmagic needs more than MZ; tagging is checked with a stubbed magic
SHA = hashlib.sha256(PE).hexdigest()


class _Resp:
    def __init__(self, data):
        self._data, self.status_code = data, 200

    def json(self):
        return self._data


@pytest.fixture
def env(tmp_path, monkeypatch):
    ensure_tables()
    Candidate.delete().execute()
    folder = tmp_path / "samples"
    cfg = {"candidates": {"folder": str(folder)},
           "crawler": {"pe_magics": ["pe32"], "office_magics": []}}
    monkeypatch.setattr(submit, "load_config", lambda: cfg)
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "abuse-test-key")

    class FakeMagic:
        @staticmethod
        def from_buffer(content):
            return "PE32 executable (GUI) Intel 80386, for MS Windows"
    monkeypatch.setattr(submit, "magic", FakeMagic)
    calls = []

    def fake_post(url, headers=None, timeout=None, data=None, files=None):
        kind = "url" if url == submit.URLHAUS_URL_API else ("upload" if files else "get_info")
        calls.append({"kind": kind, "data": data})
        return _Resp({"get_info": {"query_status": "hash_not_found"}, "url": {"query_status": "no_results"},
                      "upload": {"query_status": "inserted"}}[kind])
    monkeypatch.setattr(submit.requests, "post", fake_post)
    src = tmp_path / "remcos.bin"
    src.write_bytes(PE)
    return {"folder": folder, "src": str(src), "calls": calls}


def test_add_stores_the_file_and_queues_it(env, capsys):
    assert submit.main(["add", env["src"], "--source", "stage 2 of a PS loader", "--tag", "Remcos"]) == 0
    cand = Candidate.get(Candidate.sha256 == SHA)
    assert cand.status == "new" and json.loads(cand.urls) == []
    assert json.loads(cand.tags) == ["exe", "Remcos"]
    assert (env["folder"] / SHA).read_bytes() == PE
    out = capsys.readouterr().out
    assert "Added [%d]" % cand.id in out
    assert submit.main(["list"]) == 0
    assert "added by hand" in capsys.readouterr().out


def test_adding_twice_keeps_one_record_with_both_notes(env, capsys):
    submit.main(["add", env["src"], "--source", "x"])
    assert submit.main(["add", env["src"], "--source", "y", "--tag", "Remcos"]) == 0
    assert "Already a candidate" in capsys.readouterr().out
    assert Candidate.select().count() == 1
    cand = Candidate.get(Candidate.sha256 == SHA)
    assert json.loads(cand.labels) == ["Source: x", "Source: y"]
    assert "Remcos" in json.loads(cand.tags)


def test_show_doesnt_claim_a_scan_for_a_hand_added_file(env, capsys):
    submit.main(["add", env["src"], "--source", "x", "--url", "http://h.test/a.exe"])
    cand = Candidate.get(Candidate.sha256 == SHA)
    assert submit.main(["show", str(cand.id)]) == 0
    out = capsys.readouterr().out
    assert "not checked yet" in out and "at scan" not in out


def test_upload_of_added_file_uses_the_source_as_comment(env):
    submit.main(["add", env["src"], "--source", "stage 2 of a PS loader", "--tag", "Remcos"])
    cand = Candidate.get(Candidate.sha256 == SHA)
    assert submit.main(["bazaar", str(cand.id), "--tag", "RAT"]) == 0
    sent = [c for c in env["calls"] if c["kind"] == "upload"]
    assert len(sent) == 1
    meta = json.loads(sent[0]["data"]["json_data"])
    assert meta["delivery_method"] == "other"
    assert meta["context"]["comment"] == "stage 2 of a PS loader; #subcrawl"
    assert meta["tags"] == ["exe", "Remcos", "RAT"]
    assert not [c for c in env["calls"] if c["kind"] == "url"]  # no URL, no URLhaus lookup


@pytest.mark.parametrize("extra", [["--source", "x", "--tag", "bad/tag"], ["--source", "x", "--url", "ftp://x.test/a"],
                                   ["--source", "   "], ["--source", "x" * 301]])
def test_bad_input_adds_nothing(env, extra):
    assert submit.main(["add", env["src"]] + extra) == 1
    assert Candidate.select().count() == 0


def test_host_of_a_hand_added_file_is_refused(env, capsys):
    submit.main(["add", env["src"], "--source", "x"])
    cand = Candidate.get(Candidate.sha256 == SHA)
    assert submit.main(["list", "--host-of", str(cand.id)]) == 1
    assert "added by hand" in capsys.readouterr().err


def test_source_is_kept_when_a_url_is_given(env):
    submit.main(["add", env["src"], "--source", "from a loader", "--url", "http://h.test/a.ps1"])
    cand = Candidate.get(Candidate.sha256 == SHA)
    assert submit.main(["bazaar", str(cand.id)]) == 0
    meta = json.loads([c for c in env["calls"] if c["kind"] == "upload"][0]["data"]["json_data"])
    assert meta["delivery_method"] == "web_download"
    assert meta["context"]["comment"] == "from a loader; Found at hxxp://h[.]test/a.ps1 by #subcrawl"


def test_list_shows_the_source_in_place_of_a_url(env, capsys):
    submit.main(["add", env["src"], "--source", "stage 2 of a PS loader", "--tag", "Remcos"])
    capsys.readouterr()
    submit.main(["list"])
    row = [line for line in capsys.readouterr().out.splitlines() if line.startswith("  [")][0]
    assert row.rstrip().endswith("stage 2 of a PS loader") and "(Source)" not in row


def test_list_columns_line_up_past_nine(env, capsys):
    for n in range(11):
        Candidate.create(sha256="%064x" % n, file_type="x", size=1, urls=json.dumps(["http://h.test/%d" % n]),
                         tags=json.dumps(["exe"]))
    submit.main(["list"])
    rows = [line for line in capsys.readouterr().out.splitlines() if line.startswith("  [")]
    assert len({line.index("new") for line in rows}) == 1


def test_yield_counts_per_source_and_way_reached(env, capsys):
    def cand(n, origin, status="new", published=False, urls=True):
        url = "http://h%d.test/a" % n
        Candidate.create(sha256="%064x" % (100 + n), size=1, status=status,
                         urls=json.dumps([url] if urls else []),
                         origins=json.dumps({url: origin} if origin else {}),
                         published_at=submit.utcnow() if published else None)
    cand(1, {"reached": "seed", "source": "urlhaus"}, "submitted", published=True)
    cand(2, {"reached": "seed", "source": "urlhaus"}, "known")
    cand(3, {"reached": "link", "source": "urlhaus"}, "submitted")
    cand(4, None)  # from before origins were recorded
    submit.main(["add", env["src"], "--source", "x"])
    capsys.readouterr()
    assert submit.main(["yield"]) == 0
    lines = {tuple(line.split()[:2]): line.split()[2:] for line in capsys.readouterr().out.splitlines()[1:6]
             if line.strip()}
    assert lines[("urlhaus", "seed")] == ["2", "1", "1", "1", "0", "0"]
    assert lines[("urlhaus", "link")] == ["1", "1", "0", "0", "0", "0"]
    assert lines[("unknown", "unknown")][0] == "1"
    assert lines[("manual", "manual")][0] == "1"


def test_crawled_file_noted_by_hand_keeps_its_crawl_origin(env, capsys):
    Candidate.create(sha256=SHA, size=len(PE), urls=json.dumps(["http://h.test/a.exe"]),
                     origins=json.dumps({"http://h.test/a.exe": {"reached": "seed", "source": "urlhaus"}}))
    submit.main(["add", env["src"], "--source", "unpacked by hand"])
    assert submit.origin_of(Candidate.get(Candidate.sha256 == SHA)) == ("urlhaus", "seed")
