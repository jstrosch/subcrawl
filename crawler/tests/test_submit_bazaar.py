# submit.py bazaar: uploads the stored bytes on Josh's say. APIs are faked.
import datetime
import hashlib
import json

import pytest

import submit
from utils import Candidate, ensure_tables

FILE = b"MZ\x90\x00 fake payload for upload tests"
SHA = hashlib.sha256(FILE).hexdigest()
DOTNET = "pe32 executable (console) intel 80386 mono/.net assembly, for ms windows"


class _Resp:
    def __init__(self, data, status=200):
        self._data, self.status_code = data, status

    def json(self):
        return self._data


@pytest.fixture
def env(tmp_path, monkeypatch):
    ensure_tables()
    Candidate.delete().execute()
    (tmp_path / SHA).write_bytes(FILE)
    cfg = {"candidates": {"folder": str(tmp_path)},
           "crawler": {"pe_magics": ["pe32"], "office_magics": []}}
    monkeypatch.setattr(submit, "load_config", lambda: cfg)
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "abuse-test-key")
    calls = []
    answers = {"get_info": {"query_status": "hash_not_found"},
               "url": {"query_status": "ok", "urlhaus_reference": "https://urlhaus.abuse.ch/url/1/"},
               "upload": {"query_status": "inserted"}}

    def fake_post(url, headers=None, timeout=None, data=None, files=None):
        kind = "url" if url == submit.URLHAUS_URL_API else ("upload" if files else "get_info")
        calls.append({"kind": kind, "headers": headers, "data": data, "files": files})
        return _Resp(answers[kind])

    monkeypatch.setattr(submit.requests, "post", fake_post)
    Candidate.create(sha256=SHA, file_type=DOTNET, size=len(FILE),
                     urls=json.dumps(["http://h.test/a.exe"]), urlhaus="found")
    return {"calls": calls, "answers": answers, "folder": tmp_path}


def _cand():
    return Candidate.get(Candidate.sha256 == SHA)


def test_upload_sends_stored_bytes_tags_and_reference(env):
    assert submit.main(["bazaar", SHA[:10], "--tag", "HackTool", "--tag", "exe"]) == 0
    upload = [c for c in env["calls"] if c["kind"] == "upload"][0]
    assert upload["headers"] == {"Auth-Key": "abuse-test-key"}
    assert upload["files"]["file"] == (SHA, FILE)
    meta = json.loads(upload["data"]["json_data"])
    assert meta["tags"] == ["exe", ".NET", "MSIL", "HackTool"]  # file-type tags first, no repeats
    assert meta["delivery_method"] == "web_download" and meta["anonymous"] == 0
    assert meta["references"] == {"urlhaus": ["https://urlhaus.abuse.ch/url/1/"]}
    assert "hxxp://h[.]test/a.exe" in meta["context"]["comment"]
    assert _cand().status == "submitted"


def test_dry_run_sends_nothing(env, capsys):
    assert submit.main(["bazaar", SHA, "--dry-run"]) == 0
    assert "upload" not in [c["kind"] for c in env["calls"]]
    assert "Dry run" in capsys.readouterr().out
    assert _cand().status == "new"


def test_uploaded_meanwhile_is_marked_known(env):
    env["answers"]["get_info"] = {"query_status": "ok"}
    assert submit.main(["bazaar", SHA]) == 1
    assert "upload" not in [c["kind"] for c in env["calls"]]
    assert _cand().status == "known"


@pytest.mark.parametrize("change", ["skipped", "submitted", "old", "tampered", "bad_tag"])
def test_refused_without_sending(env, change):
    argv = ["bazaar", SHA]
    cand = _cand()
    if change in ("skipped", "submitted"):
        cand.status = change
        cand.save()
    elif change == "old":
        cand.first_seen = datetime.datetime(2020, 1, 1)
        cand.save()
    elif change == "tampered":
        (env["folder"] / SHA).write_bytes(FILE + b"x")
    else:
        argv += ["--tag", "bad/tag"]
    assert submit.main(argv) == 1
    assert "upload" not in [c["kind"] for c in env["calls"]]


def test_old_file_goes_with_force(env):
    cand = _cand()
    cand.first_seen = datetime.datetime(2020, 1, 1)
    cand.save()
    assert submit.main(["bazaar", SHA, "--force"]) == 0


def test_rejected_upload_stays_new(env, capsys):
    env["answers"]["upload"] = {"query_status": "user_blacklisted"}
    assert submit.main(["bazaar", SHA]) == 1
    assert "user_blacklisted" in capsys.readouterr().out
    assert _cand().status == "new"


OTHER = b"MZ\x90\x00 a second payload"
OTHER_SHA = hashlib.sha256(OTHER).hexdigest()


def _second(env, status="new"):
    (env["folder"] / OTHER_SHA).write_bytes(OTHER)
    Candidate.create(sha256=OTHER_SHA, file_type=DOTNET, size=len(OTHER),
                     urls=json.dumps(["http://g.test/b.exe"]), status=status)


def test_pending_sends_every_waiting_candidate(env, capsys):
    _second(env)
    assert submit.main(["bazaar", "--pending"]) == 0
    sent = [c["files"]["file"][0] for c in env["calls"] if c["kind"] == "upload"]
    assert sorted(sent) == sorted([SHA, OTHER_SHA])
    assert "2 inserted" in capsys.readouterr().out
    assert {c.status for c in Candidate.select()} == {"submitted"}


def test_pending_leaves_out_skipped(env):
    _second(env, status="skipped")
    assert submit.main(["bazaar", "--pending"]) == 0
    assert [c["files"]["file"][0] for c in env["calls"] if c["kind"] == "upload"] == [SHA]


def test_pending_dry_run_sends_nothing(env, capsys):
    _second(env)
    assert submit.main(["bazaar", "--pending", "--dry-run"]) == 0
    assert "upload" not in [c["kind"] for c in env["calls"]]
    assert "Dry run of 2 candidate(s): 2 dry run" in capsys.readouterr().out


def test_pending_carries_on_after_a_failure(env, capsys):
    _second(env)
    (env["folder"] / SHA).write_bytes(FILE + b"x")  # first one tampered
    assert submit.main(["bazaar", "--pending"]) == 1
    assert [c["files"]["file"][0] for c in env["calls"] if c["kind"] == "upload"] == [OTHER_SHA]
    assert "1 inserted, 1 refused" in capsys.readouterr().out


def test_hash_and_pending_are_exclusive(env):
    with pytest.raises(SystemExit):
        submit.main(["bazaar", SHA, "--pending"])


def test_status_records_when_a_submission_goes_public(env, capsys):
    assert submit.main(["bazaar", SHA]) == 0
    assert _cand().submitted_at is not None
    assert submit.main(["status"]) == 0  # still held: get_info says hash_not_found
    assert "not yet" in capsys.readouterr().out and _cand().published_at is None

    env["answers"]["get_info"] = {"query_status": "ok", "data": [{"signature": "Lumma"}]}
    assert submit.main(["status"]) == 0
    assert "(Lumma)" in capsys.readouterr().out
    assert _cand().published_at is not None and _cand().signature == "Lumma"


def test_old_database_gets_the_new_columns(tmp_path):
    import sqlite3
    import subprocess
    import sys
    import os
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE candidate (id INTEGER PRIMARY KEY, sha256 VARCHAR(255) UNIQUE, "
                "file_type TEXT, size INTEGER, first_seen DATETIME, urls TEXT, labels TEXT, "
                "urlhaus VARCHAR(255), status VARCHAR(255), reason TEXT)")
    con.commit()
    con.close()
    subprocess.run([sys.executable, "-c", "from utils import ensure_tables; ensure_tables(); ensure_tables()"],
                   cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   env=dict(os.environ, SUBCRAWL_DB=str(path)), check=True)
    cols = {r[1] for r in sqlite3.connect(path).execute("PRAGMA table_info(candidate)")}
    assert {"submitted_at", "published_at", "signature"} <= cols


def test_saved_tags_are_sent_and_screenconnect_is_held(env, capsys):
    cand = _cand()
    cand.tags = json.dumps(["msi", "ScreenConnect"])
    cand.save()
    _second(env)
    assert submit.main(["bazaar", "--pending"]) == 0
    out = capsys.readouterr().out
    assert "Held: ScreenConnect" in out and "1 held, 1 inserted" in out
    assert [c["files"]["file"][0] for c in env["calls"] if c["kind"] == "upload"] == [OTHER_SHA]

    assert submit.main(["bazaar", SHA]) == 0  # by number or hash it still goes
    meta = json.loads([c for c in env["calls"] if c["kind"] == "upload"][-1]["data"]["json_data"])
    assert meta["tags"] == ["msi", "ScreenConnect"]


def _third(env, tags, url="http://g.test/c"):
    data = b"MZ third " + url.encode()
    sha = hashlib.sha256(data).hexdigest()
    (env["folder"] / sha).write_bytes(data)
    return Candidate.create(sha256=sha, file_type="ascii text", size=len(data),
                            urls=json.dumps([url]), tags=json.dumps(tags))


def _sent(env):
    return [c["files"]["file"][0] for c in env["calls"] if c["kind"] == "upload"]


def test_pending_by_type_leaves_the_rest_queued(env):
    ps1 = _third(env, ["ps1"])
    exe = _third(env, ["exe"], url="http://g.test/d.exe")
    assert submit.main(["bazaar", "--pending", "--type", "exe"]) == 0
    # The first candidate is .NET, tagged exe from its file type, so it goes too.
    assert sorted(_sent(env)) == sorted([SHA, exe.sha256])
    assert Candidate.get_by_id(ps1.id).status == "new"


def test_skip_by_type_and_host_keeps_the_reason_and_unskip(env, capsys):
    js1 = _third(env, ["js"])
    js2 = _third(env, ["js"], url="http://other.test/x.js")
    assert submit.main(["skip", "--pending", "--type", "js", "--host", "g.test", "--reason", "library"]) == 0
    assert Candidate.get_by_id(js1.id).status == "skipped"
    assert Candidate.get_by_id(js1.id).reason == "library"
    assert Candidate.get_by_id(js2.id).status == "new"

    assert submit.main(["unskip", str(js1.id)]) == 0
    back = Candidate.get_by_id(js1.id)
    assert back.status == "new" and "was skipped: library" in back.reason


def test_skip_pending_needs_a_filter(env):
    assert submit.main(["skip", "--pending", "--reason", "x"]) == 1
    assert _cand().status == "new"


def test_list_filters_and_groups_by_host(env, capsys):
    _third(env, ["elf", "mips"], url="http://b.test/bins/bot_mips")
    assert submit.main(["list", "--type", "elf"]) == 0
    out = capsys.readouterr().out
    assert "b.test  (1 file: --host-of " in out and "elf mips" in out and "h.test" not in out


def test_rmm_tools_are_held(env, capsys):
    _third(env, ["msi", "AnyDesk"])
    assert submit.main(["bazaar", "--pending"]) == 0
    assert "Held: AnyDesk" in capsys.readouterr().out


def test_host_of_and_host_prefix(env, capsys):
    a = _third(env, ["elf"], url="http://144.31.225.17/bins/a")
    b = _third(env, ["elf"], url="http://144.31.225.17/bins/b")
    _third(env, ["elf"], url="http://144.32.1.1/x")
    assert submit.main(["bazaar", "--pending", "--host-of", str(a.id)]) == 0
    assert sorted(_sent(env)) == sorted([a.sha256, b.sha256])

    env["calls"].clear()
    assert submit.main(["skip", "--pending", "--host", "144.32", "--reason", "x"]) == 0
    assert Candidate.get(Candidate.urls.contains("144.32.1.1")).status == "skipped"

    capsys.readouterr()
    assert submit.main(["list", "--host", "144.3"]) == 1  # matches two hosts
    assert "matches several hosts" in capsys.readouterr().err
    assert submit.main(["bazaar", "--pending", "--host-of", "999"]) == 1
    assert submit.main(["list", "--host", "144.31", "--host-of", str(a.id)]) == 1
    assert _sent(env) == []


def test_unexpected_check_answer_sends_nothing(env):
    env["answers"]["get_info"] = {"query_status": "no_api_key"}
    assert submit.main(["bazaar", SHA]) == 1
    assert _sent(env) == [] and _cand().status == "new"


# Batch B (20 Dec): dry runs record nothing; a retried upload that meets file_already_known
# is not claimed as ours or as someone else's; --tag is kept on the candidate.

def test_dry_run_does_not_record_known(env):
    env["answers"]["get_info"] = {"query_status": "ok"}
    submit.main(["bazaar", SHA, "--dry-run"])
    assert _cand().status == "new" and "upload" not in [c["kind"] for c in env["calls"]]


def test_retried_upload_already_known_is_unconfirmed(env, monkeypatch, capsys):
    monkeypatch.setattr(submit, "_sleep", lambda s: None)
    real = submit.requests.post
    first = [True]

    def flaky(url, headers=None, timeout=None, data=None, files=None):
        if files and first[0]:  # the first upload try gets a 503 (it may still have landed)
            first[0] = False
            return _Resp({}, status=503)
        return real(url, headers=headers, timeout=timeout, data=data, files=files)
    monkeypatch.setattr(submit.requests, "post", flaky)
    env["answers"]["upload"] = {"query_status": "file_already_known"}
    assert submit.main(["bazaar", SHA]) == 1
    assert _cand().status == "known" and _cand().reason.startswith("unconfirmed")
    assert "Not confirmed" in capsys.readouterr().out


def test_already_known_without_retry_stays_known(env):
    env["answers"]["upload"] = {"query_status": "file_already_known"}
    submit.main(["bazaar", SHA])
    assert _cand().status == "known" and _cand().reason == "file_already_known at upload"


def test_tag_is_kept_on_the_candidate_but_not_on_a_dry_run(env):
    assert submit.main(["bazaar", SHA, "--tag", "Remcos", "--dry-run"]) == 0
    assert "Remcos" not in json.loads(_cand().tags or "[]")
    assert submit.main(["bazaar", SHA, "--tag", "Remcos"]) == 0
    assert "Remcos" in json.loads(_cand().tags)
