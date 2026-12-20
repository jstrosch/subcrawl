# submit.py urlhaus: payload URLs URLhaus doesn't list, checked live, sent once. APIs are faked.
import hashlib
import json

import pytest

import submit
from utils import Candidate, ensure_tables

FILE = b"\x7fELF fake payload for urlhaus tests"
SHA = hashlib.sha256(FILE).hexdigest()
ELF = "elf 32-bit lsb executable, mips"


class _Resp:
    def __init__(self, data, status=200, text=""):
        self._data, self.status_code, self.text = data, status, text

    def json(self):
        return self._data


@pytest.fixture
def env(monkeypatch):
    ensure_tables()
    Candidate.delete().execute()
    cfg = {"candidates": {"folder": "/nonexistent"}, "crawler": {"pe_magics": [], "office_magics": []}}
    monkeypatch.setattr(submit, "load_config", lambda: cfg)
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "abuse-test-key")
    state = {"calls": [], "listed": set(), "live": {"http://h.test/bins/x", "http://h.test/a"}, "fail": None}

    def fake_post(url, headers=None, timeout=None, data=None, json=None):
        if url == submit.URLHAUS_URL_API:
            state["calls"].append(("lookup", data["url"]))
            if state["fail"] == data["url"]:
                return _Resp({"query_status": "invalid_url"})
            return _Resp({"query_status": "ok" if data["url"] in state["listed"] else "no_results"})
        assert url == submit.URLHAUS_SUBMIT_API and headers == {"Auth-Key": "abuse-test-key"}
        state["calls"].append(("submit", json))
        return _Resp(None, text="inserted")

    monkeypatch.setattr(submit.requests, "post", fake_post)
    monkeypatch.setattr(submit, "still_serving", lambda url, cand: url in state["live"])
    return state


def _make(urls, origins):
    return Candidate.create(sha256=SHA, file_type=ELF, size=len(FILE), urls=json.dumps(urls),
                            origins=json.dumps(origins), tags=json.dumps(["elf", "mips"]))


def _sent(env):
    return [c[1]["submission"][0]["url"] for c in env["calls"] if c[0] == "submit"]


def test_submits_unlisted_live_url_with_tags_once(env):
    _make(["http://h.test/a"], {"http://h.test/a": {"reached": "seed", "urlhaus": "not listed"}})
    assert submit.main(["urlhaus", "1", "--tag", "Mirai"]) == 0
    body = [c[1] for c in env["calls"] if c[0] == "submit"][0]
    assert body["anonymous"] == "0"
    assert body["submission"][0]["threat"] == "malware_download"
    assert body["submission"][0]["tags"] == ["elf", "mips", "Mirai"]
    origin = json.loads(Candidate.get().origins)["http://h.test/a"]
    assert origin["urlhaus"] == "submitted" and origin["urlhaus_answer"] == "inserted"
    env["calls"].clear()
    assert submit.main(["urlhaus", "1"]) == 0  # second run: already sent, no requests
    assert env["calls"] == []


def test_dry_run_checks_but_sends_nothing(env, capsys):
    _make(["http://h.test/a"], {})
    assert submit.main(["urlhaus", "1", "--dry-run"]) == 0
    assert _sent(env) == [] and ("lookup", "http://h.test/a") in env["calls"]
    assert "would send" in capsys.readouterr().out
    assert "urlhaus" not in json.loads(Candidate.get().origins).get("http://h.test/a", {})


def test_listed_down_and_guess_artefacts_are_not_sent(env):
    urls = ["http://h.test/a", "http://h.test/b", "http://h.test/bins/x", "http://h.test:8080/x",
            "http://h.test/known"]
    origins = {"http://h.test/bins/x": {"reached": "guess"}, "http://h.test:8080/x": {"reached": "port"},
               "http://h.test/known": {"urlhaus": "listed"}}
    env["listed"].add("http://h.test/a")
    _make(urls, origins)
    assert submit.main(["urlhaus", "1"]) == 0
    assert _sent(env) == []  # a: listed now; b: not serving; guesses: same file at several paths; known: listed
    assert json.loads(Candidate.get().origins)["http://h.test/a"]["urlhaus"] == "listed later"


def test_single_guess_on_a_host_is_sent(env):
    _make(["http://h.test/bins/x"], {"http://h.test/bins/x": {"reached": "guess"}})
    assert submit.main(["urlhaus", "1"]) == 0
    assert _sent(env) == ["http://h.test/bins/x"]


def test_failure_keeps_what_was_already_sent(env):
    _make(["http://h.test/a", "http://h.test/b"], {})
    env["fail"] = "http://h.test/b"
    assert submit.main(["urlhaus", "1"]) == 1
    assert json.loads(Candidate.get().origins)["http://h.test/a"]["urlhaus"] == "submitted"


def test_skipped_candidate_and_bad_tag_are_refused(env):
    cand = _make(["http://h.test/a"], {})
    assert submit.main(["urlhaus", "1", "--tag", "bad;tag"]) == 1
    cand.status, cand.reason = "skipped", "test"
    cand.save()
    assert submit.main(["urlhaus", "1"]) == 1
    assert _sent(env) == []


def test_still_serving_compares_the_file(monkeypatch):
    class _Raw:
        def __init__(self, body):
            self.body = body

        def read(self, n, decode_content=True):
            return self.body[:n]

    class _Session:
        def __init__(self, status, body):
            self.status, self.body = status, body

        def get(self, url, **kwargs):
            assert kwargs["allow_redirects"] is False
            r = _Resp(None, status=self.status)
            r.raw = _Raw(self.body)
            return r

        def close(self):
            pass

    cand = Candidate(sha256=SHA, size=len(FILE))
    for status, body, want in [(200, FILE, True), (200, b"other", False), (404, FILE, False)]:
        monkeypatch.setattr(submit, "crawl_session", lambda allow_private, s=status, b=body: _Session(s, b))
        assert submit.still_serving("http://h.test/a", cand) is want


def test_pending_takes_on_bazaar_urls_and_leaves_down_ones(env):
    _make(["http://h.test/a", "http://h.test/gone"],
          {"http://h.test/a": {"urlhaus": "not listed"}, "http://h.test/gone": {"urlhaus": "down"}})
    cand = Candidate.get()
    cand.status, cand.signature = "on-bazaar", "CoinMiner"
    cand.save()
    assert submit.main(["urlhaus", "--pending"]) == 0
    assert _sent(env) == ["http://h.test/a"]
    body = [c[1] for c in env["calls"] if c[0] == "submit"][0]
    assert body["submission"][0]["tags"] == ["elf", "mips", "CoinMiner"]


def test_not_serving_is_recorded_down(env):
    _make(["http://h.test/b"], {"http://h.test/b": {"urlhaus": "not listed"}})
    assert submit.main(["urlhaus", "1"]) == 0
    assert json.loads(Candidate.get().origins)["http://h.test/b"]["urlhaus"] == "down"


@pytest.fixture
def url_env(env, monkeypatch):
    env["bazaar"] = {"query_status": "ok", "data": [{"signature": "CoinMiner"}]}
    real = submit.requests.post

    def post(url, headers=None, timeout=None, data=None, json=None):
        if url == submit.BAZAAR_API:
            env["calls"].append(("bazaar", data["hash"]))
            return _Resp(env["bazaar"])
        return real(url, headers=headers, timeout=timeout, data=data, json=json)

    monkeypatch.setattr(submit.requests, "post", post)
    monkeypatch.setattr(submit, "fetch_once", lambda url, limit: (200, FILE) if url in env["live"] else (404, b""))
    return env


def test_url_sends_a_known_file_once_and_records_it(url_env):
    assert submit.main(["urlhaus", "--url", "http://h.test/a", "--tag", "xmrig"]) == 0
    assert _sent(url_env) == ["http://h.test/a"]
    body = [c[1] for c in url_env["calls"] if c[0] == "submit"][0]
    assert "CoinMiner" in body["submission"][0]["tags"] and "xmrig" in body["submission"][0]["tags"]
    cand = Candidate.get()
    assert cand.status == "on-bazaar" and json.loads(cand.origins)["http://h.test/a"]["urlhaus"] == "submitted"
    url_env["calls"].clear()
    assert submit.main(["urlhaus", "--url", "http://h.test/a"]) == 0
    assert _sent(url_env) == []


def test_url_refuses_unknown_files_dead_and_listed_urls(url_env):
    url_env["bazaar"] = {"query_status": "hash_not_found"}
    assert submit.main(["urlhaus", "--url", "http://h.test/a"]) == 1
    assert submit.main(["urlhaus", "--url", "http://h.test/dead"]) == 1
    url_env["listed"].add("http://h.test/x")
    assert submit.main(["urlhaus", "--url", "http://h.test/x"]) == 0
    assert submit.main(["urlhaus", "--url", "ftp://h.test/a"]) == 1
    assert _sent(url_env) == [] and Candidate.select().count() == 0


def test_url_dry_run_records_nothing(url_env):
    assert submit.main(["urlhaus", "--url", "http://h.test/a", "--dry-run"]) == 0
    assert _sent(url_env) == [] and Candidate.select().count() == 0


def test_skip_queue_urlhaus_skips_urls_only_and_unskip_restores(env, capsys):
    _make(["http://h.test/a", "http://h.test/b"],
          {"http://h.test/a": {"urlhaus": "not listed"}, "http://h.test/b": {"urlhaus": "submitted"}})
    assert submit.main(["skip", "--queue", "urlhaus", "--reason", "not sending"]) == 0
    cand = Candidate.get()
    origins = json.loads(cand.origins)
    assert cand.status == "new"  # the file stays in the MalwareBazaar queue
    assert origins["http://h.test/a"]["urlhaus"] == "skipped" and origins["http://h.test/b"]["urlhaus"] == "submitted"
    assert submit.main(["urlhaus", "--pending"]) == 0 and _sent(env) == []
    assert submit.main(["list"]) == 0
    assert "0 URL(s) waiting" in capsys.readouterr().out
    assert submit.main(["unskip", "1"]) == 0
    assert json.loads(Candidate.get().origins)["http://h.test/a"]["urlhaus"] == "not listed"


def test_skip_queue_bazaar_needs_no_filter(env):
    _make(["http://h.test/a"], {})
    assert submit.main(["skip", "--queue", "bazaar", "--reason", "not sending"]) == 0
    assert Candidate.get().status == "skipped"


def test_answer_other_than_inserted_stays_waiting(env, monkeypatch, capsys):
    _make(["http://h.test/a"], {"http://h.test/a": {"urlhaus": "not listed"}})
    real = submit.requests.post

    def post(url, headers=None, timeout=None, data=None, json=None):
        if url == submit.URLHAUS_SUBMIT_API:
            return _Resp(None, text="invalid_url")
        return real(url, headers=headers, timeout=timeout, data=data, json=json)

    monkeypatch.setattr(submit.requests, "post", post)
    assert submit.main(["urlhaus", "1"]) == 1
    origin = json.loads(Candidate.get().origins)["http://h.test/a"]
    assert origin["urlhaus"] == "not listed" and origin["urlhaus_answer"] == "invalid_url"
    assert "NOT TAKEN" in capsys.readouterr().out


def test_list_groups_urls_under_their_file(env, capsys):
    _make(["http://h.test/a", "http://h.test:8080/a"],
          {"http://h.test/a": {"urlhaus": "not listed", "reached": "link"},
           "http://h.test:8080/a": {"urlhaus": "not listed", "reached": "link"}})
    assert submit.main(["list"]) == 0
    out = capsys.readouterr().out.split("URLs for URLhaus")[1]
    assert out.count("[1]") == 1 and "hxxp://h[.]test/a" in out and "hxxp://h[.]test:8080/a" in out
    assert "2 URL(s) waiting" in out


# Batch B (20 Dec): dry runs record nothing; skip --host only skips that host's URLs;
# --tag is kept on the candidate.

def test_dry_run_records_neither_listed_nor_down(env, capsys):
    env["listed"].add("http://h.test/a")
    _make(["http://h.test/a", "http://h.test/b"], {"http://h.test/a": {"urlhaus": "not listed"},
                                                    "http://h.test/b": {"urlhaus": "not listed"}})
    before = Candidate.get().origins
    submit.main(["urlhaus", "1", "--dry-run"])
    assert Candidate.get().origins == before
    assert "not recorded" in capsys.readouterr().out


def test_skip_host_only_skips_that_hosts_urls(env):
    _make(["http://h.test/a", "http://o.test/b"], {"http://h.test/a": {"urlhaus": "not listed"},
                                                    "http://o.test/b": {"urlhaus": "not listed"}})
    assert submit.main(["skip", "--queue", "urlhaus", "--host", "o.test", "--reason", "probe"]) == 0
    origins = json.loads(Candidate.get().origins)
    assert origins["http://o.test/b"]["urlhaus"] == "skipped"
    assert origins["http://h.test/a"]["urlhaus"] == "not listed"


def test_urlhaus_tag_is_kept_on_the_candidate(env):
    _make(["http://h.test/a"], {"http://h.test/a": {"urlhaus": "not listed"}})
    assert submit.main(["urlhaus", "1", "--tag", "Mirai"]) == 0
    assert "Mirai" in json.loads(Candidate.get().tags)
