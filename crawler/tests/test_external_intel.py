# ExternalIntel lookups, offline: abuse.ch and VirusTotal are faked.
import pytest
import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from processing import external_intel_processing as intel  # noqa: E402
from storage.console_storage import ConsoleStorage  # noqa: E402
from utils import helpers  # noqa: E402

LOG = logging.getLogger("test")
PE = b"MZ" + b"\x00" * 62
PE_MAGIC = "PE32 executable (GUI) Intel 80386, for MS Windows"


class _Resp:
    def __init__(self, body, status_code=200):
        self.text = json.dumps(body)
        self.content = self.text.encode()
        self.status_code = status_code


def _intel(monkeypatch, magic_text=PE_MAGIC, cfg_extra=None):
    monkeypatch.setattr(intel.magic, "from_buffer", lambda c: magic_text)
    cfg = {"external_intel": {},
           "crawler": {"pe_magics": ["pe32"], "office_magics": ["microsoft excel"]}}
    cfg["external_intel"].update(cfg_extra or {})
    return intel.ExternalIntelProcessing(cfg, LOG)


def test_one_failing_service_keeps_the_other(monkeypatch, caplog):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)

    def fake_post(url, **kwargs):
        if url == intel.ExternalIntelProcessing.urlhaus_api_url:
            raise TimeoutError("urlhaus down")
        return _Resp({"query_status": "ok", "data": [{"signature": "AgentTesla"}]})

    monkeypatch.setattr(intel.requests, "post", fake_post)
    with caplog.at_level(logging.WARNING):
        res = _intel(monkeypatch).process("http://x.test/a.exe", PE)
    assert res["signature"] == "AgentTesla"
    assert res["matches"] == ["Bazaar: found (AgentTesla)", "URLhaus URL: listed"]
    assert "URLhaus file lookup failed" in caplog.text


def test_http_error_is_a_failed_lookup(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setattr(intel.requests, "post", lambda url, **kw: _Resp({}, status_code=401))
    assert _intel(monkeypatch).process("http://x.test/a.exe", PE) == {}


def test_same_file_is_looked_up_once(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    posts = []

    def fake_post(url, **kwargs):
        posts.append(url)
        miss = "hash_not_found" if url == intel.ExternalIntelProcessing.bazaar_api_url else "no_results"
        return _Resp({"query_status": miss})

    monkeypatch.setattr(intel.requests, "post", fake_post)
    proc = _intel(monkeypatch)
    first = proc.process("http://a.test/x.exe", PE)
    second = proc.process("http://b.test/y.exe", PE)
    # File checks (URLhaus by hash, Bazaar) once per file; the URL check once per URL.
    assert posts.count(intel.ExternalIntelProcessing.urlhaus_api_url) == 1
    assert posts.count(intel.ExternalIntelProcessing.bazaar_api_url) == 1
    assert posts.count(intel.ExternalIntelProcessing.urlhaus_url_api_url) == 2
    assert first["matches"] == ["URLhaus file: not found", "Bazaar: not found", "URLhaus URL: not listed"]
    assert second["url"] == "http://b.test/y.exe"


def test_virustotal_key_from_env_not_config(monkeypatch, caplog):
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-test-key")
    seen = []

    def fake_get(url, headers=None, **kwargs):
        seen.append(headers["x-apikey"])
        return _Resp({"data": {}})

    monkeypatch.setattr(intel.requests, "get", fake_get)
    with caplog.at_level(logging.WARNING):
        proc = _intel(monkeypatch, cfg_extra={"vt_api": "old-config-key"})
    assert "vt_api in config.yml is ignored" in caplog.text
    assert proc.process("http://x.test/a.exe", PE)["matches"] == ["VirusTotal: found"]
    assert seen == ["vt-test-key"]
    assert helpers.SubCrawlHelpers.redact("key=vt-test-key") == "key=***"


def test_office_tags_match_lowercase_magic(monkeypatch):
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    proc = _intel(monkeypatch)
    tags = lambda m: intel.payload_tags(proc.cfg, "http://x.test/f", b"", m)  # noqa: E731
    assert tags("composite document file v2 document, microsoft excel") == ["xls"]
    assert tags("ascii text") is None


def test_console_storage_prints_intel_result(capsys):
    result = {"x.test": [{"modules": {"ExternalIntelProcessing": {
        "hash": "ab" * 32, "url": "http://x.test/a.exe", "signature": None,
        "matches": ["URLhaus: not found"]}}}]}
    ConsoleStorage({}, LOG).store_result(result)
    out = capsys.readouterr().out
    assert "URLhaus: not found" in out and "ab" * 32 in out



def test_scan_never_submits(monkeypatch, caplog):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    posts = []

    def fake_post(url, **kwargs):
        posts.append(url)
        return _Resp({"query_status": "no_results"})

    monkeypatch.setattr(intel.requests, "post", fake_post)
    with caplog.at_level(logging.WARNING):
        proc = _intel(monkeypatch, cfg_extra={"submit_urlhaus": True, "submit_bazaar": True})
    assert "are ignored" in caplog.text
    proc.process("http://a.test/x.exe", PE)
    assert posts == [intel.ExternalIntelProcessing.urlhaus_api_url,
                     intel.ExternalIntelProcessing.bazaar_api_url,
                     intel.ExternalIntelProcessing.urlhaus_url_api_url]  # lookups only


@pytest.mark.parametrize("answer", ["no_api_key", "unknown_auth_key", "illegal_hash", None])
def test_unexpected_answers_are_failures_not_not_found(monkeypatch, answer):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.setattr(intel.requests, "post", lambda url, **kw: _Resp({"query_status": answer}))
    result = _intel(monkeypatch).process("http://a.test/x.exe", PE)
    assert not any("not found" in m for m in result.get("matches", []))



def test_url_listing_is_its_own_answer(monkeypatch):
    """URLhaus is about URLs: a file it has seen can still come from a URL it doesn't list."""
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    answers = {intel.ExternalIntelProcessing.urlhaus_api_url: {"query_status": "ok", "signature": "Mirai"},
               intel.ExternalIntelProcessing.bazaar_api_url: {"query_status": "hash_not_found"},
               intel.ExternalIntelProcessing.urlhaus_url_api_url: {"query_status": "no_results"}}
    monkeypatch.setattr(intel.requests, "post", lambda url, **kw: _Resp(answers[url]))
    res = _intel(monkeypatch).process("http://new.test/bins/x86", PE)
    assert res["matches"] == ["URLhaus file: found (Mirai)", "Bazaar: not found", "URLhaus URL: not listed"]
