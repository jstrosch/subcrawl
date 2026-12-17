# Offline checks that keys come from the environment and reach the right
# place. Network calls are replaced with fakes.
import json
import logging
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from processing import external_intel_processing as intel  # noqa: E402
from storage import elastic_storage, sqlite_storage  # noqa: E402
from utils import helpers  # noqa: E402

LOG = logging.getLogger("test")


class _Resp:
    def __init__(self, body):
        self.text = json.dumps(body)
        self.content = self.text.encode()


class _FakeIndices:
    def exists(self, index):
        return True


class _FakeES:
    calls = []

    def __init__(self, *args, **kwargs):
        _FakeES.calls.append((args, kwargs))
        self.indices = _FakeIndices()


def test_elastic_client_uses_url_key_and_ca(monkeypatch):
    monkeypatch.setenv("SUBCRAWL_ES_API_KEY", "es-test-key")
    monkeypatch.setattr(elastic_storage, "Elasticsearch", _FakeES)
    cfg = {"elasticsearch": {"url": "https://10.0.0.5:9200", "ca_cert": "certs/http_ca.crt",
                             "index": "subcrawl", "archive_response_content": False,
                             "archive_log_location": "log/"}}
    elastic_storage.ElasticStorage(cfg, LOG)
    args, kwargs = _FakeES.calls[-1]
    assert args == ("https://10.0.0.5:9200",)
    assert kwargs["api_key"] == "es-test-key"
    assert kwargs["ca_certs"] == "certs/http_ca.crt"


def _intel(submit):
    cfg = {"external_intel": {"vt_api": "<NOT SET>", "submit_urlhaus": submit,
                              "submit_bazaar": False},
           "crawler": {"pe_magics": ["pe32"], "office_magics": []}}
    return intel.ExternalIntelProcessing(cfg, LOG)


def test_abusech_key_sent_on_lookup_and_submit(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "abuse-test-key")
    posts = []

    def fake_post(url, **kwargs):
        posts.append((url, kwargs))
        return _Resp({"query_status": "no_results"})

    monkeypatch.setattr(intel.requests, "post", fake_post)
    _intel(True).check_urlhaus("0" * 64, "http://example.test/a.exe", ["exe"])

    assert [p[0] for p in posts] == [intel.ExternalIntelProcessing.urlhaus_api_url,
                                     intel.ExternalIntelProcessing.urlhaus_api_submit]
    for _, kwargs in posts:
        assert kwargs["headers"]["Auth-Key"] == "abuse-test-key"
        assert kwargs["timeout"] > 0
        assert kwargs.get("verify", True) is True
    assert "token" not in posts[1][1]["json"]


def test_no_key_disables_abusech(monkeypatch):
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    proc = _intel("<NOT SET>")
    assert proc.urlhaus_api is None and proc.bazaar_api is None
    assert proc.submit_urlhaus is False


def test_sqlite_survives_urlhaus_fetch_failure(monkeypatch, caplog):
    def boom(*args, **kwargs):
        raise ConnectionError("offline")

    monkeypatch.setenv("ABUSECH_AUTH_KEY", "abuse-test-key")
    monkeypatch.setitem(helpers._urlhaus_cache, "time", None)
    monkeypatch.setattr(helpers.requests, "get", boom)
    cfg = {"crawler": {}}
    with caplog.at_level(logging.WARNING):
        sqlite_storage.SqliteStorage(cfg, LOG).store_result({})
    assert "Could not download the recent export" in caplog.text


def test_intel_failure_does_not_raise(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "abuse-test-key")

    def slow(*args, **kwargs):
        raise TimeoutError("abuse.ch timed out")

    monkeypatch.setattr(intel.requests, "post", slow)
    pe = b"MZ" + b"\x00" * 58 + b"\x40\x00\x00\x00"
    monkeypatch.setattr(intel.magic, "from_buffer", lambda c: "PE32 executable (GUI) Intel 80386")
    assert _intel(False).process("http://example.test/a.exe", pe) == {}
