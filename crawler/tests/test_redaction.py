# The abuse.ch key sits in the URLhaus export URL. Plant a fake key, force
# failures whose errors carry that URL, and check the key never shows up.
import logging
import os
import subprocess
import sys

import pytest
import requests

CRAWLER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, CRAWLER_DIR)

from utils import helpers  # noqa: E402
from utils.helpers import SubCrawlHelpers  # noqa: E402
from utils.logger import SubCrawlLogger  # noqa: E402

KEY = "fake-abusech-key-0123456789abcdef"
ES_KEY = "fake-es-api-key-fedcba9876543210"

CSV = """################################################################
# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #
################################################################
#
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
"1","2026-11-28 10:00:00","http://bad.example/a.exe","online","","malware_download","exe,AgentTesla","https://urlhaus.abuse.ch/url/1/","someone"
"2","2026-11-28 10:01:00","http://bad2.example/b","offline","","malware_download","","https://urlhaus.abuse.ch/url/2/","someone"
# end of file
"""


@pytest.fixture(autouse=True)
def keys(monkeypatch):
    monkeypatch.setitem(helpers._urlhaus_cache, "time", None)
    monkeypatch.setenv("ABUSECH_AUTH_KEY", KEY)
    monkeypatch.setenv("SUBCRAWL_ES_API_KEY", ES_KEY)


class _Resp:
    def __init__(self, body, status=200):
        self.content = body.encode()
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError("%d Client Error for url: %s" % (self.status_code, self.url))


def test_csv_parser_reads_header_and_skips_comments():
    rows = SubCrawlHelpers.parse_urlhaus_csv(CSV, lambda m: None)
    assert [r["url"] for r in rows] == ["http://bad.example/a.exe", "http://bad2.example/b"]
    assert rows[0]["tags"] == "exe,AgentTesla"


def test_html_body_warns_and_returns_nothing():
    warnings = []
    rows = SubCrawlHelpers.parse_urlhaus_csv("<!DOCTYPE html><html>login</html>", warnings.append)
    assert rows == [] and "not CSV" in warnings[0]


def test_fetch_uses_key_in_url_but_never_logs_it(monkeypatch, caplog, capsys):
    seen = []

    def fake_get(url, **kwargs):
        seen.append(url)
        r = _Resp("", 403)
        r.url = url
        return r

    monkeypatch.setattr(helpers.requests, "get", fake_get)
    log = logging.getLogger("redaction-test")
    with caplog.at_level(logging.DEBUG):
        assert SubCrawlHelpers.fetch_urlhaus_recent(log) == []
        assert SubCrawlHelpers.fetch_urlhaus_recent() == []  # print path
    assert KEY in seen[0] and seen[0].endswith("/recent.csv")
    out = caplog.text + capsys.readouterr().out
    assert "403" in out and "***" in out
    assert KEY not in out


def test_connection_error_text_is_redacted(monkeypatch, caplog):
    def boom(url, **kwargs):
        raise requests.ConnectionError("Max retries exceeded with url: " + url)

    monkeypatch.setattr(helpers.requests, "get", boom)
    with caplog.at_level(logging.WARNING):
        SubCrawlHelpers.fetch_urlhaus_recent(logging.getLogger("redaction-test"))
    assert "Max retries" in caplog.text and KEY not in caplog.text


def test_subcrawl_logger_redacts_messages_and_tracebacks(tmp_path, capsys):
    log = SubCrawlLogger(str(tmp_path / "t.log"), "redact-test", logging.DEBUG).get_logger()
    log.info("plain %s and es %s", KEY, ES_KEY)
    try:
        raise RuntimeError("failed https://urlhaus-api.abuse.ch/v2/files/exports/%s/recent.csv" % KEY)
    except RuntimeError:
        log.exception("export failed")
    for handler in log.handlers:
        handler.flush()
    written = (tmp_path / "t.log").read_text() + capsys.readouterr().out
    assert "plain *** and es ***" in written and "RuntimeError" in written
    assert KEY not in written and ES_KEY not in written


def test_redact_covers_url_encoded_key(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "a+b/c=")
    assert SubCrawlHelpers.redact("x a%2Bb%2Fc%3D y a+b/c= z") == "x *** y *** z"


def test_feeder_never_prints_key():
    # The feeder imports Kafka at module level, so check its source instead of running it.
    src = open(os.path.join(CRAWLER_DIR, "input", "urlhaus.py")).read()
    assert "fetch_urlhaus_recent()" in src
    assert "print(e)" not in src


def test_elastic_error_shows_host_only(monkeypatch, caplog):
    from storage import elastic_storage

    def refuse(*args, **kwargs):
        raise ConnectionError("cannot reach https://user:%s@10.0.0.5:9200/x" % ES_KEY)

    monkeypatch.setattr(elastic_storage, "Elasticsearch", refuse)
    cfg = {"elasticsearch": {"url": "https://user:secret@10.0.0.5:9200/x", "ca_cert": "", "index": "s",
                             "archive_response_content": False, "archive_log_location": "log/"}}
    with caplog.at_level(logging.ERROR), pytest.raises(ConnectionError) as raised:
        elastic_storage.ElasticStorage(cfg, logging.getLogger("redaction-test"))
    assert "at 10.0.0.5:9200:" in caplog.text
    assert ES_KEY not in caplog.text and "secret" not in caplog.text
    assert ES_KEY not in str(raised.value) and raised.value.__cause__ is None


def test_export_fetched_at_most_once_per_cache_window(monkeypatch):
    calls = []

    def fake_get(url, **kwargs):
        calls.append(url)
        r = _Resp(CSV)
        r.url = url
        return r

    monkeypatch.setattr(helpers.requests, "get", fake_get)
    first = SubCrawlHelpers.fetch_urlhaus_recent()
    second = SubCrawlHelpers.fetch_urlhaus_recent()
    assert len(calls) == 1 and len(first) == 2 and second == first
