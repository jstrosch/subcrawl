# Crawl limits, tested in-process against a fake site on 127.0.0.1.
# No external network access.
import copy
import http.server
import importlib
import json
import os
import sys
import threading
import time

import pytest

CRAWLER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIG = 50 * 1024 * 1024  # far more than a small cap should ever read
CHUNK = b"\x00" * 65536


def _index(*links):
    body = "<html><head><title>Index of /</title></head><body>"
    body += "".join('<a href="%s">%s</a>' % (l, l) for l in links)
    return body.encode() + b"</body></html>"


class _Site:
    def __init__(self):
        self.requested = []
        self.sent = {}
        self.pages = {}

    def handler(site):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                site.requested.append(self.path)
                if self.path.startswith("/big"):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    if self.path == "/big-with-length":
                        self.send_header("Content-Length", str(BIG))
                    self.end_headers()
                    sent = 0
                    try:
                        while sent < BIG:
                            self.wfile.write(CHUNK)
                            sent += len(CHUNK)
                    except OSError:
                        pass
                    site.sent[self.path] = sent
                    return
                if self.path == "/drip":
                    # One byte every 0.2 s: never trips a socket timeout, never ends.
                    self.send_response(200)
                    self.end_headers()
                    try:
                        for _ in range(300):
                            self.wfile.write(b"x")
                            self.wfile.flush()
                            time.sleep(0.2)
                    except OSError:
                        pass
                    return
                body = site.pages.get(self.path)
                if body is None:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass
        return H


@pytest.fixture
def engine(monkeypatch):
    monkeypatch.chdir(CRAWLER_DIR)
    monkeypatch.syspath_prepend(CRAWLER_DIR)
    sc = importlib.import_module("subcrawl")
    cfg = copy.deepcopy(sc.global_cfg)
    cfg["crawler"].update({"http_max_size": 100000, "per_host_delay": 0,
                           "allow_private_targets": True, "host_max_crawl_depth": 2})
    sc.process_cfg = cfg
    sc.process_processing_modules = []
    sc.crawl_pages.clear()
    sc.init_pages.clear()
    sc.host_checks.clear()
    sc.crawl_http = None
    return sc


@pytest.fixture
def site():
    s = _Site()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), s.handler())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    s.base = "http://127.0.0.1:%d" % server.server_address[1]
    s.port = server.server_address[1]
    yield s
    server.shutdown()


def _data(result):
    return json.loads(result["scrape_data"])


@pytest.mark.parametrize("path", ["/big-with-length", "/big-no-length"])
def test_oversized_body_is_not_downloaded(engine, site, path):
    result = engine.scrape(site.base + path, [])
    assert _data(result) == {}
    # The server could not push the whole body: the client stopped reading.
    for _ in range(100):
        if path in site.sent:
            break
        time.sleep(0.05)
    assert site.sent.get(path, 0) < BIG // 2


def test_slow_drip_stops_at_download_timeout(engine, site):
    engine.process_cfg["crawler"]["http_download_timeout"] = 1
    start = time.monotonic()
    result = engine.scrape(site.base + "/drip", [])
    assert _data(result) == {}
    assert time.monotonic() - start < 5


def test_links_to_other_hosts_are_not_followed(engine, site):
    other = "http://localhost:%d/offhost.exe" % site.port
    site.pages["/files/"] = _index(other, "local.html")
    site.pages["/files/local.html"] = b"<html><head><title>x</title></head></html>"
    engine.scrape(site.base + "/files/", [])
    assert "/files/local.html" in site.requested
    assert "/offhost.exe" not in site.requested


def test_crawl_depth_is_enforced(engine, site):
    site.pages["/d0/"] = _index("d1/")
    site.pages["/d0/d1/"] = _index("d2/")
    site.pages["/d0/d1/d2/"] = _index("d3/")
    site.pages["/d0/d1/d2/d3/"] = _index()
    engine.scrape(site.base + "/d0/", [])
    assert "/d0/d1/d2/" in site.requested
    assert "/d0/d1/d2/d3/" not in site.requested


def test_skip_list_matches_domain_suffix(engine):
    cfg = engine.process_cfg
    cfg["crawler"]["skip_hosts"] = ["kernel.org"]
    assert "skip list" in engine.blocked_reason("https://mirrors.kernel.org/x.iso", cfg)
    assert "skip list" in engine.blocked_reason("https://kernel.org/", cfg)
    assert engine.blocked_reason("https://notkernel.org/", cfg) is None


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://10.1.2.3/", "http://192.168.1.10/",
                                 "http://169.254.169.254/", "http://[::1]/"])
def test_private_addresses_blocked_unless_allowed(engine, url):
    cfg = engine.process_cfg
    cfg["crawler"]["allow_private_targets"] = False
    assert "non-public" in engine.blocked_reason(url, cfg)
    engine.host_checks.clear()
    cfg["crawler"]["allow_private_targets"] = True
    assert engine.blocked_reason(url, cfg) is None


def test_blocked_host_is_never_requested(engine, site):
    engine.process_cfg["crawler"]["allow_private_targets"] = False
    site.pages["/files/"] = _index()
    engine.scrape(site.base + "/files/", [])
    assert site.requested == []


def test_entries_say_how_they_were_reached(engine, site, monkeypatch):
    site.pages["/files/"] = _index("local.html")
    site.pages["/files/local.html"] = b"<html><head><title>x</title></head></html>"
    monkeypatch.setattr(engine, "process_reached", {site.base + "/files/": "parent"})
    monkeypatch.setattr(engine, "process_source", "urlhaus")
    entries = [e for host in _data(engine.scrape(site.base + "/files/", [])).values() for e in host]
    got = {e["url"].rsplit("/", 1)[-1] or "files/": (e["reached"], e["source"]) for e in entries}
    assert got == {"files/": ("parent", "urlhaus"), "local.html": ("link", "urlhaus")}


def test_seed_file_label(engine):
    assert engine.seed_label("urls/urlhaus_2026-12-18.txt") == "urlhaus_2026-12-18"
    assert engine.seed_label(None) == "file"


def test_seed_lines_carry_their_source(engine):
    assert engine.read_seed("http://h.test/a.exe urlhaus\n", "file") == ("http://h.test/a.exe", "urlhaus")
    assert engine.read_seed("  http://h.test/a.exe  \n", "batch") == ("http://h.test/a.exe", "batch")
    assert engine.read_seed("\n", "batch") == ("", "batch")
    assert engine.source_label({"urlhaus", "otx"}, "file") == "otx+urlhaus"
    assert engine.source_label(None, "batch") == "batch"
