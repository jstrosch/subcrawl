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


def _expand(engine, **over):
    exp = {"max_guesses": 60, "folders": ["bins", "files"], "ports": [], "numbered": 0, "connect_timeout": 1}
    exp.update(over)
    engine.process_reached = {}
    return exp


def test_expand_follows_listings_and_records_other_pages(engine, site):
    site.pages["/bins/"] = _index("x86")
    site.pages["/bins/x86"] = b"\x7fELF fake"
    site.pages["/files/"] = b"<html><head><title>Welcome</title></head><body><a href='/a'>a</a></body></html>"
    result = engine.expand_host([site.base + "/seed.exe"], _expand(engine))
    entries = {e["url"].replace(site.base, ""): e for host in json.loads(result["scrape_data"]).values()
               for e in host}
    assert entries["/bins/"]["reached"] == "guess" and entries["/bins/x86"]["reached"] == "link"
    assert entries["/files/"]["reached"] == "guess"  # recorded, but not a listing: not followed
    assert "/a" not in site.requested


def test_expand_can_stop_when_every_path_answers_the_same(engine, site):
    page = b"<html><head><title>Parked</title></head><body>hi</body></html>"
    for path in ("/bins/", "/files/", "/x86/"):
        site.pages[path] = page
    result = engine.expand_host([site.base + "/seed.exe"],
                                _expand(engine, folders=["bins", "files", "x86"], stop_after_identical=2))
    assert "/x86/" not in site.requested
    second = [e for host in json.loads(result["scrape_data"]).values() for e in host
              if e["url"].endswith("/files/")][0]
    assert second["data"]["text"] == ""  # repeated body: URL, status and hash only


def test_expand_budget_counts_every_request(engine, site):
    site.pages["/bins/"] = _index("a", "b", "c", "d")
    for name in "abcd":
        site.pages["/bins/" + name] = b"x"
    engine.expand_host([site.base + "/seed.exe"], _expand(engine, max_guesses=3))
    assert len([p for p in site.requested if p.startswith("/bins/")]) == 3
    assert "/files/" not in site.requested


def test_expand_skips_closed_ports_and_known_folders(engine, site):
    engine.init_pages.append(site.base + "/bins/")  # already a seed folder
    exp = _expand(engine, ports=[1])  # nothing listens on port 1
    engine.expand_host([site.base + "/seed.exe"], exp)
    assert "/bins/" not in site.requested
    guesses = engine.guess_urls(site.base + "/seed.exe", dict(exp, numbered=2))
    assert ("http://127.0.0.1:1/", "port") in guesses and guesses[-1][0].endswith("/2/")


def test_listing_detection_beyond_index_of(engine):
    from bs4 import BeautifulSoup

    def listing(html):
        bs = BeautifulSoup(html, "html.parser")
        return engine.is_listing(bs.find("title"), bs, engine.process_cfg)
    assert listing("<title>Index of /bins</title><a href='a'>a</a>")
    assert listing("<title>1.2.3.4 - /files/</title><a href='a'>a</a>")  # IIS
    assert listing("<pre><a href='../'>Parent Directory</a><a href='x86'>x86</a></pre>")  # untitled
    assert not listing("<title>Shop</title><a href='/a'>a</a><a href='/b'>b</a>")


def test_served_payload_and_plan(engine):
    assert engine.served_payload([{"scrape_data": {"h": [{"modules": {"PayloadProcessing": {"x": 1}}}]}}])
    assert not engine.served_payload([{"scrape_data": '{"h": [{"modules": {}}]}'}])
    hosts, urls, guesses = engine.expand_plan({"h.test": ["http://h.test/a", "http://h.test/"]},
                                              {"folders": ["bins"], "ports": [8080], "numbered": 2,
                                               "max_guesses": 3})
    assert (hosts, urls, guesses) == (1, 2, 3)



def test_expand_runs_through_scrape_manager(engine, site):
    class PayloadProcessing:
        def process(self, url, content):
            return {"label": "ELF"} if content.startswith(b"\x7fELF") else {}
    site.pages["/seed"] = b"\x7fELF seed"
    site.pages["/bins/"] = _index("x86")
    site.pages["/bins/x86"] = b"\x7fELF other"
    cfg = dict(engine.process_cfg, expand=dict(_expand(engine), enabled=True))
    out = engine.scrape_manager(([site.base + "/seed"], cfg, [PayloadProcessing()],
                                 {site.base + "/seed": "seed"}, "test"))
    reached = {e["url"].replace(site.base, ""): e["reached"] for host in out["scrape_data"].values() for e in host}
    assert reached["/seed"] == "seed" and reached["/bins/"] == "guess" and reached["/bins/x86"] == "link"


def test_identical_listings_never_stop_guessing(engine, site):
    empty = _index()  # the same empty listing page for every folder
    for path in ("/bins/", "/files/", "/x86/"):
        site.pages[path] = empty
    engine.expand_host([site.base + "/seed.exe"], _expand(engine, folders=["bins", "files", "x86"]))
    assert "/x86/" in site.requested



def test_by_default_every_guess_is_tried(engine, site):
    engine.process_cfg["crawler"]["keep_body_max"] = 1000000  # bodies travel, so repeats can be stripped
    page = b"<html><head><title>Parked</title></head><body>hi</body></html>"
    for path in ("/bins/", "/files/", "/x86/"):
        site.pages[path] = page
    result = engine.expand_host([site.base + "/seed.exe"], _expand(engine, folders=["bins", "files", "x86"]))
    assert "/x86/" in site.requested
    texts = [e["data"]["text"] for host in json.loads(result["scrape_data"]).values() for e in host]
    assert texts.count("") == 2  # the repeats are stored without the body again
