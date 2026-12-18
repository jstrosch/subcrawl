# Connect-time public-address check for crawl requests (DNS rebinding).
import http.server
import socket
import threading

import pytest
import requests

from utils import safe_http


@pytest.fixture
def local_server():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Set-Cookie", "track=1; Path=/")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def test_loopback_is_refused_at_connect(local_server):
    with pytest.raises(requests.ConnectionError, match="non-public address 127.0.0.1"):
        safe_http.crawl_session().get("http://127.0.0.1:%d/" % local_server, timeout=5)


def test_allow_private_connects(local_server):
    assert safe_http.crawl_session(allow_private=True).get(
        "http://127.0.0.1:%d/" % local_server, timeout=5).text == "ok"


def test_rebinding_name_is_refused_at_connect(local_server, monkeypatch):
    # The pre-crawl check saw a public address; at connect time the name now
    # resolves to loopback. The connection must be refused.
    real = socket.getaddrinfo

    def fake(host, *a, **kw):
        if host == "rebind.test":
            return real("127.0.0.1", *a, **kw)
        return real(host, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    with pytest.raises(requests.ConnectionError, match="non-public"):
        safe_http.crawl_session().get("http://rebind.test:%d/" % local_server, timeout=5)


def test_any_private_answer_blocks(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 80)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 80))])
    with pytest.raises(safe_http.BlockedAddress):
        safe_http.vetted_address("mixed.test", 80)


def test_public_address_is_returned(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **kw: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 80))])
    assert safe_http.vetted_address("public.test", 80) == "93.184.215.14"


def test_no_cookies_carried_between_hosts(local_server):
    s = safe_http.crawl_session(allow_private=True)
    s.get("http://127.0.0.1:%d/" % local_server, timeout=5)
    assert len(s.cookies) == 0
