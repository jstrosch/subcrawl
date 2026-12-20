# Smoke test: run SubCrawl end to end against a fake site on 127.0.0.1.
# No external network access. The "executable" is a bare PE header with no
# code, just enough for libmagic to classify it.
import http.server
import os
import struct
import subprocess
import sys
import threading

import pytest

CRAWLER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fake_pe():
    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40)
    coff = b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x14C, 0, 0, 0, 0, 0xE0, 0x0102)
    opt = struct.pack("<H", 0x10B) + b"\x00" * 66 + struct.pack("<H", 3) + b"\x00" * (0xE0 - 70)
    return dos + coff + opt


PAGES = {
    "/files/": (
        "text/html",
        b"<html><head><title>Index of /files/</title></head><body>"
        b'<a href="?C=N;O=D">Name</a> <a href="sample.exe">sample.exe</a> '
        b'<a href="welcome.html">welcome.html</a></body></html>',
    ),
    "/files/sample.exe": ("application/octet-stream", _fake_pe()),
    "/files/welcome.html": (
        "text/html",
        b"<html><head><title>Apache2 Ubuntu Default Page: It works</title></head>"
        b"<body>This is the default page for apache2.</body></html>",
    ),
}


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        page = PAGES.get(self.path)
        if page is None:
            self.send_error(404)
            return
        content_type, body = page
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def fake_site():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield "http://127.0.0.1:%d" % server.server_address[1]
    server.shutdown()


def test_crawl_finds_open_directory_payload_and_yara_hit(fake_site, tmp_path):
    url_file = tmp_path / "urls.txt"
    url_file.write_text(fake_site + "/files/index.html\n")

    result = subprocess.run(
        [sys.executable, "subcrawl.py", "-f", str(url_file),
         "-p", "PayloadProcessing,YARAProcessing", "-s", "ConsoleStorage",
         "--allow-private"],
        cwd=CRAWLER_DIR, capture_output=True, text=True, timeout=180,
        # The image's code folder is read-only; the log goes where SUBCRAWL_LOG says.
        env={**os.environ, "SUBCRAWL_LOG": str(tmp_path / "subcrawl.log")},
    )
    output = result.stdout + result.stderr

    assert result.returncode == 0, output
    assert "Loaded processing module: YARAProcessing" in (tmp_path / "subcrawl.log").read_text()
    assert "Loaded processing module: PayloadProcessing" in output
    assert "Loaded processing module: YARAProcessing" in output
    # The open directory was followed to the file it lists.
    assert "[RESULT] PE file" in output, output
    assert "/files/sample.exe" in output, output
    # The page behind the second link matched a YARA rule.
    assert "default_page_apache" in output, output
