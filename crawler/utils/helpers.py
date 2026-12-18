# © Copyright 2021 HP Development Company, L.P.
import csv
import hashlib
import os
import re
import sys
import time
from urllib.parse import quote, urlparse

import requests

# Environment variables holding secrets that must never reach logs or errors.
SECRET_ENV_VARS = ("ABUSECH_AUTH_KEY", "SUBCRAWL_ES_API_KEY", "VIRUSTOTAL_API_KEY")
URLHAUS_EXPORT = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
# abuse.ch regenerates the export every 5 minutes and asks not to fetch it more often.
URLHAUS_CACHE_SECONDS = 300
_urlhaus_cache = {"time": None, "rows": []}

class SubCrawlHelpers:

    def get_sha256(data):
        hash_object = hashlib.sha256(data)
        return hash_object.hexdigest()

    @staticmethod
    def save_sample(folder, sha256, content):
        """Store a sample under its SHA-256; never leaves a half-written file under that name."""
        path = os.path.join(folder, sha256)
        if os.path.exists(path):
            return path
        tmp = path + ".part"
        with open(tmp, "wb") as f:
            f.write(content)
        os.chmod(tmp, 0o640)
        os.replace(tmp, path)
        return path

    def save_content(file_name, data):
        with open(file_name, "wb") as file:
            file.write(data)

    def defang_url(url):
        parsed_url = urlparse(url)
        last_dot = parsed_url.netloc.rindex('.')
        defanged = parsed_url.netloc[0:last_dot] + '[.]' + parsed_url.netloc[last_dot + 1:]
        return url.replace(parsed_url.netloc, defanged).replace('http', 'hxxp')

    def get_config(cfg, collection, key):
        try:
            return cfg[collection][key]
        except Exception as e:
            sys.exit("[ENGINE] Error loading configuration: "
                     + collection + " : " + key)

    def redact(text):
        """Replace any secret from SECRET_ENV_VARS (plain or URL-encoded) with ***."""
        text = str(text)
        for name in SECRET_ENV_VARS:
            value = os.environ.get(name)
            if value:
                for form in {value, quote(value, safe="")}:
                    text = text.replace(form, "***")
        return text

    def parse_urlhaus_csv(text, warn):
        """Parse a URLhaus CSV export into dict rows; the last leading comment line is the header."""
        lines = text.splitlines()
        if not lines or lines[0].lstrip().startswith("<"):
            warn("Export is not CSV (empty or HTML)")
            return []
        start = 0
        while start + 1 < len(lines) and lines[start + 1].startswith("#"):
            start += 1
        header = lines[start].lstrip("# ")
        body = [l for l in lines[start + 1:] if l and not l.startswith("#")]
        rows = list(csv.DictReader([header] + body))
        if rows and "url" not in rows[0]:
            warn("Export has no url column")
            return []
        return rows

    def fetch_urlhaus_recent(logger=None):
        """Return rows of the recent URLhaus export, or [] on any failure. Never raises.
        The Auth-Key is part of the URL, so the URL is never logged and errors are redacted."""
        def warn(msg):
            msg = "[URLHAUS] " + SubCrawlHelpers.redact(msg)
            logger.warning(msg) if logger else print(msg)

        key = os.environ.get("ABUSECH_AUTH_KEY")
        if not key:
            warn("ABUSECH_AUTH_KEY not set, skipping the URLhaus export")
            return []
        now = time.monotonic()
        if _urlhaus_cache["time"] is not None and now - _urlhaus_cache["time"] < URLHAUS_CACHE_SECONDS:
            return _urlhaus_cache["rows"]
        _urlhaus_cache["time"] = now  # failures count too, so a dead endpoint isn't retried every batch
        _urlhaus_cache["rows"] = []
        try:
            r = requests.get(URLHAUS_EXPORT.format(key=quote(key, safe="")), timeout=60)
            r.raise_for_status()
            _urlhaus_cache["rows"] = SubCrawlHelpers.parse_urlhaus_csv(r.content.decode("utf-8", errors="replace"), warn)
            return _urlhaus_cache["rows"]
        except Exception as e:
            warn("Could not download the recent export: " + str(e))
            return []
