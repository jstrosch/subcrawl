# Collects work for submit.py: payloads MalwareBazaar didn't have when scanned
# (file saved, for upload), and payloads it did have, served at a URL URLhaus
# doesn't list (no file saved: only the URL is new). Scanning never submits.
import base64
import json
import os

from utils import Candidate, SubCrawlHelpers, ensure_tables
from .default_storage import DefaultStorage

BAZAAR_NOT_FOUND = "Bazaar: not found"
URL_NOT_LISTED = "URLhaus URL: not listed"
ON_BAZAAR = "on-bazaar"  # status: MalwareBazaar had the file at scan; only its URL is for URLhaus


class CandidateStorage(DefaultStorage):

    def __init__(self, config, logger):
        self.cfg = config
        self.logger = logger
        self.folder = os.path.abspath((config.get("candidates") or {}).get("folder") or "samples")
        os.makedirs(self.folder, exist_ok=True)
        ensure_tables()
        if not os.environ.get("ABUSECH_AUTH_KEY"):
            self.logger.warning("[CANDIDATE] ABUSECH_AUTH_KEY not set: MalwareBazaar can't be "
                                "checked, so no candidates will be collected")

    @staticmethod
    def is_candidate(entry):
        """A payload (PayloadProcessing matched) that ExternalIntel found missing on MalwareBazaar."""
        modules = entry.get("modules") or {}
        intel = modules.get("ExternalIntelProcessing") or {}
        return bool(modules.get("PayloadProcessing")) and BAZAAR_NOT_FOUND in (intel.get("matches") or [])

    def store_result(self, result_data):
        counts = {"file": 0, "url": 0}
        for entries in (result_data or {}).values():
            for entry in entries:
                try:
                    kind = self._store(entry)
                except Exception as e:
                    self.logger.error("[CANDIDATE] " + SubCrawlHelpers.defang_url(str(entry.get("url"))) +
                                      ": " + str(e))
                    continue
                if kind:
                    counts[kind] += 1
        if counts["file"] or counts["url"]:
            self.logger.info("[CANDIDATE] %d new file(s) for MalwareBazaar, %d URL(s) for URLhaus; "
                             "review with: python submit.py list" % (counts["file"], counts["url"]))
        return True

    def _store(self, entry):
        """Record a candidate file or URL; returns "file" for a new file, "url" for a new URL
        URLhaus doesn't list, else None."""
        new_file, url_lead = self.is_candidate(entry), self.is_url_lead(entry)
        if not (new_file or url_lead):
            return None
        sha256 = entry.get("sha256")
        cand = Candidate.get_or_none(Candidate.sha256 == sha256)
        data = entry.get("data") or {}
        content = None
        if data.get("file"):  # saved by the worker during the crawl
            with open(data["file"], "rb") as f:
                content = f.read()
        elif data.get("text"):
            content = base64.b64decode(data["text"])
        if content is not None:
            if SubCrawlHelpers.get_sha256(content) != sha256:
                raise ValueError("content doesn't match its recorded SHA-256")
        elif cand is None and (new_file or not entry.get("size")):
            return None  # a repeat stored without its body, and nothing to attach it to
        url = entry["url"]
        origin = {"reached": entry.get("reached") or "unknown", "source": entry.get("source") or "unknown"}
        for match in (entry.get("modules", {}).get("ExternalIntelProcessing") or {}).get("matches") or []:
            if match.startswith("URLhaus URL: "):
                origin["urlhaus"] = match[len("URLhaus URL: "):]  # listed | not listed

        if cand is not None:
            urls = json.loads(cand.urls)
            if url in urls:
                return None
            urls.append(url)
            origins = json.loads(cand.origins or "{}")
            origins[url] = origin
            cand.urls, cand.origins = json.dumps(urls), json.dumps(origins)
            cand.save()
            return "url" if url_lead else None

        modules = entry["modules"]
        intel = modules.get("ExternalIntelProcessing") or {}
        fields = dict(sha256=sha256, file_type=entry.get("content_type"), size=len(content) if content is not None else entry.get("size"),
                      urls=json.dumps([url]), labels=json.dumps(self._labels(modules)),
                      urlhaus=self._urlhaus(intel), tags=json.dumps(intel.get("tags") or []),
                      origins=json.dumps({url: origin}))
        if new_file:
            self._save_file(sha256, content)
            cand = Candidate.create(**fields)
        else:
            cand = Candidate.create(status=ON_BAZAAR, signature=intel.get("signature"),
                                    reason="on MalwareBazaar at scan; only the URL is new", **fields)
        self.logger.info("[CANDIDATE] [%d] %s  %s  %s  %s" % (
            cand.id, "file" if new_file else "URL for URLhaus", ", ".join(json.loads(cand.tags)),
            sha256[:12], SubCrawlHelpers.defang_url(url)))
        return "file" if new_file else "url"

    @staticmethod
    def is_url_lead(entry):
        """A payload MalwareBazaar already has, at a URL URLhaus doesn't list."""
        modules = entry.get("modules") or {}
        matches = (modules.get("ExternalIntelProcessing") or {}).get("matches") or []
        return (bool(modules.get("PayloadProcessing")) and URL_NOT_LISTED in matches
                and any(m.startswith("Bazaar: found") for m in matches))

    def _save_file(self, sha256, content):
        SubCrawlHelpers.save_sample(self.folder, sha256, content)

    @staticmethod
    def _labels(modules):
        labels = []
        clam = (modules.get("ClamAVProcessing") or {}).get("matches")
        if clam:
            labels.append("ClamAV: " + str(clam))
        for rule in (modules.get("YARAProcessing") or {}).get("matches") or []:
            labels.append("YARA: " + str(rule))
        return labels

    @staticmethod
    def _urlhaus(intel):
        for match in intel.get("matches") or []:
            for prefix in ("URLhaus file: ", "URLhaus: "):  # "URLhaus: " in results from before 19 Dec
                if match.startswith(prefix):
                    return match[len(prefix):]
        return None
