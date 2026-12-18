# Collects upload candidates: payloads MalwareBazaar didn't have when scanned.
# Scanning never submits; `submit.py` lists them for review and uploads.
import base64
import json
import os

from utils import Candidate, SubCrawlHelpers, ensure_tables
from .default_storage import DefaultStorage

BAZAAR_NOT_FOUND = "Bazaar: not found"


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
        new = 0
        for entries in (result_data or {}).values():
            for entry in entries:
                try:
                    new += self._store(entry)
                except Exception as e:
                    self.logger.error("[CANDIDATE] " + SubCrawlHelpers.defang_url(str(entry.get("url"))) +
                                      ": " + str(e))
        if new:
            self.logger.info("[CANDIDATE] " + str(new) + " new candidate(s); review with: python submit.py list")
        return True

    def _store(self, entry):
        """Save and record a candidate; returns 1 if it is new, else 0."""
        if not self.is_candidate(entry):
            return 0
        content = base64.b64decode(entry["data"]["text"])
        sha256 = SubCrawlHelpers.get_sha256(content)
        if sha256 != entry.get("sha256"):
            raise ValueError("content doesn't match its recorded SHA-256")
        url = entry["url"]
        origin = {"reached": entry.get("reached") or "unknown", "source": entry.get("source") or "unknown"}
        for match in (entry.get("modules", {}).get("ExternalIntelProcessing") or {}).get("matches") or []:
            if match.startswith("URLhaus URL: "):
                origin["urlhaus"] = match[len("URLhaus URL: "):]  # listed | not listed

        cand = Candidate.get_or_none(Candidate.sha256 == sha256)
        if cand is not None:
            urls = json.loads(cand.urls)
            if url not in urls:
                urls.append(url)
                origins = json.loads(cand.origins or "{}")
                origins[url] = origin
                cand.urls, cand.origins = json.dumps(urls), json.dumps(origins)
                cand.save()
            return 0

        self._save_file(sha256, content)
        modules = entry["modules"]
        intel = modules.get("ExternalIntelProcessing") or {}
        cand = Candidate.create(sha256=sha256, file_type=entry.get("content_type"), size=len(content),
                         urls=json.dumps([url]), labels=json.dumps(self._labels(modules)),
                         urlhaus=self._urlhaus(intel), tags=json.dumps(intel.get("tags") or []),
                         origins=json.dumps({url: origin}))
        self.logger.info("[CANDIDATE] [%d] %s  %s  %s" % (cand.id, ", ".join(json.loads(cand.tags)),
                                                         sha256[:12], SubCrawlHelpers.defang_url(url)))
        return 1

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
