import hashlib
import os
import magic
import requests
import json
from utils import SubCrawlColors, SubCrawlHelpers

from .default_processing import DefaultProcessing
from .payload_processing import payload_tags


class ExternalIntelProcessing(DefaultProcessing):

    cfg = None
    logger = None
    vt_api = None
    urlhaus_api = None
    bazaar_api = None

    vt_api_url = "https://www.virustotal.com/api/v3/files/"
    urlhaus_api_url = "https://urlhaus-api.abuse.ch/v1/payload/"  # by file hash
    urlhaus_url_api_url = "https://urlhaus-api.abuse.ch/v1/url/"   # by URL: what URLhaus is about
    bazaar_api_url = "https://mb-api.abuse.ch/api/v1/"
    TIMEOUT = 30

    def __init__(self, config, logger):
        self.cfg = config
        self.logger = logger

        # Secrets come from the environment (.env), never from config.yml.
        self.vt_api = os.environ.get("VIRUSTOTAL_API_KEY") or None
        if self.vt_api is None:
            self.logger.info(SubCrawlColors.YELLOW + '[ExternalIntel] VIRUSTOTAL_API_KEY not set, skipping VirusTotal' +
                                                        SubCrawlColors.RESET)
        legacy = (self.cfg.get("external_intel") or {}).get("vt_api")
        if legacy and "<" not in str(legacy):
            self.logger.warning('[ExternalIntel] vt_api in config.yml is ignored; set VIRUSTOTAL_API_KEY in .env instead')

        # Lookup results per SHA-256 for this process, so a file seen on
        # several hosts costs one set of API calls.
        self._cache = {}
        self._url_cache = {}  # URL -> listed on URLhaus, once per run

        # One abuse.ch Auth-Key covers both URLhaus and MalwareBazaar.
        auth_key = os.environ.get("ABUSECH_AUTH_KEY") or None
        if auth_key is None:
            self.logger.info(SubCrawlColors.YELLOW + '[ExternalIntel] ABUSECH_AUTH_KEY not set, skipping URLhaus and Bazaar' +
                                                        SubCrawlColors.RESET)
        self.urlhaus_api = auth_key
        self.bazaar_api = auth_key

        # Scanning never submits: candidates are collected by CandidateStorage
        # and uploaded with submit.py after review.
        intel_cfg = self.cfg.get("external_intel") or {}
        if intel_cfg.get("submit_urlhaus") is True or intel_cfg.get("submit_bazaar") is True:
            self.logger.warning("[ExternalIntel] submit_urlhaus / submit_bazaar are ignored; "
                                "scanning no longer submits. Review and upload with submit.py")


    def auth_headers(self):
        return {"Auth-Key": self.urlhaus_api}

    def process(self, url, content):
        # A failed intel lookup must not lose the crawl result for this URL.
        try:
            return self._process(url, content)
        except Exception as e:
            self.logger.warning("[ExternalIntel] Lookup failed for " + SubCrawlHelpers.defang_url(url) + ": " + str(e))
            return {}

    def _process(self, url, content):
        content_magic = magic.from_buffer(content).lower()
        # Every payload type PayloadProcessing detects is looked up.
        tags = payload_tags(self.cfg, url, content, content_magic)
        if tags is None:
            return {}

        shasum = SubCrawlHelpers.get_sha256(content)
        if shasum not in self._cache:
            self._cache[shasum] = self._lookup(shasum, url, content, tags, "exe" in tags or "dll" in tags)
        found = self._cache[shasum]
        matches = list(found["matches"])  # copy: the URL answer is per URL, the cache is per file
        url_match = self._url_status(url)
        if url_match:
            matches.append(url_match)
        if not matches:
            return {}
        return {"hash": shasum, "url": url, "signature": found["signature"], "matches": matches,
                "tags": tags}

    def _url_status(self, url):
        """'URLhaus URL: listed' or 'not listed' for a URL that served a payload; None if unknown."""
        if self.urlhaus_api is None:
            return None
        if url not in self._url_cache:
            try:
                resp = requests.post(self.urlhaus_url_api_url, data={"url": url}, headers=self.auth_headers(),
                                     timeout=self.TIMEOUT)
                status = self._json(resp).get("query_status")
                if status not in ("ok", "no_results"):
                    raise RuntimeError("URLhaus answered " + str(status))
                self._url_cache[url] = status == "ok"
            except Exception as e:
                self.logger.warning("[ExternalIntel] URLhaus URL lookup failed for " +
                                    SubCrawlHelpers.defang_url(url) + ": " + str(e))
                return None
        return "URLhaus URL: " + ("listed" if self._url_cache[url] else "not listed")

    def _lookup(self, sha256, url, content, tags, is_pe):
        """Ask each configured service; one failing service doesn't lose the others."""
        matches = []
        signatures = {}
        lookups = []
        if self.urlhaus_api is not None:
            lookups.append(("URLhaus file", lambda: self.check_urlhaus(sha256, url, tags)))
        if self.bazaar_api is not None:
            lookups.append(("Bazaar", lambda: self.check_bazaar(sha256, url, content, tags)))
        if self.vt_api is not None and is_pe:
            lookups.append(("VirusTotal", lambda: self.check_virustotal(sha256)))

        for name, lookup in lookups:
            try:
                result = lookup()
            except Exception as e:
                self.logger.warning("[ExternalIntel] " + name + " lookup failed for " +
                                    SubCrawlHelpers.defang_url(url) + ": " + str(e))
                continue
            if isinstance(result, str):  # VirusTotal reports FOUND / NOT FOUND
                matches.append(name + ": " + result.lower())
                continue
            signatures[name] = result.get("signature")
            if result.get("found"):
                matches.append(name + ": found" + (" (" + signatures[name] + ")" if signatures[name] else ""))
            else:
                matches.append(name + ": not found")

        # Prefer MalwareBazaar's family name, then URLhaus's.
        signature = signatures.get("Bazaar") or signatures.get("URLhaus file")
        return {"matches": matches, "signature": signature}

    @staticmethod
    def _json(resp):
        status = getattr(resp, "status_code", 200)
        if status >= 400:
            raise RuntimeError("HTTP " + str(status))
        return json.loads(resp.text)

    def check_urlhaus(self, sha256, url, tags):
        status = SubCrawlColors.YELLOW + "NOT FOUND" + SubCrawlColors.CYAN
        signature = None
        sample_found = False
        post_data = {'sha256_hash': sha256}
        resp = requests.post(self.urlhaus_api_url, data=post_data, headers=self.auth_headers(), timeout=self.TIMEOUT)
        results = self._json(resp)
        # Only these two answers mean anything; an auth or rate-limit answer
        # must not read as "not found" (it would queue a false candidate).
        if results.get("query_status") not in ("ok", "no_results"):
            raise RuntimeError("URLhaus answered " + str(results.get("query_status")))

        if results["query_status"] == "ok":
            status = "FOUND - "
            sample_found = True
            if not results['signature'] is None:
                status += results['signature']
                signature = results['signature']
            else:
                status += "No Signature"
            
        self.logger.debug(SubCrawlColors.CYAN + "[ExternalIntel] File status on URLHaus:\t" + status + "\t\t(" + sha256 + ")" + SubCrawlColors.RESET)
        
        return {"found": sample_found, "signature": signature}

    def check_bazaar(self, sha256, url, content, tags):
        status = SubCrawlColors.YELLOW + "NOT FOUND" + SubCrawlColors.CYAN
        signature = None
        sample_found = False
        post_data = {'query':'get_info','hash': sha256}
        resp = requests.post(self.bazaar_api_url, data=post_data, headers=self.auth_headers(), timeout=self.TIMEOUT)
        results = self._json(resp)
        if results.get("query_status") not in ("ok", "hash_not_found"):
            raise RuntimeError("MalwareBazaar answered " + str(results.get("query_status")))

        if results["query_status"] == "ok":
            sig = "no sig"
            sample_found = True
            for sample in results['data']:
                if not sample['signature'] is None:
                    sig = sample['signature']
                    signature = sample['signature']
                else:
                    sig = "No Signature"
            status = "FOUND - " + sig
        
        self.logger.debug(SubCrawlColors.CYAN + "[ExternalIntel] File status on Bazaar:\t" + status + "\t\t(" + sha256 + ")" + SubCrawlColors.RESET)

        return {"found": sample_found, "signature": signature}

    def check_virustotal(self,sha256):
        result = "NOT FOUND"
        headers = {'x-apikey':self.vt_api}
        resp = requests.get(self.vt_api_url + sha256, headers=headers, timeout=self.TIMEOUT)
        if getattr(resp, "status_code", 200) == 404:
            return result
        results = self._json(resp)

        if not "error" in results:
            result = "FOUND"

        return result
