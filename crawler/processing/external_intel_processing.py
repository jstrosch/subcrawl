import hashlib
import os
import magic
import requests
import json
from utils import SubCrawlColors, SubCrawlHelpers

from .default_processing import DefaultProcessing


class ExternalIntelProcessing(DefaultProcessing):

    cfg = None
    logger = None
    vt_api = None
    urlhaus_api = None
    bazaar_api = None
    submit_urlhaus = False
    submit_bazaar = False

    vt_api_url = "https://www.virustotal.com/api/v3/files/"
    urlhaus_api_url = "https://urlhaus-api.abuse.ch/v1/payload/"
    urlhaus_api_submit = "https://urlhaus.abuse.ch/api/"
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

        # One abuse.ch Auth-Key covers both URLhaus and MalwareBazaar.
        auth_key = os.environ.get("ABUSECH_AUTH_KEY") or None
        if auth_key is None:
            self.logger.info(SubCrawlColors.YELLOW + '[ExternalIntel] ABUSECH_AUTH_KEY not set, skipping URLhaus and Bazaar' +
                                                        SubCrawlColors.RESET)
        self.urlhaus_api = auth_key
        self.bazaar_api = auth_key

        self.submit_urlhaus = SubCrawlHelpers.get_config(self.cfg, "external_intel", "submit_urlhaus") is True
        if not self.submit_urlhaus:
            self.logger.info(SubCrawlColors.YELLOW + '[ExternalIntel] Not uploading to URLHaus' + SubCrawlColors.RESET)

        self.submit_bazaar = SubCrawlHelpers.get_config(self.cfg, "external_intel", "submit_bazaar") is True
        if not self.submit_bazaar:
            self.logger.info(SubCrawlColors.YELLOW + '[ExternalIntel] Not uploading to Bazaar' + SubCrawlColors.RESET)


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
        tags = self._tags(content_magic)
        if tags is None:
            return {}

        shasum = SubCrawlHelpers.get_sha256(content)
        # URLhaus submission is per URL and runs inside the lookup, so don't
        # reuse a cached result while it is on.
        if self.submit_urlhaus or shasum not in self._cache:
            self._cache[shasum] = self._lookup(shasum, url, content, tags, "exe" in tags or "dll" in tags)
        found = self._cache[shasum]
        if not found["matches"]:
            return {}
        return {"hash": shasum, "url": url, "signature": found["signature"], "matches": found["matches"]}

    def _tags(self, content_magic):
        """abuse.ch tags for a PE or Office file; None for anything else."""
        tags = []
        if content_magic and any(partial in content_magic for partial in
               SubCrawlHelpers.get_config(self.cfg, "crawler", "pe_magics")):
            tags.append("dll" if "(dll)" in content_magic else "exe")
            if "x86-64" in content_magic:
                tags.append("x64")
            if "mono/.net" in content_magic:
                tags.extend([".NET", "MSIL"])
            return tags
        if content_magic and any(partial in content_magic for partial in
               SubCrawlHelpers.get_config(self.cfg, "crawler", "office_magics")):
            # content_magic is lower case, so compare in lower case.
            if "microsoft word" in content_magic or "microsoft office word" in content_magic:
                tags.append("doc")
            elif "microsoft excel" in content_magic:
                tags.append("xls")
            elif "rich text format" in content_magic:
                tags.append("rtf")
            elif "cdfv2 encrypted" in content_magic:
                tags.append("encrypted")
            return tags
        return None

    def _lookup(self, sha256, url, content, tags, is_pe):
        """Ask each configured service; one failing service doesn't lose the others."""
        matches = []
        signatures = {}
        lookups = []
        if self.urlhaus_api is not None:
            lookups.append(("URLhaus", lambda: self.check_urlhaus(sha256, url, tags)))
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
        signature = signatures.get("Bazaar") or signatures.get("URLhaus")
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

        if results["query_status"] == "ok":
            status = "FOUND - "
            sample_found = True
            if not results['signature'] is None:
                status += results['signature']
                signature = results['signature']
            else:
                status += "No Signature"
            
        self.logger.info(SubCrawlColors.CYAN + "[ExternalIntel] File status on URLHaus:\t" + status + "\t\t(" + sha256 + ")" + SubCrawlColors.RESET)
        
        if not sample_found and self.submit_urlhaus:
            self.logger.info(SubCrawlColors.PURPLE + "[ExternalIntel] Submitting file to URLHaus:\t" + url + SubCrawlColors.RESET)
            jsonDataURLHaus = {
                'anonymous' : '0',
                'submission' : [
                    {
                        'url': url,
                        'threat': 'malware_download',
                        'tags': 
                            tags
                    }
                ]
            }

            r = requests.post(self.urlhaus_api_submit, json=jsonDataURLHaus, headers=self.auth_headers(), timeout=self.TIMEOUT)
            if "inserted" in r.content.decode("utf-8"):
                self.logger.info(SubCrawlColors.GREEN + "[ExternalIntel] URL Submitted on URLHaus :)" + SubCrawlColors.RESET)
            else:
                self.logger.error(SubCrawlColors.RED + "[ExternalIntel] Problem Submitting URL on URLHaus :(\t" + r.content.decode("utf-8").replace("\n","") + SubCrawlColors.RESET)
        return {"found": sample_found, "signature": signature}

    def check_bazaar(self, sha256, url, content, tags):
        status = SubCrawlColors.YELLOW + "NOT FOUND" + SubCrawlColors.CYAN
        signature = None
        sample_found = False
        post_data = {'query':'get_info','hash': sha256}
        resp = requests.post(self.bazaar_api_url, data=post_data, headers=self.auth_headers(), timeout=self.TIMEOUT)
        results = self._json(resp)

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
        
        self.logger.info(SubCrawlColors.CYAN + "[ExternalIntel] File status on Bazaar:\t" + status + "\t\t(" + sha256 + ")" + SubCrawlColors.RESET)

        if not sample_found and self.submit_bazaar:
            self.logger.info(SubCrawlColors.PURPLE + "[ExternalIntel] Submitting file to Bazaar:\t" + url + SubCrawlColors.RESET)
            
            jsonDataBazaar = {
                'anonymous' : '0',
                'delivery_method' : 'web_download',
                'tags' : 
                    tags,
                'context': {
                    'comment' : 'Found at ' + SubCrawlHelpers.defang_url(url) + ' by #subcrawl',
                }
            }

            files = {
                'json_data' : (None,json.dumps(jsonDataBazaar), 'application/json'),
                'file' : content
            }
            r = requests.post(self.bazaar_api_url, files=files, headers=self.auth_headers(), timeout=self.TIMEOUT)

            if "inserted" in r.content.decode("utf-8"):
                 self.logger.info(SubCrawlColors.GREEN + "[ExternalIntel] Payload Submitted on Bazaar :)" + SubCrawlColors.RESET)
            else:
                self.logger.error(SubCrawlColors.RED + "[ExternalIntel] Problem Submitting Payload on Bazaar :(\t" + r.content.decode("utf-8").replace("\n","") + SubCrawlColors.RESET)               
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
