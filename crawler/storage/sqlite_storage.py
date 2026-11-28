# © Copyright 2021 HP Development Company, L.P.
import csv
import io
import logging
import os
from io import StringIO
from urllib.parse import urlparse

import requests
from utils import Domain, DomainTag, Extension, Tag, Url, db, fn
from utils import SubCrawlColors, SubCrawlHelpers
from .default_storage import DefaultStorage


class SqliteStorage(DefaultStorage):

    cfg = None
    logger = None

    def __init__(self, config, logger):
        self.cfg = config
        self.logger = logger

    def load_scraped_domains(self):
        domains = Domain.select()
        return domains

    def store_result(self, result_data):
        # Load URLHaus tags
        url_info = dict()
        # A failed tag download must not stop results from being stored.
        try:
            auth_key = os.environ.get("ABUSECH_AUTH_KEY")
            headers = {"Auth-Key": auth_key} if auth_key else {}
            r = requests.get(SubCrawlHelpers.get_config(self.cfg, "crawler", "urlhaus_api"),
                             headers=headers, timeout=30)
            r.raise_for_status()
            # Data rows follow comment lines; the last comment line is the header.
            lines = r.content.decode("utf-8").splitlines()
            start = 0
            while start + 1 < len(lines) and lines[start + 1].startswith("#"):
                start += 1
            header = lines[start].lstrip("# ")
            csv_reader = csv.DictReader([header] + [l for l in lines[start + 1:] if not l.startswith("#")])
            for row in csv_reader:
                domain = urlparse(row["url"]).netloc
                if domain not in url_info:
                    url_info[domain] = set()
                url_info[domain].update(row["tags"].lower().split(","))
        except Exception as e:
            self.logger.warning("[SQLITE] Could not load URLhaus tags: " + str(e))

        for domain in result_data:
            tags = []
            if domain in url_info:
                tags = url_info[domain]

            if len(result_data[domain]) > 0:
                domains = Domain.select().where(Domain.name == domain)

                if len(domains) > 0:
                    ref_domain = domains[0]
                else:
                    ref_domain = Domain(name=domain)
                    ref_domain.save()

                    for tag in tags:
                        db_tag = Tag.select().where(Tag.tag == tag)
                        if len(db_tag) == 0:
                            db_tag = Tag(tag=tag)
                            db_tag.save()
                        dt = DomainTag(domain=ref_domain, tag=db_tag)
                        dt.save()

                for url_content in result_data[domain]:

                    url = Url(domain=ref_domain, url=str(url_content["url"]), status_code=url_content["data"]["resp"]["status_code"], title=str(url_content["data"]["title"]), sha256=str(url_content["sha256"]))
                    url.save()

                    if "index of" in str(url_content["data"]["title"]).lower():
                        db_tag = Tag.select().where(Tag.tag == "opendir")
                        if len(db_tag) == 0:
                            db_tag = Tag(tag="opendir")
                            db_tag.save()

                        dt = DomainTag.select().where(DomainTag.domain == ref_domain, DomainTag.tag == db_tag)
                        if len(dt) == 0:
                            dt = DomainTag(domain=ref_domain, tag=db_tag)
                            dt.save()

                    for header in url_content["data"]["resp"]["headers"]:
                        ext = Extension(key=str(header).lower(), value=url_content["data"]["resp"]["headers"][header], url=url)
                        ext.save()

                    try:
                        for module in url_content["modules"]:
                            if len(url_content["modules"][module]) > 0:
                                if module == "JARMProcessing":
                                    ext = Extension(key="jarm", value=str(url_content["modules"][module]["fingerprint"]), url=url)
                                    ext.save()

                                elif module == "TLSHProcessing":
                                    ext = Extension(key="tlsh", value=str(url_content["modules"][module]["tlsh"]), url=url)
                                    ext.save()

                                elif module == "YARAProcessing":
                                    for rule in url_content["modules"][module]["rules"]:
                                        ext = Extension(key="yara", value=str(rule), url=url)
                                        ext.save()

                    except Exception as e:
                        self.logger.error('[SQLite] ' + str(e))

                self.logger.info("[SQLite] Scan results stored: " + domain)
