# © Copyright 2021 HP Development Company, L.P.
import csv
import io
import logging
from io import StringIO
from urllib.parse import urlparse

import requests
from utils import Domain, DomainTag, Extension, Tag, Url, db, ensure_tables, fn
from utils import SubCrawlColors, SubCrawlHelpers
from .default_storage import DefaultStorage


class SqliteStorage(DefaultStorage):

    cfg = None
    logger = None

    def __init__(self, config, logger):
        self.cfg = config
        self.logger = logger
        # A fresh volume holds no tables until the web UI has run once.
        ensure_tables()

    def load_scraped_domains(self):
        domains = Domain.select()
        return domains

    def store_result(self, result_data):
        # Load URLHaus tags
        url_info = dict()
        # Returns [] (with a warning) on any failure, so results are still stored.
        for row in SubCrawlHelpers.fetch_urlhaus_recent(self.logger):
            domain = urlparse(row.get("url") or "").netloc
            url_info.setdefault(domain, set()).update((row.get("tags") or "").lower().split(","))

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
                                    for rule in url_content["modules"][module].get("matches", []):
                                        ext = Extension(key="yara", value=str(rule), url=url)
                                        ext.save()

                    except Exception as e:
                        self.logger.error('[SQLite] ' + str(e))

                self.logger.info("[SQLite] Scan results stored: " + domain)
