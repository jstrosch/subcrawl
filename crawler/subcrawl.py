# © Copyright 2021 HP Development Company, L.P.
import argparse
import base64
import datetime
import hashlib
import inspect
import io
import ipaddress
import json
import logging
import os
import re
import socket
import sys
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool
from io import BytesIO
from multiprocessing import Pool, cpu_count
from urllib.parse import urljoin, urlparse

import magic
import requests
import yaml
from bs4 import BeautifulSoup
from mergedeep import Strategy, merge
from requests.packages.urllib3.exceptions import InsecureRequestWarning

from processing import *
from storage import *
from utils.heartbeat import Heartbeat
from utils.safe_http import crawl_session, vetted_address
from utils import (SubCrawlBanner, SubCrawlColors, SubCrawlHelpers,
                   SubCrawlLogger, SubCrawlLoggerLevels)

try:
    from kafka import KafkaConsumer
    consumer = KafkaConsumer(
        'urls',
        bootstrap_servers=['kafka:9092'],
        auto_offset_reset='earliest',
        enable_auto_commit=True,
        group_id='urls-crawler',
        auto_commit_interval_ms=1000,
        consumer_timeout_ms=2000,
        value_deserializer=lambda x: json.loads(x.decode('utf-8')))
except:
    consumer = None

# region global variables and configs

# ignore TLS cert errors
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

process_pool = None

logger = None
global_cfg = None  # used in the main process
process_cfg = None  # used in the scraper processes
process_processing_modules = None  # used in the scraper process

init_pages = []  # initial found pages by splitting the url
process_reached = {}  # url -> seed | parent, for the scraper process
process_source = "unknown"  # where this run's seeds came from (--source)
process_budget = None  # {"left": n} while guessing on a host: every request counts
crawl_pages = []  # found pages by scraping the initial urls
host_checks = {}  # host -> reason it is blocked, or None (per scraper process)
crawl_http = None  # requests session per scraper process, see http_session()
last_request = {}  # host -> time of the last request (per scraper process)

storage_modules = []
processing_modules = []

# endregion


def initialize():
    global logger, global_cfg, process_pool

    with open("config.yml", "r") as ymlfile:
        global_cfg = yaml.safe_load(ymlfile)

    if not global_cfg:
        print('[!] Error loading configuration file, engine could not start')
        sys.exit(0)

    logger = SubCrawlLogger(os.environ.get("SUBCRAWL_LOG", "subcrawl.log"), "SubCrawl",
                            SubCrawlLoggerLevels[SubCrawlHelpers.get_config(
                             global_cfg, 'crawler',
                             'log_level').upper()].value).get_logger()


def main(argv):

    banner = SubCrawlBanner(SubCrawlHelpers.get_config(
                            global_cfg, "crawler", "logos_path"),
                            SubCrawlHelpers.get_config(global_cfg,
                            "crawler", "tag_line"))
    banner.print_banner()

    options = setup_args(argv)
    if options.allow_private:
        global_cfg["crawler"]["allow_private_targets"] = True

    start_time = datetime.datetime.now()

    # region process storage/payload modules

    str_storage_modules = list()
    if options.storage_modules:
        for storage_module in options.storage_modules.split(","):
            str_storage_modules.append(storage_module)
    else:
        for storage_module in SubCrawlHelpers.get_config(global_cfg, "crawler",
                                                         "storage_modules"):
            str_storage_modules.append(storage_module)

    for storage_module in str_storage_modules:
        try:
            dynamic_class = str2Class(storage_module.strip())
            storage_modules.append(dynamic_class(global_cfg, logger))
            logger.info("[ENGINE] Loaded storage module: " + storage_module)
        except Exception as e:
            logger.error("[ENGINE] Error loading storage module: " + storage_module)
    if any(type(m).__name__ == "CandidateStorage" for m in storage_modules):
        # Workers then write files MalwareBazaar lacks straight to the candidates folder.
        global_cfg.setdefault("candidates", {})["collect"] = True

    str_processing_modules = list()
    if options.processing_modules:
        for processing_module in options.processing_modules.split(","):
            str_processing_modules.append(processing_module)
    else:
        for processing_module in SubCrawlHelpers.get_config(global_cfg, "crawler", "processing_modules"):
            str_processing_modules.append(str(processing_module))

    for processing_module in str_processing_modules:
        try:
            dynamic_class = str2Class(processing_module.strip())
            processing_modules.append(dynamic_class(global_cfg, logger))
            logger.info("[ENGINE] Loaded processing module: " + processing_module)
        except Exception as e:
            logger.error("[ENGINE] Error loading processing module: " + processing_module + ": " + str(e))

    # endregion

    cpus = cpu_count()
    if cpus > 1:
        cpus = cpus - 1
    process_pool = ProcessPoolExecutor(cpus)

    scrape_urls = set()
    scraped_domains = set()
    for s_module in storage_modules:
        scraped_domains.update(s_module.load_scraped_domains())

    logger.info("[ENGINE] Parsing input sources...")

    # region gather input URLs
    # Each seed may name its source ("url source"); a host seen from several sources gets all of them.
    default_source = options.source or ("kafka" if options.kafka else seed_label(options.file_path))
    host_sources = dict()
    if options.kafka and consumer:
        logger.info("[ENGINE] Using Kafka queue for URL processing...")
        for message in consumer:
            url, source = read_seed(message.value, default_source)
            if SubCrawlHelpers.is_valid_url(url):
                parsed = urlparse(url)
                host_sources.setdefault(parsed.netloc, set()).add(source)
                if parsed.netloc not in scraped_domains:
                    # Every seed URL is kept (each is fetched, then its folders walked).
                    scrape_urls.add(url)
                else:
                    logger.debug("[~] Host crawled in an earlier run: "
                                          + SubCrawlHelpers.defang_url(str(parsed.netloc)))
    else:
        logger.info("[ENGINE] Using file input for URL processing...")
        try:
            with open(options.file_path, 'r') as f:
                for url in f:
                    try:
                        url, source = read_seed(url, default_source)
                        if not url:
                            continue
                        parsed = urlparse(url)
                        host_sources.setdefault(parsed.netloc, set()).add(source)
                        if parsed.netloc not in scraped_domains:
                            # Every seed URL is kept (each is fetched, then its folders walked).
                            scrape_urls.add(url)
                        else:
                            logger.debug("[ENGINE] Host crawled in an earlier run: "
                                + str(parsed.netloc))
                    except Exception as e:
                        logger.error("[ENGINE] Error reading input file for URL processing: " + str(e))
        except Exception as e:
            logger.error("[ENGINE] Error reading input file for URL processing: " + str(e))
            sys.exit(-1)
            
    logger.info("[ENGINE] Found " + str(len(scrape_urls)) + " hosts to scrape")

    # endregion  

    # region generate new URLs

    domain_urls = dict()
    distinct_urls = list()
    # How each URL was reached, for submit.py yield: the seed itself, or one of its parent folders.
    reached = dict()
    for start_url in scrape_urls:
        reached.setdefault(start_url, "seed")
        # A seed that names a file (any type, with or without an extension) is
        # fetched itself; then its folders are walked as before.
        if has_resource(start_url):
            logger.debug("[ENGINE] Adding seed URL directly: " + SubCrawlHelpers.defang_url(start_url))
            if start_url not in distinct_urls:
                distinct_urls.append(start_url)
                domain_urls.setdefault(urlparse(start_url).netloc, []).append(start_url)
            start_url = remove_url_resource(start_url)
            if not start_url:
                continue
        
        parsed = urlparse(start_url)
        base = parsed.scheme + "://" + parsed.netloc
        paths = parsed.path[:-1].split('/')  # remove the trailing '/' to avoid an empty path
        tmp_url = base

        if not SubCrawlHelpers.get_config(global_cfg, "crawler", "scan_simple_domains") and len(paths) == 1 and paths[0] == "":
            continue  # don't scan simple domains.

        for path in paths:
            try:
                tmp_url = urljoin(tmp_url, path) + "/"
                tmp_url_parsed = urlparse(tmp_url)

                logger.debug("Generated new URL: " + SubCrawlHelpers.defang_url(tmp_url))

                reached.setdefault(tmp_url, "parent")
                if tmp_url not in distinct_urls:
                    distinct_urls.append(tmp_url)
                    domain_urls.setdefault(parsed.netloc, []).append(tmp_url)
            except Exception as e:
                logger.debug("[ENGINE] error parsing generated url: " + str(e))

    # endregion

    expand = dict(global_cfg.get("expand") or {})
    expand["enabled"] = bool(options.expand)
    global_cfg["expand"] = expand
    if options.dry_run:
        hosts, urls, guesses = expand_plan(domain_urls, expand)
        print("Plan: %d host(s), %d seed and folder URL(s)." % (hosts, urls))
        if options.expand:
            print("--expand: on hosts that serve a payload, up to %d guess request(s) in all "
                  "(at most %d per host: folders %s, ports %s, numbered 1-%s)." % (
                      guesses, int(expand.get("max_guesses") or 60), ", ".join(expand.get("folders") or []),
                      ", ".join(map(str, expand.get("ports") or [])), expand.get("numbered") or 0))
        print("Dry run: nothing sent.")
        sys.exit(0)

    logger.info("[ENGINE] Done parsing URLs, ready to begin scraping " + str(len(domain_urls)) + " hosts and " + str(len(distinct_urls)) + " URLs... starting in " + str(SubCrawlHelpers.get_config(global_cfg, "crawler", "delay_execution_time")) + " seconds!")
    time.sleep(int(SubCrawlHelpers.get_config(global_cfg, "crawler",
                                              "delay_execution_time")))

    # region crawl

    # used to convert url dict per domain into list of lists
    list_of_domains = list()
    for domain in domain_urls:
        url_list = list()
        for url in domain_urls[domain]:
            url_list.append(url)
        list_of_domains.append((url_list, global_cfg, processing_modules,
                                {u: reached.get(u, "parent") for u in url_list},
                                source_label(host_sources.get(domain), default_source)))

    new_payloads = set()  # files MalwareBazaar lacked, for the closing line
    batch_size = SubCrawlHelpers.get_config(global_cfg, "crawler", "batch_size")
    heartbeat = Heartbeat(lambda line: logger.info(line),
                          int((global_cfg.get("crawler") or {}).get("heartbeat_seconds", 60) or 0),
                          len(list_of_domains), -(-len(list_of_domains) // batch_size))
    try:
        # batch defines amount of domains to scan before calling storage modules
        for batch_urls in chunks(list_of_domains, batch_size):
            heartbeat.batch += 1
            scrape_data = []  # result data of url scraping
            final_crawl_pages = set()
            pending = {process_pool.submit(scrape_manager, d) for d in batch_urls}
            heartbeat.start()  # after the first submit: the workers exist by now

            original = dict()
            while pending:
                done, pending = wait(pending, timeout=WATCHDOG_SECONDS, return_when=FIRST_COMPLETED)
                try:
                    for future in done:
                        merge(original, future.result(), strategy=Strategy.ADDITIVE)
                        heartbeat.host_done()
                except BrokenProcessPool:  # Python noticed the dead worker first
                    abort_crawl(original, dead_workers(process_pool) or ["?"], len(pending) + 1)
                dead = dead_workers(process_pool) if pending else []
                if dead:
                    abort_crawl(original, dead, len(pending))

            scrape_data = original["scrape_data"] if "scrape_data" in original \
                else dict()
            crawl_pages = set(original["crawl_pages"]) if "crawl_pages" in \
                original else set()
            final_crawl_pages.update(crawl_pages)

            for s_module in storage_modules:
                s_module.store_result(scrape_data)
            new_payloads.update(e.get("sha256") for entries in scrape_data.values() for e in entries
                                if bazaar_state(e.get("modules") or {}) == "new")
    finally:
        heartbeat.stop()

    if not any(type(m).__name__ == "ExternalIntelProcessing" for m in processing_modules):
        pass  # no MalwareBazaar lookups this run, so nothing to say about new files
    elif new_payloads:
        logger.info(BRIGHT_RED + "[RESULT] %d new file(s) MalwareBazaar doesn't have; review with: "
                    "python submit.py list" % len(new_payloads) + SubCrawlColors.RESET)
    else:
        logger.info("[RESULT] No new files for MalwareBazaar this run")
    elapsed = datetime.datetime.now() - start_time
    logger.info("Execution time (D:H:M:S): %02d:%02d:%02d:%02d" % (elapsed.days, elapsed.seconds // 3600, elapsed.seconds // 60 % 60, elapsed.seconds % 60))
    # Results are stored: end the workers and exit, rather than wait on them at exit.
    stop_workers(process_pool)
    flush_and_exit(0)


WATCHDOG_SECONDS = 30  # how often the main process checks that every worker is alive


def abort_crawl(partial, dead, unfinished):
    """A worker died, so the pool can't finish: store what this batch has, say why, exit 3."""
    logger.error("[ENGINE] worker process(es) %s died (out of memory?); %d host(s) of this batch "
                 "unfinished. Storing what was collected and stopping. Check: dmesg -T | grep -i oom"
                 % (", ".join(map(str, dead)), unfinished))
    try:
        scrape_data = partial.get("scrape_data") or dict()
        for s_module in storage_modules:
            s_module.store_result(scrape_data)
    except Exception as e:
        logger.error("[ENGINE] storing the partial batch failed: " + str(e))
    stop_workers(process_pool)
    flush_and_exit(3)


def flush_and_exit(code):
    """os._exit skips Python's own flushing: do it first, or piped print() output is lost."""
    logging.shutdown()
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except Exception:
            pass
    os._exit(code)

    # endregion


def scrape_manager(data):
    domain_urls, cfg, processing_modules, url_reached, url_source = data
    global process_cfg
    global init_pages
    global process_processing_modules
    global process_reached
    global process_source

    process_reached = url_reached
    process_source = url_source

    process_cfg = cfg
    init_pages = domain_urls
    process_processing_modules = processing_modules

    logger.debug("[ENGINE] Starting down path... " + SubCrawlHelpers.defang_url(domain_urls[0]))

    result_dicts = list()
    for url in domain_urls:
        s_data = []
        scrape_result = scrape(url, s_data)
        result_dicts.append(scrape_result)

    expand = (cfg.get("expand") or {})
    if expand.get("enabled") and served_payload(result_dicts):
        result_dicts.append(expand_host(domain_urls, expand))

    original = dict()
    for result in result_dicts:
        if "scrape_data" in result:
            result["scrape_data"] = json.loads(result["scrape_data"])
        merge(original, result, strategy=Strategy.ADDITIVE)

    return original


def blocked_reason(url, cfg):
    """Return why the URL's host must not be crawled, or None if it may be."""
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    if not host:
        return "no host"
    if host in host_checks:
        return host_checks[host]
    reason = None
    for skip in cfg["crawler"].get("skip_hosts") or []:
        skip = skip.lower().strip(".")
        if host == skip or host.endswith("." + skip):
            reason = "on skip list (" + skip + ")"
            break
    if reason is None and not cfg["crawler"].get("allow_private_targets"):
        # Keep crawls off loopback, the LAN and other non-public ranges.
        try:
            for info in socket.getaddrinfo(host, None):
                ip = ipaddress.ip_address(info[4][0].split("%")[0])
                if not ip.is_global or ip.is_multicast:
                    reason = "non-public address " + str(ip)
                    break
        except (socket.gaierror, UnicodeError):
            reason = "does not resolve"
    host_checks[host] = reason
    return reason


def http_session():
    """This process's crawl session (connect-time public-address check)."""
    global crawl_http
    if crawl_http is None:
        crawl_http = crawl_session(bool(process_cfg["crawler"].get("allow_private_targets")))
    return crawl_http


def wait_for_host(url, cfg):
    """Sleep so requests to one host are at least per_host_delay seconds apart."""
    host = urlparse(url).hostname or urlparse(url).netloc  # by host, so other ports share it
    delay = float(cfg["crawler"].get("per_host_delay") or 0)
    if host in last_request:
        remaining = delay - (time.monotonic() - last_request[host])
        if remaining > 0:
            time.sleep(remaining)
    last_request[host] = time.monotonic()


def scrape(start_url, s_data, depth=0):
    try:
        scrape_domain = dict()
        reason = blocked_reason(start_url, process_cfg)
        if reason:
            logger.info("[ENGINE] Skipping " + SubCrawlHelpers.defang_url(start_url) + ": " + reason)
            return {"crawl_pages": crawl_pages, "scrape_data": json.dumps(scrape_domain)}
        if process_budget is not None:
            if process_budget["left"] <= 0:
                return {"crawl_pages": crawl_pages, "scrape_data": json.dumps(scrape_domain)}
            process_budget["left"] -= 1
        wait_for_host(start_url, process_cfg)
        request_start = datetime.datetime.now()
        logger.debug("[ENGINE] Scanning URL: " + SubCrawlHelpers.defang_url(start_url))
        # stream=True so the size and time caps apply before the body is downloaded.
        resp = http_session().get(start_url, timeout=SubCrawlHelpers.get_config(
            process_cfg, "crawler", "http_request_timeout"),
            headers=SubCrawlHelpers.get_config(process_cfg, "crawler",
                                               "headers"),
            verify=False, allow_redirects=SubCrawlHelpers.get_config(process_cfg, "crawler",
                                               "follow_redirects"), stream=True)

        maxsize = SubCrawlHelpers.get_config(process_cfg, "crawler", "http_max_size")
        length = resp.headers.get("Content-Length", "")
        if resp.status_code != 200 or (length.isdigit() and int(length) > maxsize):
            if resp.status_code == 200:
                logger.info("[ENGINE] Skipping, larger than http_max_size: " + SubCrawlHelpers.defang_url(start_url))
            resp.close()
        else:
            response_size_ok = True
            size = 0
            ctt = BytesIO()

            # read1 returns whatever has arrived (one socket read), so the time cap is
            # checked at least every http_request_timeout seconds, even on a slow drip.
            while True:
                chunk = resp.raw.read1(65536, decode_content=True)
                if not chunk:
                    break
                size += len(chunk)
                ctt.write(chunk)
                current_time = datetime.datetime.now()
                if size > maxsize or \
                    (current_time - request_start).total_seconds() > \
                        SubCrawlHelpers.get_config(process_cfg, "crawler",
                                                   "http_download_timeout"):
                    resp.close()
                    response_size_ok = False
                    logger.info("[ENGINE] Stopped download, too large or too slow: " + SubCrawlHelpers.defang_url(start_url))
                    break

            if response_size_ok:
                content = ctt.getvalue()
                signature = ""
                title = None
                bs = None
                content_magic = "NONE"
                content_magic = magic.from_buffer(content).lower()
                if is_markup(content_magic, content):  # never parse binaries: str() of 25 MB is huge
                    try:
                        bs = BeautifulSoup(str(content), "html.parser")
                        title = bs.find('title')
                    except Exception:
                        bs = None
                module_results = {}
                listing = is_listing(title, bs, process_cfg)
                if listing:

                    max_depth = SubCrawlHelpers.get_config(process_cfg, "crawler", "host_max_crawl_depth")
                    links = bs.find_all('a') if depth < max_depth else []
                    for link in links:
                        if link.has_attr('href'):
                            href = link.attrs['href']
                            if href is not None and not href.startswith("?"):
                                next_page = urljoin(start_url, href)
                                # Stay on the host being crawled.
                                if urlparse(next_page).netloc != urlparse(start_url).netloc:
                                    continue
                                if next_page not in crawl_pages and next_page not in init_pages \
                                    and not next_page.lower().endswith(tuple(SubCrawlHelpers.get_config(process_cfg, "crawler", "ext_exclude"))):
                                    logger.debug("[ENGINE] Discovered: " + SubCrawlHelpers.defang_url(next_page))
                                    crawl_pages.append(next_page)
                                    scrape(next_page, s_data, depth + 1)                
                else:
                    for p_module in process_processing_modules:
                        mod_res = p_module.process(start_url, content)
                        if mod_res:
                            module_results[type(p_module).__name__] = mod_res
                    try:  # a log line must never cost the crawl result
                        line = summary_line(start_url, content, module_results)
                        if line:
                            logger.info(result_color(module_results) + line + SubCrawlColors.RESET)
                    except Exception as e:
                        logger.debug("[ENGINE] summary line: " + str(e))

                title = bs.select_one('title') if bs is not None else None
                if title:
                    title = title.string

                sha256 = SubCrawlHelpers.get_sha256(content)
                # Bodies don't travel (unless keep_body_max allows): a file MalwareBazaar lacks
                # is written to the samples folder now, and only its path travels (holding every
                # body until the batch was stored ran the VM out of memory).
                keep_max = int(process_cfg["crawler"].get("keep_body_max", 0) or 0)
                text = base64.b64encode(content).decode("ascii") if len(content) <= keep_max else ""
                saved = save_new_file(sha256, content, module_results)

                scrape_entry = {
                    'scraped_on': datetime.datetime.now().isoformat(),
                    'sha256': sha256,
                    'size': len(content),
                    'url': start_url,
                    'content_type': content_magic,
                    'signature': signature,
                    'data': {
                        'text': text,
                        'file': saved,
                        'title': title,
                        'resp': {
                            'headers': dict(resp.headers) if resp else '',
                            'status_code': resp.status_code if resp else '',
                        },
                    },
                    "modules": {},
                    # Followed from a page (depth > 0) unless it was a seed or a parent folder.
                    'reached': process_reached.get(start_url, "link") if depth == 0 else "link",
                    'source': process_source,
                    'listing': bool(listing),
                }

                scrape_entry["modules"] = module_results
                s_data.append(scrape_entry)
                parsed = urlparse(start_url)
                scrape_domain = {parsed.netloc: s_data}

    except Exception as e:
        logger.debug("[ENGINE] " + str(e))

    return {"crawl_pages": crawl_pages, "scrape_data": json.dumps(scrape_domain)}


PARSE_MAX = 5 * 1024 * 1024  # larger markup isn't parsed for links or a title


def is_markup(content_magic, content):
    """Worth parsing as HTML: text-like and not too big."""
    return len(content) <= PARSE_MAX and any(k in content_magic for k in ("text", "html", "xml", "empty"))


def save_new_file(sha256, content, module_results):
    """In a worker: write a file MalwareBazaar lacks straight to the candidates folder
    (when CandidateStorage is on) and return its path, so the body never travels."""
    cand = process_cfg.get("candidates") or {}
    if not cand.get("collect") or bazaar_state(module_results) != "new":
        return None
    folder = os.path.abspath(cand.get("folder") or "samples")
    try:
        os.makedirs(folder, exist_ok=True)
        return SubCrawlHelpers.save_sample(folder, sha256, content)
    except Exception as e:
        logger.error("[ENGINE] could not save " + sha256[:12] + ": " + str(e))
        return None


def dead_workers(pool):
    """Workers that have exited (killed by the kernel when memory runs out, say)."""
    return [p.pid for p in list((getattr(pool, "_processes", None) or {}).values())
            if p.exitcode is not None]


def stop_workers(pool):
    """End every worker without waiting on them: a dead worker can leave the others
    blocked on a lock forever, and a normal shutdown would wait with them."""
    for p in list((getattr(pool, "_processes", None) or {}).values()):
        try:
            p.kill()
        except Exception:
            pass


def bazaar_state(module_results):
    """new (a payload MalwareBazaar lacks: a candidate), known, unknown (lookup failed or
    skipped), or page (a match that isn't a payload)."""
    if not module_results.get("PayloadProcessing"):
        return "page"
    matches = (module_results.get("ExternalIntelProcessing") or {}).get("matches") or []
    if "Bazaar: not found" in matches:
        return "new"
    if any(m.startswith("Bazaar: found") for m in matches):
        return "known"
    return "unknown"


BRIGHT_RED = '\033[1;91m'


def result_color(module_results):
    """Colour of a [RESULT] line: what it means for uploading."""
    return {"new": BRIGHT_RED, "known": SubCrawlColors.GREEN, "unknown": SubCrawlColors.YELLOW,
            "page": SubCrawlColors.CYAN}[bazaar_state(module_results)]


IIS_TITLE = re.compile(r"^\S+ - /")  # IIS listings: "host - /path/"


def is_listing(title, bs, cfg):
    """A directory listing: an "Index of" style title, an IIS title, or an untitled
    Apache/nginx/Python/HFS-style page that is mostly links with a parent-directory link."""
    if bs is None:
        return False
    text = title.get_text().strip().lower() if title is not None else ""
    if text and any(p in text for p in SubCrawlHelpers.get_config(cfg, "crawler", "opendir_title")):
        return True
    if text and IIS_TITLE.match(text):
        return True
    links = [a.get("href") or "" for a in bs.find_all("a")]
    body = bs.get_text(" ").lower()
    return len(links) >= 2 and ("parent directory" in body or "../" in links or "/.." in links)


def served_payload(result_dicts):
    """True if any page in these scrape results was a payload."""
    for result in result_dicts:
        data = result.get("scrape_data") or {}
        if isinstance(data, str):
            data = json.loads(data)
        for entries in data.values():
            if any((e.get("modules") or {}).get("PayloadProcessing") for e in entries):
                return True
    return False


def guess_urls(start_url, expand):
    """(url, reached) guesses for one host: named folders, other ports, then numbered folders."""
    parsed = urlparse(start_url)
    base = parsed.scheme + "://" + parsed.netloc + "/"
    guesses = [(base + folder.strip("/") + "/", "guess") for folder in expand.get("folders") or []]
    for port in expand.get("ports") or []:
        if port != (parsed.port or (443 if parsed.scheme == "https" else 80)):
            scheme = "https" if port == 443 else "http"
            guesses.append(("%s://%s:%d/" % (scheme, parsed.hostname, port), "port"))
    guesses += [(base + "%d/" % n, "guess") for n in range(1, int(expand.get("numbered") or 0) + 1)]
    return guesses


def port_open(host, port, timeout, allow_private):
    """Quick TCP check before any HTTP on a guessed port; never touches non-public addresses."""
    try:
        address = host if allow_private else vetted_address(host, port)
        socket.create_connection((address, port), timeout=timeout).close()
        return True
    except OSError:
        return False


def expand_host(domain_urls, expand):
    """Guess folders and ports on a host that served a payload. Every request counts against
    one budget for the host. Only payloads and listings are hits (listings are followed);
    other pages are recorded like any page; a repeated body is stored once. Every guess is
    tried unless stop_after_identical is set (config.yml: 3, Josh 19 Dec; 0 = never); listings never count."""
    global process_budget
    budget = {"left": int(expand.get("max_guesses") or 60)}
    process_budget = budget
    s_data, bodies = [], {}
    stop_after = int(expand.get("stop_after_identical") or 0)  # 0: never stop early (default)
    parsed = urlparse(domain_urls[0])
    allow_private = bool(process_cfg["crawler"].get("allow_private_targets"))
    try:
        for url, kind in guess_urls(domain_urls[0], expand):
            if budget["left"] <= 0:
                break
            if url in init_pages or url in crawl_pages:
                continue  # already a seed or one of its folders
            if kind == "port":
                budget["left"] -= 1
                if not port_open(parsed.hostname, urlparse(url).port,
                                 float(expand.get("connect_timeout") or 3), allow_private):
                    continue
            process_reached[url] = kind
            crawl_pages.append(url)
            before = len(s_data)
            scrape(url, s_data)
            entry = next((e for e in s_data[before:] if e["url"] == url), None)
            if entry is None:
                continue
            if entry.get("listing"):
                continue  # a real folder, even an empty one: never counts towards stopping
            seen = bodies.get(entry["sha256"], 0)
            bodies[entry["sha256"]] = seen + 1
            if seen:
                entry["data"]["text"] = ""  # same body again: keep URL, status and hash only
            if stop_after and seen + 1 >= stop_after:
                logger.info("[EXPAND] " + SubCrawlHelpers.defang_url(parsed.scheme + "://" + parsed.netloc + "/") +
                            " gave the same page %d times; stopped guessing (stop_after_identical)" % (seen + 1))
                break
    finally:
        process_budget = None
    by_host = {}
    for entry in s_data:
        by_host.setdefault(urlparse(entry["url"]).netloc, []).append(entry)
    return {"crawl_pages": crawl_pages, "scrape_data": json.dumps(by_host)}  # same shape as scrape()


def expand_plan(domain_urls, expand):
    """What --expand could send, for --dry-run: per host, guesses and the budget."""
    hosts = len(domain_urls)
    per_host = [min(len(guess_urls(urls[0], expand)), int(expand.get("max_guesses") or 60))
                for urls in domain_urls.values()]
    return hosts, sum(len(u) for u in domain_urls.values()), sum(per_host)


def summary_line(url, content, module_results):
    """One complete log line per interesting file, so lines from parallel
    workers still read on their own. None if nothing was found."""
    payload = module_results.get("PayloadProcessing") or {}
    clam = (module_results.get("ClamAVProcessing") or {}).get("matches")
    yara_hits = (module_results.get("YARAProcessing") or {}).get("matches") or []
    if not (payload or clam or yara_hits):
        return None
    intel = module_results.get("ExternalIntelProcessing") or {}
    parts = [("[RESULT] NEW " if bazaar_state(module_results) == "new" else "[RESULT] ") +
             "%-10s" % (payload.get("label") or "page"),
             SubCrawlHelpers.defang_url(url), SubCrawlHelpers.get_sha256(content)[:12]]
    if clam:
        parts.append("ClamAV: " + str(clam))
    if yara_hits:
        parts.append("YARA: " + ", ".join(map(str, yara_hits)))
    parts.extend(intel.get("matches") or [])
    return "  ".join(parts)


def read_seed(line, default):
    """(url, source) from a seed line: "url" or "url source". URLs have no spaces."""
    parts = (line or "").split()
    if not parts:
        return "", default
    return parts[0], (parts[1] if len(parts) > 1 else default)


def source_label(sources, default):
    """Every source that named this host, e.g. otx+urlhaus."""
    return "+".join(sorted(sources)) if sources else default


def seed_label(path):
    """A seed file's name without folders or extension, e.g. urls/urlhaus_2026-12-18.txt -> urlhaus_2026-12-18."""
    return os.path.splitext(os.path.basename(path or ""))[0] or "file"


def has_resource(url):
    """True if the URL names a file (a last path segment), e.g. /bins/x86 or /a/setup.msi."""
    path = urlparse(url).path
    return bool(path) and not path.endswith("/") and bool(path.rsplit("/", 1)[-1])


def remove_url_resource(unparsed_url):
    try:
        parsed_url = urlparse(unparsed_url)
        last_slash = parsed_url.path.rindex('/')
        # Cut only the path's last segment (and any query); a plain string
        # replace would also hit the host, e.g. arm.example.com/arm.
        return parsed_url._replace(path=parsed_url.path[:last_slash + 1], params="",
                                   query="", fragment="").geturl()
    except Exception as e:
        logger.error("[URL_PARSER] Error with URL " + unparsed_url + str(e))
        return None


def chunks(lst, n):
    """Yield successive n-sized chunks from lst."""
    for i in range(0, len(lst), n):
        yield lst[i:i + n]


def unique_content(content):
    unique_dict = dict()
    for key in content:
        unique_dict[key] = set(content[key])
    return unique_dict


def str2Class(str):
    return getattr(sys.modules[__name__], str)


def print_classes():
    clsmembers_storage = inspect.getmembers(sys.modules["storage"], inspect.isclass)
    clsmembers_processing = inspect.getmembers(sys.modules["processing"], inspect.isclass)

    print("\n  Available processing modules: ")
    for mod in clsmembers_processing:
        print("  - " + mod[0])

    print("\n  Available storage modules: ")
    for mod in clsmembers_storage:
        print("  - " + mod[0])


def setup_args(argv):
    parser = argparse.ArgumentParser(description="")

    parser.add_argument('-f', '--file', action="store", dest="file_path", help="Path of input URL file")

    parser.add_argument('-k', '--kafka', action="store_true", dest="kafka", help="Use Kafka Queue as input")

    parser.add_argument('-p', '--processing', action="store", dest="processing_modules", help="Processing modules to be executed comma separated.")

    parser.add_argument('-s', '--storage', action="store", dest="storage_modules", help="Storage modules to be executed comma separated.")

    parser.add_argument('--source', action="store", dest="source",
                        help="Source for seed lines that don't name one (a line may be 'url source'); "
                             "default: kafka, or the seed file's name. Shown in submit.py yield.")

    parser.add_argument('--expand', action="store_true", dest="expand",
                        help="On hosts that served a payload, also try common folders and ports "
                             "(the expand section of config.yml). Off by default.")

    parser.add_argument('--dry-run', action="store_true", dest="dry_run",
                        help="Print the plan (hosts, seed URLs, most guesses) and send nothing.")

    parser.add_argument('--allow-private', action="store_true", dest="allow_private", help="Allow crawling hosts on loopback or private addresses (testing only).")

    if len(argv) == 0:
        parser.print_help()
        print_classes()
        sys.exit(0)

    return parser.parse_args()


initialize()

if __name__ == '__main__':
    main(sys.argv[1:])
