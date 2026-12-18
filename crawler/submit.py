#!/usr/bin/env python3
"""Review SubCrawl's upload candidates: payloads MalwareBazaar didn't have when scanned.

Scanning never submits. CandidateStorage saves each candidate; this command
lists them for review, marks the ones not to upload, and uploads the stored
bytes (exactly what the scan saw) to MalwareBazaar on Josh's say.

  python submit.py list [--all]
  python submit.py skip <sha256 or prefix> --reason "why"
  python submit.py bazaar <sha256 or prefix> [--tag TAG ...] [--dry-run] [--force]
"""
import argparse
import json
import os
import re
import sys
import types

import requests
import yaml

from processing.external_intel_processing import ExternalIntelProcessing
from utils import Candidate, SubCrawlHelpers, ensure_tables
from utils.sqlite_model import utcnow

# MalwareBazaar asks for samples no older than this.
FRESH_DAYS = 10
BAZAAR_API = "https://mb-api.abuse.ch/api/v1/"
URLHAUS_URL_API = "https://urlhaus-api.abuse.ch/v1/url/"
TIMEOUT = 60
TAG_RE = re.compile(r"^[A-Za-z0-9.\- ]+$")  # characters MalwareBazaar accepts in a tag


def load_config(path="config.yml"):
    with open(path) as f:
        return yaml.safe_load(f) or {}


def defang(url):
    try:
        return SubCrawlHelpers.defang_url(url)
    except ValueError:  # a host without a dot
        return url.replace("http", "hxxp")


def age_days(cand):
    return (utcnow() - cand.first_seen).days


def find(sha256):
    """One candidate by full SHA-256 or a unique prefix of at least 8 characters."""
    sha256 = sha256.lower().strip()
    if len(sha256) < 8:
        return None, "give at least 8 characters of the SHA-256"
    found = list(Candidate.select().where(Candidate.sha256.startswith(sha256)).limit(2))
    if not found:
        return None, "no candidate matches " + sha256
    if len(found) > 1:
        return None, sha256 + " matches more than one candidate; give more characters"
    return found[0], None


def cmd_list(args):
    query = Candidate.select().order_by(Candidate.first_seen.desc())
    if not args.all:
        query = query.where(Candidate.status == "new")
    rows = list(query)
    if not rows:
        print("No candidates." if args.all else "No candidates waiting for review.")
        return 0
    for cand in rows:
        age = age_days(cand)
        stale = "  (over %d days old: MalwareBazaar wants fresh samples)" % FRESH_DAYS if age >= FRESH_DAYS else ""
        print("%s  %s  %dd%s" % (cand.sha256, cand.status, age, stale))
        print("    type:    %s (%d bytes)" % (cand.file_type, cand.size))
        if cand.status in ("new", "skipped"):
            print("    Bazaar:  not found (at scan, %s UTC)" % cand.first_seen.strftime("%Y-%m-%d %H:%M"))
        print("    URLhaus: %s (file hash)" % (cand.urlhaus or "unknown"))
        for label in json.loads(cand.labels):
            print("    label:   " + label)
        for url in json.loads(cand.urls):
            print("    url:     " + defang(url))
        if cand.reason:
            print("    note:    " + cand.reason)
    return 0


def cmd_skip(args):
    cand, error = find(args.sha256)
    if error:
        print(error, file=sys.stderr)
        return 1
    if cand.status == "submitted":
        print(cand.sha256 + " was already submitted", file=sys.stderr)
        return 1
    cand.status = "skipped"
    cand.reason = args.reason
    cand.save()
    print("Skipped " + cand.sha256 + ": " + args.reason)
    return 0


def _post(url, key, **kwargs):
    resp = requests.post(url, headers={"Auth-Key": key}, timeout=TIMEOUT, **kwargs)
    if resp.status_code >= 400:
        raise RuntimeError("HTTP %d from %s" % (resp.status_code, url))
    return resp.json()


def file_tags(cfg, file_type):
    """Tags from the file type, the same rules the scan's lookups use."""
    return ExternalIntelProcessing._tags(types.SimpleNamespace(cfg=cfg), (file_type or "").lower()) or []


def cmd_bazaar(args, cfg):
    cand, error = find(args.sha256)
    if error:
        print(error, file=sys.stderr)
        return 1
    if cand.status != "new":
        print("%s is %s%s; nothing sent" % (cand.sha256, cand.status, ": " + cand.reason if cand.reason else ""),
              file=sys.stderr)
        return 1
    age = age_days(cand)
    if age >= FRESH_DAYS and not args.force:
        print("%s is %d days old; MalwareBazaar wants samples under %d days. Use --force to send anyway."
              % (cand.sha256, age, FRESH_DAYS), file=sys.stderr)
        return 1
    bad = [t for t in args.tag if not TAG_RE.match(t)]
    if bad:
        print("tags may only use letters, digits, '.', '-' and spaces: " + ", ".join(bad), file=sys.stderr)
        return 1
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if not key:
        print("ABUSECH_AUTH_KEY is not set", file=sys.stderr)
        return 1

    folder = os.path.abspath((cfg.get("candidates") or {}).get("folder") or "samples")
    path = os.path.join(folder, cand.sha256)
    try:
        with open(path, "rb") as f:
            content = f.read()
    except OSError as e:
        print("can't read the stored file: " + str(e), file=sys.stderr)
        return 1
    if SubCrawlHelpers.get_sha256(content) != cand.sha256:
        print(path + " no longer matches its SHA-256; nothing sent", file=sys.stderr)
        return 1

    # Someone may have uploaded it since the scan.
    if _post(BAZAAR_API, key, data={"query": "get_info", "hash": cand.sha256}).get("query_status") == "ok":
        cand.status, cand.reason = "known", "on MalwareBazaar before upload"
        cand.save()
        print(cand.sha256 + " is already on MalwareBazaar; marked known")
        return 1

    urls = json.loads(cand.urls)
    references = []
    for url in urls:
        try:
            found = _post(URLHAUS_URL_API, key, data={"url": url})
        except Exception as e:
            print("URLhaus lookup failed for %s: %s" % (defang(url), e), file=sys.stderr)
            continue
        if found.get("query_status") == "ok" and found.get("urlhaus_reference"):
            references.append(found["urlhaus_reference"])

    tags = []
    for tag in file_tags(cfg, cand.file_type) + args.tag:
        if tag not in tags:
            tags.append(tag)
    meta = {"anonymous": 0, "tags": tags, "delivery_method": "web_download",
            "context": {"comment": "Found at " + ", ".join(defang(u) for u in urls) + " by #subcrawl"}}
    if references:
        meta["references"] = {"urlhaus": references}

    print("File:  %s (%d bytes, %s)" % (cand.sha256, cand.size, cand.file_type))
    print("Send:  " + json.dumps(meta, indent=2))
    if args.dry_run:
        print("Dry run: nothing sent.")
        return 0

    answer = _post(BAZAAR_API, key, data={"json_data": json.dumps(meta)},
                   files={"file": (cand.sha256, content)})
    status = answer.get("query_status", "no answer")
    print("MalwareBazaar: " + status)
    if status == "inserted":
        cand.status, cand.reason = "submitted", "inserted " + utcnow().strftime("%Y-%m-%d %H:%M UTC")
    elif status == "file_already_known":
        cand.status, cand.reason = "known", "file_already_known at upload"
    else:
        return 1
    cand.save()
    return 0 if status == "inserted" else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="Review SubCrawl upload candidates.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_list = sub.add_parser("list", help="candidates waiting for review")
    p_list.add_argument("--all", action="store_true", help="include skipped, submitted and known")
    p_skip = sub.add_parser("skip", help="mark a candidate as not to upload")
    p_skip.add_argument("sha256", help="SHA-256, or a unique prefix of 8+ characters")
    p_skip.add_argument("--reason", required=True, help="why, e.g. goodware or adware")
    p_bazaar = sub.add_parser("bazaar", help="upload a reviewed candidate to MalwareBazaar")
    p_bazaar.add_argument("sha256", help="SHA-256, or a unique prefix of 8+ characters")
    p_bazaar.add_argument("--tag", action="append", default=[], help="extra tag you confirmed (repeatable)")
    p_bazaar.add_argument("--dry-run", action="store_true", help="show what would be sent; send nothing")
    p_bazaar.add_argument("--force", action="store_true", help="send even if over %d days old" % FRESH_DAYS)
    args = parser.parse_args(argv)

    ensure_tables()
    if args.command == "bazaar":
        try:
            return cmd_bazaar(args, load_config())
        except Exception as e:
            print("Upload stopped: " + str(e), file=sys.stderr)
            return 1
    return {"list": cmd_list, "skip": cmd_skip}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
