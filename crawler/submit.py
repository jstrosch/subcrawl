#!/usr/bin/env python3
"""Review SubCrawl's upload candidates: payloads MalwareBazaar didn't have when scanned.

Scanning never submits. CandidateStorage saves each candidate; this command
lists them for review and marks the ones not to upload. Uploading comes next.

  python submit.py list [--all]
  python submit.py skip <sha256 or prefix> --reason "why"
"""
import argparse
import datetime
import json
import sys

from utils import Candidate, SubCrawlHelpers, ensure_tables

# MalwareBazaar asks for samples no older than this.
FRESH_DAYS = 10


def defang(url):
    try:
        return SubCrawlHelpers.defang_url(url)
    except ValueError:  # a host without a dot
        return url.replace("http", "hxxp")


def age_days(cand):
    return (datetime.datetime.utcnow() - cand.first_seen).days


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
        print("    URLhaus: %s" % (cand.urlhaus or "unknown"))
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


def main(argv=None):
    parser = argparse.ArgumentParser(description="Review SubCrawl upload candidates.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_list = sub.add_parser("list", help="candidates waiting for review")
    p_list.add_argument("--all", action="store_true", help="include skipped, submitted and known")
    p_skip = sub.add_parser("skip", help="mark a candidate as not to upload")
    p_skip.add_argument("sha256", help="SHA-256, or a unique prefix of 8+ characters")
    p_skip.add_argument("--reason", required=True, help="why, e.g. goodware or adware")
    args = parser.parse_args(argv)

    ensure_tables()
    return {"list": cmd_list, "skip": cmd_skip}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
