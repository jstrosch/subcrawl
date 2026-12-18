#!/usr/bin/env python3
"""Review SubCrawl's upload candidates: payloads MalwareBazaar didn't have when scanned.

Scanning never submits. CandidateStorage saves each candidate; this command
lists them for review, marks the ones not to upload, and uploads the stored
bytes (exactly what the scan saw) to MalwareBazaar on Josh's say.

  python submit.py list [--all]
  python submit.py skip <#, sha256 or prefix> --reason "why"
  python submit.py bazaar <#, sha256 or prefix> [--tag TAG ...] [--dry-run] [--force]
  python submit.py bazaar --pending [--dry-run]   (everything not skipped)
  python submit.py status   (MalwareBazaar holds uploads before publishing them)
"""
import argparse
import json
import os
import re
import sys

import requests
import yaml

from processing.payload_processing import payload_tags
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
    """One candidate by its list number (#), full SHA-256, or a unique prefix of 8+ characters."""
    sha256 = sha256.lower().strip().lstrip("#")
    if sha256.isdigit() and len(sha256) < 8:  # a list number, e.g. 3 or #3
        cand = Candidate.get_or_none(Candidate.id == int(sha256))
        return (cand, None) if cand else (None, "no candidate #" + sha256)
    if len(sha256) < 8:
        return None, "give a list number (e.g. 3) or at least 8 characters of the SHA-256"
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
        print("[%d] %s  %s  %dd%s" % (cand.id, cand.sha256, cand.status, age, stale))
        print("    type:    %s (%d bytes)" % (cand.file_type, cand.size))
        if cand.tags and json.loads(cand.tags):
            print("    tags:    " + ", ".join(json.loads(cand.tags)))
        if cand.status in ("new", "skipped"):
            print("    Bazaar:  not found (at scan, %s UTC)" % cand.first_seen.strftime("%Y-%m-%d %H:%M"))
        print("    URLhaus: %s (file hash)" % (cand.urlhaus or "unknown"))
        for label in json.loads(cand.labels):
            print("    label:   " + label)
        for url in json.loads(cand.urls):
            print("    url:     " + defang(url))
        if cand.reason:
            print("    note:    " + cand.reason)
        if cand.status in ("submitted", "known"):
            print("    public:  " + public_line(cand))
    return 0


def public_line(cand):
    if cand.published_at:
        return "since %s UTC%s" % (cand.published_at.strftime("%Y-%m-%d %H:%M"),
                                   " (" + cand.signature + ")" if cand.signature else "")
    since = cand.submitted_at or cand.first_seen
    hours = int((utcnow() - since).total_seconds() // 3600)
    return "not yet (%s); run: python submit.py status" % (
        "%d days" % (hours // 24) if hours >= 48 else "%d hours" % hours)


def cmd_status(args):
    """Recheck submitted and known files: MalwareBazaar publishes uploads only after a hold."""
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if not key:
        print("ABUSECH_AUTH_KEY is not set", file=sys.stderr)
        return 1
    rows = list(Candidate.select().where(Candidate.status.in_(["submitted", "known"]))
                .order_by(Candidate.first_seen))
    if not rows:
        print("Nothing submitted yet.")
        return 0
    failed = 0
    for cand in rows:
        if not cand.published_at:
            try:
                answer = _post(BAZAAR_API, key, data={"query": "get_info", "hash": cand.sha256})
            except Exception as e:
                print("[%d] %s  check failed: %s" % (cand.id, cand.sha256, e))
                failed += 1
                continue
            if answer.get("query_status") == "ok":
                cand.published_at = utcnow()
                cand.signature = ((answer.get("data") or [{}])[0] or {}).get("signature")
                cand.save()
        print("[%d] %s  %s  public: %s" % (cand.id, cand.sha256, cand.status, public_line(cand)))
    return 1 if failed else 0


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


# Tags that hold a file out of --pending batches for a decision: legitimate
# tools abused by attackers, which MalwareBazaar's policy makes a judgement call.
HELD_TAGS = {"ScreenConnect": "legitimate remote-access tool set up by an attacker"}


def file_tags(cfg, cand):
    """Tags saved at scan time; older candidates fall back to their file type."""
    if cand.tags:
        return json.loads(cand.tags)
    return payload_tags(cfg, "", b"", (cand.file_type or "").lower()) or []


class Refused(Exception):
    """A candidate that must not be sent; nothing was sent."""


def cmd_bazaar(args, cfg):
    bad = [t for t in args.tag if not TAG_RE.match(t)]
    if bad:
        print("tags may only use letters, digits, '.', '-' and spaces: " + ", ".join(bad), file=sys.stderr)
        return 1
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if not key:
        print("ABUSECH_AUTH_KEY is not set", file=sys.stderr)
        return 1

    if not args.pending:
        cand, error = find(args.sha256)
        if error:
            print(error, file=sys.stderr)
            return 1
        try:
            return 0 if upload_one(cand, args, cfg, key) in ("inserted", "dry run") else 1
        except Refused as e:
            print(str(e), file=sys.stderr)
            return 1

    # Batch: every candidate still waiting for review. Skipping is the review.
    pending = list(Candidate.select().where(Candidate.status == "new").order_by(Candidate.first_seen))
    if not pending:
        print("No candidates waiting.")
        return 0
    outcomes = {}
    for cand in pending:
        print("\n== [%d] %s" % (cand.id, cand.sha256))
        held = [t for t in json.loads(cand.tags or "[]") if t in HELD_TAGS]
        if held:
            outcome = "held"
            print("Held: %s (%s). Upload it by number if you mean to." % (held[0], HELD_TAGS[held[0]]))
            outcomes[outcome] = outcomes.get(outcome, 0) + 1
            continue
        try:
            outcome = upload_one(cand, args, cfg, key)
        except Refused as e:
            outcome = "refused"
            print(str(e))
        except Exception as e:  # one file's failure doesn't stop the rest
            outcome = "error"
            print("Error: " + str(e))
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
    print("\n%s %d candidate(s): %s" % ("Dry run of" if args.dry_run else "Sent", len(pending),
                                     ", ".join("%d %s" % (n, k) for k, n in sorted(outcomes.items()))))
    return 0 if set(outcomes) <= {"inserted", "dry run", "held"} else 1


def upload_one(cand, args, cfg, key):
    """Check, build and (unless dry run) upload one candidate; returns the outcome."""
    if cand.status != "new":
        raise Refused("%s is %s%s; nothing sent" % (cand.sha256, cand.status,
                                                   ": " + cand.reason if cand.reason else ""))
    age = age_days(cand)
    if age >= FRESH_DAYS and not args.force:
        raise Refused("%s is %d days old; MalwareBazaar wants samples under %d days. Use --force to send anyway."
                      % (cand.sha256, age, FRESH_DAYS))

    folder = os.path.abspath((cfg.get("candidates") or {}).get("folder") or "samples")
    path = os.path.join(folder, cand.sha256)
    try:
        with open(path, "rb") as f:
            content = f.read()
    except OSError as e:
        raise Refused("can't read the stored file: " + str(e))
    if SubCrawlHelpers.get_sha256(content) != cand.sha256:
        raise Refused(path + " no longer matches its SHA-256; nothing sent")

    # Someone may have uploaded it since the scan.
    if _post(BAZAAR_API, key, data={"query": "get_info", "hash": cand.sha256}).get("query_status") == "ok":
        cand.status, cand.reason = "known", "on MalwareBazaar before upload"
        cand.save()
        print(cand.sha256 + " is already on MalwareBazaar; marked known")
        return "known"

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
    for tag in file_tags(cfg, cand) + args.tag:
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
        return "dry run"

    answer = _post(BAZAAR_API, key, data={"json_data": json.dumps(meta)},
                   files={"file": (cand.sha256, content)})
    status = answer.get("query_status", "no answer")
    print("MalwareBazaar: " + status)
    if status == "inserted":
        cand.status, cand.submitted_at = "submitted", utcnow()
        cand.reason = "inserted " + cand.submitted_at.strftime("%Y-%m-%d %H:%M UTC")
        cand.save()
        return "inserted"
    if status == "file_already_known":
        cand.status, cand.reason = "known", "file_already_known at upload"
        cand.save()
        return "known"
    return "rejected: " + status


def main(argv=None):
    parser = argparse.ArgumentParser(description="Review SubCrawl upload candidates.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_list = sub.add_parser("list", help="candidates waiting for review")
    p_list.add_argument("--all", action="store_true", help="include skipped, submitted and known")
    p_skip = sub.add_parser("skip", help="mark a candidate as not to upload")
    p_skip.add_argument("sha256", help="list number (#), SHA-256, or a unique prefix of 8+ characters")
    p_skip.add_argument("--reason", required=True, help="why, e.g. goodware or adware")
    p_bazaar = sub.add_parser("bazaar", help="upload a reviewed candidate to MalwareBazaar")
    target = p_bazaar.add_mutually_exclusive_group(required=True)
    target.add_argument("sha256", nargs="?", help="list number (#), SHA-256, or a unique prefix of 8+ characters")
    target.add_argument("--pending", action="store_true",
                        help="every candidate still waiting (not skipped); try --dry-run first")
    p_bazaar.add_argument("--tag", action="append", default=[],
                          help="extra tag you confirmed (repeatable; with --pending it goes on every file)")
    p_bazaar.add_argument("--dry-run", action="store_true", help="show what would be sent; send nothing")
    p_bazaar.add_argument("--force", action="store_true", help="send even if over %d days old" % FRESH_DAYS)
    sub.add_parser("status", help="recheck whether submitted files are public on MalwareBazaar yet")
    args = parser.parse_args(argv)

    ensure_tables()
    if args.command == "bazaar":
        try:
            return cmd_bazaar(args, load_config())
        except Exception as e:
            print("Upload stopped: " + str(e), file=sys.stderr)
            return 1
    return {"list": cmd_list, "skip": cmd_skip, "status": cmd_status}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
