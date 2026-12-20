#!/usr/bin/env python3
"""Review SubCrawl's upload candidates: payloads MalwareBazaar didn't have when scanned.

Scanning never submits. CandidateStorage saves each candidate; this command
lists them for review, marks the ones not to upload, and uploads the stored
bytes (exactly what the scan saw) to MalwareBazaar on Josh's say.

  python submit.py list [--all] [--type T ...] [--host H]
  python submit.py show <n>
  python submit.py skip <n> --reason "why"
  python submit.py skip --pending --type js --reason "why"   (a filter is required)
  python submit.py unskip <n>
  python submit.py bazaar <n> [--tag TAG ...] [--dry-run] [--force]
  python submit.py bazaar --pending [--type T ...] [--host H | --host-of N] [--dry-run]
  python submit.py status   (MalwareBazaar holds uploads before publishing them)
  python submit.py yield    (what each seed source and way of reaching found)
  python submit.py urlhaus <n> [--tag TAG ...] [--dry-run]   (payload URLs URLhaus doesn't list)
  python submit.py urlhaus --pending [--type T ...] [--host H | --host-of N] [--dry-run]
  python submit.py urlhaus --url URL [--tag TAG ...] [--dry-run]   (one URL you spotted)
  python submit.py add <file> --source "how you got it" [--url URL ...] [--tag TAG ...]
      (a file you extracted yourself; it then goes through list, show and bazaar.
       In the container, put it in the samples folder first.)

<n> is the list number, a full SHA-256, or a unique prefix of 8+ characters.
--type matches the file's tags (exe, dll, elf, msi, ps1, js, sh, ...).
--host takes a host or a unique prefix; --host-of N means the host of candidate N
(list shows it on each host line).
"""
import argparse
import json
import os
import re
import sys
import time

from urllib.parse import urlparse

import requests
import yaml

try:
    import magic
except ImportError:  # libmagic missing: add can't run, everything else can
    magic = None

from processing.payload_processing import payload_tags
from utils import Candidate, SubCrawlHelpers, ensure_tables
from utils.sqlite_model import utcnow
from utils.safe_http import crawl_session

# MalwareBazaar asks for samples no older than this.
FRESH_DAYS = 10
BAZAAR_API = "https://mb-api.abuse.ch/api/v1/"
URLHAUS_URL_API = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_SUBMIT_API = "https://urlhaus.abuse.ch/api/"  # submissions: a different host from lookups
TIMEOUT = 60
SOURCE_MAX = 300  # --source note length; it is sent as the upload comment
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


def host_of(cand):
    urls = json.loads(cand.urls)
    return (urlparse(urls[0]).hostname or "") if urls else ""


class SelectError(Exception):
    """A --host / --host-of that doesn't pick exactly one host."""


def has_filter(args):
    return bool(getattr(args, "type", None) or getattr(args, "host", None) or getattr(args, "host_of", None))


def resolve_host(args):
    """The one host --host-of or --host names, or "" for none."""
    if getattr(args, "host_of", None) and getattr(args, "host", None):
        raise SelectError("give --host or --host-of, not both")
    if getattr(args, "host_of", None):
        cand, error = find(args.host_of)
        if error:
            raise SelectError(error)
        if not host_of(cand):
            raise SelectError("candidate %d was added by hand and has no host" % cand.id)
        return host_of(cand)
    want = (getattr(args, "host", None) or "").lower()
    if not want:
        return ""
    hosts = {(urlparse(u).hostname or "") for c in Candidate.select() for u in json.loads(c.urls)}
    if want in hosts:
        return want
    matches = sorted(h for h in hosts if h.startswith(want))
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise SelectError("no candidate host starts with " + want)
    raise SelectError(want + " matches several hosts: " + ", ".join(matches) + "; give more of it")


def select(args, cfg, statuses):
    """Candidates in the given statuses, narrowed by --type and --host / --host-of."""
    host = resolve_host(args)
    rows = list(Candidate.select().where(Candidate.status.in_(statuses)).order_by(Candidate.id))
    types = {t.lower() for t in getattr(args, "type", None) or []}
    if types:
        rows = [c for c in rows if types & {t.lower() for t in file_tags(cfg, c)}]
    if host:
        rows = [c for c in rows if any((urlparse(u).hostname or "") == host for u in json.loads(c.urls))]
    return rows


def short_labels(cand):
    """ClamAV/YARA labels in brief, e.g. 'Gafgyt (ClamAV)'. Source notes are shown in place of the URL."""
    out = []
    for label in json.loads(cand.labels):
        source, _, name = label.partition(": ")
        if source == "Source":
            continue
        if source == "ClamAV":
            name = name.split(".")[2].rsplit("-", 2)[0] if name.count(".") >= 2 else name
        out.append("%s (%s)" % (name, source))
    return ", ".join(out)


def cmd_list(args, cfg):
    """Two queues: files for MalwareBazaar, then payload URLs for URLhaus."""
    statuses = ["new", "skipped", "submitted", "known"] if args.all else ["new"]
    rows = select(args, cfg, statuses)
    print("Files for MalwareBazaar")
    if rows:
        list_files(rows, cfg)
    else:
        print("  none" + ("" if args.all else " waiting for review"))
    print("\nURLs for URLhaus")
    list_urls(args, cfg)
    orphans = orphan_files(cfg)
    if orphans:
        print("\n%d file(s) in the samples folder have no candidate (a crawl stopped before storing "
              "its batch). Re-crawl their hosts, or add one by hand (submit.py add --help):" % len(orphans))
        for name in orphans[:10]:
            print("  " + name)
    return 0


def orphan_files(cfg):
    """Samples a crawl worker saved whose batch was never stored, so no candidate points to them."""
    folder = os.path.abspath((cfg.get("candidates") or {}).get("folder") or "samples")
    try:
        names = {n for n in os.listdir(folder) if re.fullmatch(r"[0-9a-f]{64}", n)}
    except OSError:
        return []
    known = {c.sha256 for c in Candidate.select(Candidate.sha256)}
    return sorted(names - known)


def list_urls(args, cfg):
    """Payload URLs URLhaus didn't list; with --all also those sent, listed since or found down."""
    lines, hidden = [], 0
    for cand in select(args, cfg, ["new", "submitted", "known", ON_BAZAAR] + (["skipped"] if args.all else [])):
        for url, state in urlhaus_targets(cand):
            if state == "catch-all":
                hidden += 1
            elif state is None or (args.all and state != "unknown"):
                lines.append((urlparse(url).hostname or "", cand, url, state))
    if not lines:
        print("  none" + ("" if args.all else " waiting"))
    else:
        # One line per file, its URLs beneath: urlhaus <n> sends every waiting URL of that file.
        id_w = max(len("[%d]" % c.id) for _, c, _, _ in lines)
        by_file = {}
        for host, cand, url, state in lines:
            by_file.setdefault(cand.id, (host, cand, []))[2].append((url, state))
        for host, cand, urls in sorted(by_file.values(), key=lambda f: (f[0], f[1].id)):
            origins = json.loads(cand.origins or "{}")
            print("  %-*s %s  %s  %s" % (id_w, "[%d]" % cand.id, " ".join(file_tags(cfg, cand)) or "-",
                                       cand.signature or "-", cand.sha256[:12]))
            for url, state in sorted(urls):
                origin = origins.get(url) or {}
                print("  %s   %s  (%s)%s" % (" " * id_w, defang(url), origin.get("reached") or "?",
                                           "  " + URL_STATES[state] if state else ""))
    waiting = sum(1 for l in lines if l[3] is None)
    print("\n%d URL(s) waiting. Send: submit.py urlhaus <n> (every waiting URL under that file), or --pending "
          "(try --dry-run first)."
          % waiting + ("  %d guessed path(s) on catch-all hosts left out." % hidden if hidden else ""))


def list_files(rows, cfg):
    groups = {}
    for cand in rows:
        groups.setdefault(host_of(cand), []).append(cand)
    def cut(text, width):
        return text if len(text) <= width else text[:width - 3] + "..."

    tag_text = {c.id: " ".join(file_tags(cfg, c)) or "-" for c in rows}
    label_text = {c.id: cut(short_labels(c) or "-", 30) for c in rows}
    tag_w = min(24, max(len(t) for t in tag_text.values()))
    label_w = max(len(t) for t in label_text.values())
    id_w = max(len("[%d]" % c.id) for c in rows)
    last_host = None
    for cand in sorted(rows, key=lambda c: (host_of(c), c.id)):
        if host_of(cand) != last_host:
            last_host = host_of(cand)
            group = groups[last_host]
            if last_host:
                print("%s  (%d file%s: --host-of %d)" % (last_host, len(group),
                                                         "" if len(group) == 1 else "s", group[0].id))
            else:
                print("added by hand  (%d file%s)" % (len(group), "" if len(group) == 1 else "s"))
        age = age_days(cand)
        urls = json.loads(cand.urls)
        more = " (+%d more)" % (len(urls) - 1) if len(urls) > 1 else ""
        where = defang(urls[0]) if urls else cut("; ".join(
            label.partition(": ")[2] for label in json.loads(cand.labels) if label.startswith("Source: ")), 60)
        print("  %-*s %-9s %-*s  %-*s  %3dd%s  %s%s" % (
            id_w, "[%d]" % cand.id, cand.status, tag_w, cut(tag_text[cand.id], tag_w), label_w, label_text[cand.id],
            age, "!" if age >= FRESH_DAYS else " ", where, more))
    print("\n%d candidate(s). Details: submit.py show <n>. Over %d days old: marked !"
          % (len(rows), FRESH_DAYS))


def added_by_hand(cand):
    """True for files recorded with submit.py add (they carry a Source label) rather than by a scan."""
    return any(label.startswith("Source: ") for label in json.loads(cand.labels or "[]"))


def cmd_show(args, cfg):
    cand, error = find(args.sha256)
    if error:
        print(error, file=sys.stderr)
        return 1
    age = age_days(cand)
    stale = "  (over %d days old: MalwareBazaar wants fresh samples)" % FRESH_DAYS if age >= FRESH_DAYS else ""
    print("[%d] %s  %s  %dd%s" % (cand.id, cand.sha256, cand.status, age, stale))
    print("    type:    %s (%d bytes)" % (cand.file_type, cand.size))
    print("    tags:    " + (", ".join(file_tags(cfg, cand)) or "-"))
    if cand.status in ("new", "skipped") and not added_by_hand(cand):
        print("    Bazaar:  not found (at scan, %s UTC)" % cand.first_seen.strftime("%Y-%m-%d %H:%M"))
    elif cand.status in ("new", "skipped"):
        print("    Bazaar:  not checked yet (added by hand; bazaar checks before sending)")
    elif cand.status == ON_BAZAAR:
        print("    Bazaar:  found (at scan%s); file not kept, only its URLs are for URLhaus"
              % (", " + cand.signature if cand.signature else ""))
    print("    URLhaus file: %s (by hash: has URLhaus seen this file anywhere)" % (cand.urlhaus or "unknown"))
    for label in json.loads(cand.labels):
        print("    label:   " + label)
    origins = json.loads(cand.origins or "{}")
    for url, state in urlhaus_targets(cand):
        origin = origins.get(url) or {}
        note = {None: "waiting for URLhaus", "unknown": ""}.get(state, URL_STATES.get(state, ""))
        if origin.get("urlhaus_answer") and state in ("sent", None):
            note += ("; last answer" if state is None else "") + ": " + origin["urlhaus_answer"]
        print("    url:     %s  (%s)%s" % (defang(url), origin.get("reached") or "?", "  URLhaus: " + note if note else ""))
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


def cmd_skip(args, cfg):
    if args.queue == "urlhaus":
        skipped = 0
        host = resolve_host(args)  # with --host / --host-of, only that host's URLs (Josh, 20 Dec)
        for cand in select(args, cfg, ["new", "submitted", "known", ON_BAZAAR]):
            origins = json.loads(cand.origins or "{}")
            waiting = [url for url, state in urlhaus_targets(cand)
                       if state is None and (not host or (urlparse(url).hostname or "") == host)]
            for url in waiting:
                origins.setdefault(url, {}).update({"urlhaus": "skipped", "urlhaus_skip_reason": args.reason})
            if waiting:
                cand.origins = json.dumps(origins)
                cand.save()
                skipped += len(waiting)
                print("Skipped %d URL(s) of [%d]: %s" % (len(waiting), cand.id, args.reason))
        print("%d URL(s) skipped. Undo: submit.py unskip <n>." % skipped)
        return 0
    if args.queue == "bazaar":
        rows = select(args, cfg, ["new"])
    elif args.pending:
        if not has_filter(args):
            print("skip --pending needs --type, --host or --host-of, so the whole queue isn't skipped by accident",
                  file=sys.stderr)
            return 1
        rows = select(args, cfg, ["new"])
    else:
        if has_filter(args):
            print("--type, --host and --host-of go with --pending", file=sys.stderr)
            return 1
        cand, error = find(args.sha256)
        if error:
            print(error, file=sys.stderr)
            return 1
        if cand.status == "submitted":
            print(cand.sha256 + " was already submitted", file=sys.stderr)
            return 1
        rows = [cand]
    for cand in rows:
        cand.status, cand.reason = "skipped", args.reason
        cand.save()
        print("Skipped [%d] %s: %s" % (cand.id, cand.sha256, args.reason))
    if args.pending or args.queue:
        print("%d skipped." % len(rows))
    return 0


def cmd_unskip(args, cfg):
    cand, error = find(args.sha256)
    if error:
        print(error, file=sys.stderr)
        return 1
    if cand.status != "skipped":
        origins = json.loads(cand.origins or "{}")
        back = [url for url, o in origins.items() if (o or {}).get("urlhaus") == "skipped"]
        if not back:
            print("[%d] is %s, not skipped" % (cand.id, cand.status), file=sys.stderr)
            return 1
        for url in back:
            origins[url]["urlhaus"] = "not listed"
            origins[url].pop("urlhaus_skip_reason", None)
        cand.origins = json.dumps(origins)
        cand.save()
        print("[%d]: %d URL(s) back in the URLhaus queue" % (cand.id, len(back)))
        return 0
    folder = os.path.abspath((cfg.get("candidates") or {}).get("folder") or "samples")
    back = "new" if os.path.exists(os.path.join(folder, cand.sha256)) else ON_BAZAAR  # no file: URL only
    cand.status, cand.reason = back, "unskipped " + utcnow().strftime("%Y-%m-%d") + \
        " (was skipped: " + (cand.reason or "") + ")"
    cand.save()
    print("[%d] is back in the queue" % cand.id)
    return 0


# abuse.ch answers 502/503/504 now and then when busy. Those, and dropped
# connections, are retried after a growing wait; every other error is final.
RETRY_STATUSES = (502, 503, 504)
RETRY_WAITS = (5, 15, 45)  # seconds before each retry
PACE_SECONDS = 1.0  # minimum gap between requests, so batches don't hammer the API
_last_request = [0.0]
_last_retried = [False]  # did the last _post need a retry? (an upload may have landed on an earlier try)


def _sleep(seconds):  # tests replace this
    time.sleep(seconds)


def _post(url, key, raw=False, **kwargs):
    """POST to an abuse.ch API, paced, retrying busy answers. Retrying an upload is safe:
    if the first try did land, MalwareBazaar answers file_already_known and nothing is sent twice.
    The caller can't then tell its own upload from someone else's: _last_retried says a retry happened."""
    _last_retried[0] = False
    for attempt in range(len(RETRY_WAITS) + 1):
        gap = PACE_SECONDS - (time.monotonic() - _last_request[0])
        if gap > 0:
            _sleep(gap)
        _last_request[0] = time.monotonic()
        try:
            resp = requests.post(url, headers={"Auth-Key": key}, timeout=TIMEOUT, **kwargs)
        except (requests.ConnectionError, requests.Timeout) as e:
            problem, error = type(e).__name__, RuntimeError("no answer from %s: %s" % (url, type(e).__name__))
        else:
            if resp.status_code < 400:
                return resp if raw else resp.json()
            problem, error = "HTTP %d" % resp.status_code, RuntimeError("HTTP %d from %s" % (resp.status_code, url))
            if resp.status_code not in RETRY_STATUSES:
                raise error
        if attempt == len(RETRY_WAITS):
            raise error
        wait = RETRY_WAITS[attempt]
        print("abuse.ch busy (%s); retrying in %ds (%d of %d)" % (problem, wait, attempt + 1, len(RETRY_WAITS)),
              file=sys.stderr)
        _last_retried[0] = True
        _sleep(wait)


# Tags that hold a file out of --pending batches for a decision: legitimate
# tools abused by attackers, which MalwareBazaar's policy makes a judgement call.
HELD_TAGS = {name: "legitimate remote-access tool set up by an attacker"
             for name in ("ScreenConnect", "GoToResolve", "AnyDesk", "Atera", "SimpleHelp", "NetSupport")}


def file_tags(cfg, cand):
    """Tags saved at scan time; older candidates fall back to their file type."""
    if cand.tags:
        return json.loads(cand.tags)
    return payload_tags(cfg, "", b"", (cand.file_type or "").lower()) or []


def keep_tags(cfg, cand, extra):
    """Store --tag values on the candidate, so later commands (urlhaus after bazaar) reuse them."""
    tags = file_tags(cfg, cand)
    added = [t for t in extra if t not in tags]
    if added:
        cand.tags = json.dumps(tags + added)
        cand.save()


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

    if not args.pending and has_filter(args):
        print("--type, --host and --host-of go with --pending", file=sys.stderr)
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
    pending = select(args, cfg, ["new"])
    if not pending:
        print("No candidates waiting.")
        return 0
    outcomes = {}
    for cand in pending:
        print("\n== [%d] %s" % (cand.id, cand.sha256))
        held = [t for t in file_tags(cfg, cand) if t in HELD_TAGS]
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
    known = _post(BAZAAR_API, key, data={"query": "get_info", "hash": cand.sha256}).get("query_status")
    if known not in ("ok", "hash_not_found"):
        raise RuntimeError("MalwareBazaar answered %s to the check; nothing sent" % known)
    if known == "ok":
        if args.dry_run:  # dry runs record nothing
            print(cand.sha256 + " is already on MalwareBazaar (dry run: not recorded; a real run marks it known)")
            return "known"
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
    # A file added by hand carries its --source note; send it with or without a URL.
    sources = [label.partition(": ")[2] for label in json.loads(cand.labels) if label.startswith("Source: ")]
    # The comment names no tool (Josh, 20 Dec): only the source note and where the file was found.
    where = ["Found at " + ", ".join(defang(u) for u in urls)] if urls else []
    meta = {"anonymous": 0, "tags": tags, "delivery_method": "web_download" if urls else "other"}
    if sources + where:
        meta["context"] = {"comment": "; ".join(sources + where)}
    if references:
        meta["references"] = {"urlhaus": references}

    print("File:  %s (%d bytes, %s)" % (cand.sha256, cand.size, cand.file_type))
    print("Send:  " + json.dumps(meta, indent=2))
    if args.dry_run:
        print("Dry run: nothing sent.")
        return "dry run"

    keep_tags(cfg, cand, args.tag)
    answer = _post(BAZAAR_API, key, data={"json_data": json.dumps(meta)},
                   files={"file": (cand.sha256, content)})
    status = answer.get("query_status", "no answer")
    print("MalwareBazaar: " + status)
    if status == "inserted":
        cand.status, cand.submitted_at = "submitted", utcnow()
        cand.reason = "inserted " + cand.submitted_at.strftime("%Y-%m-%d %H:%M UTC")
        cand.save()
        return "inserted"
    if status == "file_already_known" and _last_retried[0]:
        # An earlier try may have landed before the connection failed: ours or someone else's.
        cand.status = "known"
        cand.reason = ("unconfirmed: file_already_known after a retried upload; our first try may have "
                       "landed. Check the reporter on MalwareBazaar (submit.py status shows when it is public)")
        cand.save()
        print("Not confirmed: the upload was retried and MalwareBazaar now knows the file. It may be our "
              "first try. Check the reporter on MalwareBazaar; submit.py status shows when it is public.")
        return "unconfirmed"
    if status == "file_already_known":
        cand.status, cand.reason = "known", "file_already_known at upload"
        cand.save()
        return "known"
    return "rejected: " + status


def origin_of(cand):
    """(source, reached) for the URL a candidate was first seen at; hand-added and older files say so."""
    urls = json.loads(cand.urls or "[]")
    first = json.loads(cand.origins or "{}").get(urls[0]) if urls else None
    if first:  # a crawl found it first, even if a note was added by hand later
        return first.get("source") or "unknown", first.get("reached") or "unknown"
    if not urls or added_by_hand(cand):
        return "manual", "manual"
    return "unknown", "unknown"


def cmd_yield(args, cfg):
    """Files MalwareBazaar lacked, per seed source and way reached, and what became of them."""
    rows, url_rows = {}, {}
    for cand in Candidate.select():
        origins = json.loads(cand.origins or "{}")
        for url, state in urlhaus_targets(cand):
            origin = origins.get(url) or {}
            if state in ("catch-all", "unknown", "skipped") or origin.get("urlhaus") == "listed":
                continue  # listed at scan: nothing for us to add
            key = (origin.get("source") or "unknown", origin.get("reached") or "unknown")
            c = url_rows.setdefault(key, {"urls": 0, "sent": 0, "listed": 0, "down": 0, "waiting": 0})
            c["urls"] += 1
            c[{None: "waiting"}.get(state, state)] += 1
        if cand.status == ON_BAZAAR:
            continue  # only its URL is new
        counts = rows.setdefault(origin_of(cand), {"files": 0, "submitted": 0, "public": 0, "known": 0,
                                                   "skipped": 0, "new": 0})
        counts["files"] += 1
        counts[cand.status] = counts.get(cand.status, 0) + 1
        if cand.status == "submitted" and cand.published_at:
            counts["public"] += 1
    if not rows and not url_rows:
        print("No candidates yet.")
        return 0
    yield_urls(url_rows)
    if not rows:
        return 0
    print()
    source_w = max(len("source"), *(len(s) for s, _ in rows))
    print("%-*s  %-8s %6s %10s %7s %6s %8s %5s" % (source_w, "source", "reached", "files", "submitted",
                                                 "public", "known", "skipped", "new"))
    for (source, reached), c in sorted(rows.items(), key=lambda kv: (-kv[1]["files"], kv[0])):
        print("%-*s  %-8s %6d %10d %7d %6d %8d %5d" % (source_w, source, reached, c["files"], c["submitted"],
                                                     c["public"], c["known"], c["skipped"], c["new"]))
    print("\nfiles: payloads MalwareBazaar lacked at scan. submitted/public: your uploads and how many are "
          "public. Counted by the URL each file was first seen at; 'unknown' is from before this was recorded.")
    return 0


ON_BAZAAR = "on-bazaar"  # MalwareBazaar had the file at scan; only its URL is for URLhaus
URL_STATES = {"sent": "already sent", "listed": "URLhaus lists it", "catch-all":
              "guessed path on a host serving this file at several paths", "down": "not serving it when checked",
              "skipped": "skipped by you"}


def yield_urls(url_rows):
    if not url_rows:
        return
    source_w = max(len("source"), *(len(s) for s, _ in url_rows))
    print("%-*s  %-8s %5s %5s %13s %5s %8s" % (source_w, "source", "reached", "URLs", "sent", "listed since",
                                              "down", "waiting"))
    for (source, reached), c in sorted(url_rows.items(), key=lambda kv: (-kv[1]["urls"], kv[0])):
        print("%-*s  %-8s %5d %5d %13d %5d %8d" % (source_w, source, reached, c["urls"], c["sent"], c["listed"],
                                                  c["down"], c["waiting"]))
    print("\nURLs: payload URLs URLhaus didn't list at scan (catch-all guesses left out). sent: by you; "
          "listed since: URLhaus added them before you sent; down: not serving when checked.")


def urlhaus_targets(cand):
    """(url, state) for each of the candidate's URLs; state None means waiting to go to URLhaus.
    Guessed URLs on a host where the same file showed up at several paths are artefacts of a
    server that answers every path with it, not real distribution URLs."""
    urls = json.loads(cand.urls or "[]")
    origins = json.loads(cand.origins or "{}")
    per_host = {}  # by hostname, so a guessed port counts as the same host
    for url in urls:
        host = urlparse(url).hostname or ""
        per_host[host] = per_host.get(host, 0) + 1
    out = []
    for url in urls:
        origin = origins.get(url) or {}
        seen = origin.get("urlhaus")
        if seen == "submitted":
            out.append((url, "sent"))
        elif seen in ("listed", "listed later"):
            out.append((url, "listed"))
        elif origin.get("reached") in ("guess", "port") and per_host[urlparse(url).hostname or ""] > 1:
            out.append((url, "catch-all"))
        elif seen == "down":
            out.append((url, "down"))
        elif seen == "skipped":
            out.append((url, "skipped"))
        elif seen == "not listed":
            out.append((url, None))
        else:
            out.append((url, "unknown"))  # not checked at scan (older or hand-added): urlhaus N checks it
    return out


def fetch_once(url, limit):
    """(status, body up to limit+1 bytes) from one GET: public addresses only, no redirects."""
    session = crawl_session(False)
    try:
        resp = session.get(url, timeout=TIMEOUT, stream=True, allow_redirects=False, verify=False)
        if resp.status_code != 200:
            return resp.status_code, b""
        return 200, resp.raw.read(limit + 1, decode_content=True)
    finally:
        session.close()


def still_serving(url, cand):
    """True if the URL answers 200 with exactly this file now (URLhaus wants live payload URLs)."""
    try:
        status, body = fetch_once(url, cand.size)
    except Exception:
        return False
    return status == 200 and SubCrawlHelpers.get_sha256(body) == cand.sha256


def urlhaus_tags(cfg, cand, extra):
    tags = []
    for tag in file_tags(cfg, cand) + ([cand.signature] if cand.signature else []) + extra:
        if tag and tag not in tags and TAG_RE.match(tag):
            tags.append(tag)
    return tags


def urlhaus_one(cand, args, cfg, key, only=None, checked=False):
    """Check and (unless dry run) submit the candidate's URLs waiting for URLhaus; returns counts.
    By number every URL not sent or listed is tried; --pending leaves out ones found down."""
    counts = {"sent": 0, "listed": 0, "skipped": 0, "down": 0}
    origins = json.loads(cand.origins or "{}")
    tags = urlhaus_tags(cfg, cand, args.tag)

    def keep():
        if args.dry_run:  # dry runs record nothing, not even "down" or "listed later"
            return
        cand.origins = json.dumps(origins)
        cand.save()

    for url, state in urlhaus_targets(cand):
        if only and url != only:
            continue
        origin = origins.setdefault(url, {})
        if state in ("sent", "listed", "catch-all", "skipped") or (state == "down" and args.pending):
            print("  skip  %s  (%s)" % (defang(url), URL_STATES[state]))
            counts["skipped"] += 1
            continue
        if not checked:
            found = _post(URLHAUS_URL_API, key, data={"url": url}).get("query_status")
            if found not in ("ok", "no_results"):
                raise RuntimeError("URLhaus answered %s to the lookup; nothing sent" % found)
            if found == "ok":
                origin["urlhaus"] = "listed later"
                keep()
                print("  known %s  (URLhaus lists it now%s)" % (defang(url), "; not recorded" if args.dry_run else ""))
                counts["listed"] += 1
                continue
            if not still_serving(url, cand):
                origin["urlhaus"], origin["urlhaus_checked_at"] = "down", utcnow().isoformat()
                keep()
                print("  down  %s  (not serving this file now; URLhaus only takes live URLs%s)"
                      % (defang(url), "; not recorded" if args.dry_run else ""))
                counts["down"] += 1
                continue
        body = {"anonymous": "0",
                "submission": [{"url": url, "threat": "malware_download", "tags": tags}]}
        if args.dry_run:
            print("  would send %s  %s" % (defang(url), json.dumps(tags)))
            continue
        keep_tags(cfg, cand, args.tag)
        answer = _post(URLHAUS_SUBMIT_API, key, raw=True, json=body)
        text = (answer.text or "").strip()[:200]
        origin["urlhaus_answer"] = text
        origin["urlhaus_sent_at"] = utcnow().isoformat()
        if text.lower().startswith("inserted"):  # URLhaus's success answer: "inserted: <url>"
            origin["urlhaus"] = "submitted"
            keep()  # at once: a later failure must not lose the record and send it twice
            print("  sent  %s  -> %s" % (defang(url), text))
            counts["sent"] += 1
        else:  # not taken: stays in the queue, with the answer shown in show
            keep()
            print("  NOT TAKEN  %s  -> %s" % (defang(url), text or "HTTP %d, no answer" % answer.status_code))
            counts["not taken"] = counts.get("not taken", 0) + 1
    keep()
    return counts


FETCH_MAX = 100 * 1024 * 1024  # --url: the most it reads from a URL


def urlhaus_url(url, args, cfg, key):
    """--url: one URL you spotted. Sent only if it is live, URLhaus doesn't list it, and
    MalwareBazaar (or the candidates) already know the file it serves as malware."""
    if urlparse(url).scheme not in ("http", "https") or not urlparse(url).hostname:
        print("--url needs an http(s) URL", file=sys.stderr)
        return 1
    found = _post(URLHAUS_URL_API, key, data={"url": url}).get("query_status")
    if found == "ok":
        print("URLhaus already lists %s; nothing sent" % defang(url))
        return 0
    if found != "no_results":
        raise RuntimeError("URLhaus answered %s to the lookup; nothing sent" % found)
    status, body = fetch_once(url, FETCH_MAX)
    if status != 200 or not body or len(body) > FETCH_MAX:
        print("%s isn't serving a file now (HTTP %d); nothing sent" % (defang(url), status), file=sys.stderr)
        return 1
    sha256 = SubCrawlHelpers.get_sha256(body)
    cand = Candidate.get_or_none(Candidate.sha256 == sha256)
    signature = None
    if cand is not None and cand.status == "skipped":
        print("[%d] serves a file you skipped (%s); nothing sent" % (cand.id, cand.reason or "no reason"),
              file=sys.stderr)
        return 1
    if cand is None:
        answer = _post(BAZAAR_API, key, data={"query": "get_info", "hash": sha256})
        if answer.get("query_status") != "ok":
            print("MalwareBazaar doesn't know the file at %s (%s); nothing sent. Crawl it, or add it with "
                  "submit.py add, so it is reviewed first." % (defang(url), sha256[:12]), file=sys.stderr)
            return 1
        signature = ((answer.get("data") or [{}])[0] or {}).get("signature")
    print("[%s] %s" % (cand.id if cand else "new", sha256))
    if args.dry_run:
        tags = [t for t in ([signature] if signature else []) + args.tag if TAG_RE.match(t or "")]
        print("  would send %s  %s\n\n(dry run: nothing sent or recorded)" % (defang(url), json.dumps(tags)))
        return 0
    origin = {"reached": "manual", "source": "manual", "urlhaus": "not listed"}
    if cand is None:
        file_type = magic.from_buffer(body) if magic else None
        tags = payload_tags(cfg, url, body, file_type.lower()) if file_type else []
        cand = Candidate.create(sha256=sha256, file_type=file_type, size=len(body), urls=json.dumps([url]),
                                tags=json.dumps(tags or []), signature=signature, status=ON_BAZAAR,
                                reason="on MalwareBazaar when added with --url; only the URL is new",
                                origins=json.dumps({url: origin}))
    else:
        urls, origins = json.loads(cand.urls), json.loads(cand.origins or "{}")
        if (origins.get(url) or {}).get("urlhaus") == "submitted":
            print("  skip  %s  (already sent)" % defang(url))
            return 0
        if url not in urls:
            urls.append(url)
        origins[url] = dict(origin, **{k: v for k, v in (origins.get(url) or {}).items() if k != "urlhaus"})
        origins[url]["urlhaus"] = "not listed"
        cand.urls, cand.origins = json.dumps(urls), json.dumps(origins)
        cand.save()
    counts = urlhaus_one(cand, args, cfg, key, only=url, checked=True)
    return 0 if counts["sent"] else 1


def cmd_urlhaus(args, cfg):
    """Submit payload URLs URLhaus doesn't list: rechecked, live and serving the file, sent once."""
    bad = [t for t in args.tag if not TAG_RE.match(t)]
    if bad:
        print("tags may only use letters, digits, '.', '-' and spaces: " + ", ".join(bad), file=sys.stderr)
        return 1
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if not key:
        print("ABUSECH_AUTH_KEY is not set", file=sys.stderr)
        return 1
    if not args.pending and has_filter(args):
        print("--type, --host and --host-of go with --pending", file=sys.stderr)
        return 1
    if args.url:
        return urlhaus_url(args.url, args, cfg, key)
    if args.pending:
        cands = [c for c in select(args, cfg, ["new", "submitted", "known", ON_BAZAAR])
                 if any(state is None for _, state in urlhaus_targets(c))]
    else:
        cand, error = find(args.sha256)
        if error:
            print(error, file=sys.stderr)
            return 1
        if cand.status == "skipped":
            print("[%d] is skipped (%s); nothing sent" % (cand.id, cand.reason or "no reason"), file=sys.stderr)
            return 1
        cands = [cand]
    if not cands:
        print("No URLs waiting for URLhaus.")
        return 0
    total = {}
    for cand in cands:
        print("[%d] %s" % (cand.id, cand.sha256))
        try:
            for k, v in urlhaus_one(cand, args, cfg, key).items():
                total[k] = total.get(k, 0) + v
        except Exception as e:
            print("  stopped: " + str(e), file=sys.stderr)
            total["errors"] = total.get("errors", 0) + 1
    print("\n" + ", ".join("%s: %d" % kv for kv in sorted(total.items())) +
          ("  (dry run: nothing sent)" if args.dry_run else ""))
    return 1 if total.get("errors") or total.get("not taken") else 0


def cmd_add(args, cfg):
    """Record a file you extracted yourself as a candidate, so it goes through the same review."""
    bad = [t for t in args.tag if not TAG_RE.match(t)]
    if bad:
        print("tags may only use letters, digits, '.', '-' and spaces: " + ", ".join(bad), file=sys.stderr)
        return 1
    source = " ".join(args.source.split())  # one line: it becomes the MalwareBazaar comment
    if not source or len(source) > SOURCE_MAX:
        print("--source needs a short note (1-%d characters) on where the file came from" % SOURCE_MAX,
              file=sys.stderr)
        return 1
    if magic is None:
        print("python-magic (libmagic) isn't installed; run add in the container", file=sys.stderr)
        return 1
    for url in args.url:
        if urlparse(url).scheme not in ("http", "https") or not urlparse(url).hostname:
            print("not an http(s) URL: " + url, file=sys.stderr)
            return 1
    try:
        with open(args.file, "rb") as f:
            content = f.read()
    except OSError as e:
        print("can't read the file: " + str(e), file=sys.stderr)
        return 1
    if not content:
        print(args.file + " is empty", file=sys.stderr)
        return 1
    sha256 = SubCrawlHelpers.get_sha256(content)
    existing = Candidate.get_or_none(Candidate.sha256 == sha256)
    if existing is not None:
        # Keep what the user just told us: the note, URLs and tags join the existing record.
        labels, urls, tags = (json.loads(existing.labels or "[]"), json.loads(existing.urls or "[]"),
                              json.loads(existing.tags or "[]"))
        added = [x for x in ["Source: " + source] if x not in labels]
        labels += added
        urls += [u for u in args.url if u not in urls]
        tags += [t for t in args.tag if t not in tags]
        existing.labels, existing.urls, existing.tags = json.dumps(labels), json.dumps(urls), json.dumps(tags)
        existing.save()
        print("Already a candidate: [%d] %s (%s); added your note, URLs and tags to it"
              % (existing.id, sha256, existing.status))
        return 0

    content_magic = magic.from_buffer(content).lower()
    tags = []
    for tag in (payload_tags(cfg, args.url[0] if args.url else args.file, content, content_magic) or []) + args.tag:
        if tag not in tags:
            tags.append(tag)
    folder = os.path.abspath((cfg.get("candidates") or {}).get("folder") or "samples")
    os.makedirs(folder, exist_ok=True)
    SubCrawlHelpers.save_sample(folder, sha256, content)
    cand = Candidate.create(sha256=sha256, file_type=content_magic, size=len(content),
                            urls=json.dumps(args.url), labels=json.dumps(["Source: " + source]),
                            urlhaus=None, tags=json.dumps(tags),
                            origins=json.dumps({u: {"reached": "manual", "source": "manual"} for u in args.url}))
    print("Added [%d] %s  %s  (%d bytes)" % (cand.id, sha256, ", ".join(tags) or "no tags", len(content)))
    print("    type: " + content_magic)
    print("Check it with: submit.py show %d; upload with: submit.py bazaar %d --dry-run" % (cand.id, cand.id))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Review SubCrawl upload candidates.")
    sub = parser.add_subparsers(dest="command", required=True)
    target_help = "list number, SHA-256, or a unique prefix of 8+ characters"

    def filters(p):
        p.add_argument("--type", action="append", default=[], help="file type tag, e.g. exe, elf, ps1 (repeatable)")
        p.add_argument("--host", help="only files seen on this host (a unique prefix is enough, e.g. 144.31)")
        p.add_argument("--host-of", metavar="N", help="only files from the host of candidate N (shown in list)")

    p_list = sub.add_parser("list", help="candidates waiting for review, one row each")
    p_list.add_argument("--all", action="store_true", help="include skipped, submitted and known")
    filters(p_list)
    p_show = sub.add_parser("show", help="everything about one candidate")
    p_show.add_argument("sha256", help=target_help)
    p_skip = sub.add_parser("skip", help="mark candidates as not to upload (keeps the reason)")
    skip_target = p_skip.add_mutually_exclusive_group(required=True)
    skip_target.add_argument("sha256", nargs="?", help=target_help)
    skip_target.add_argument("--pending", action="store_true", help="every waiting candidate matching the filters")
    skip_target.add_argument("--queue", choices=["bazaar", "urlhaus"],
                             help="everything waiting in one queue of list (filters optional); urlhaus skips "
                                  "only the URLs, so files stay in the MalwareBazaar queue")
    p_skip.add_argument("--reason", required=True, help="why, e.g. goodware or adware")
    filters(p_skip)
    p_unskip = sub.add_parser("unskip", help="put a skipped candidate back in the queue")
    p_unskip.add_argument("sha256", help=target_help)
    p_bazaar = sub.add_parser("bazaar", help="upload a reviewed candidate to MalwareBazaar")
    target = p_bazaar.add_mutually_exclusive_group(required=True)
    target.add_argument("sha256", nargs="?", help="list number (#), SHA-256, or a unique prefix of 8+ characters")
    target.add_argument("--pending", action="store_true",
                        help="every candidate still waiting (not skipped); try --dry-run first")
    p_bazaar.add_argument("--tag", action="append", default=[],
                          help="extra tag you confirmed (repeatable; with --pending it goes on every file)")
    filters(p_bazaar)
    p_bazaar.add_argument("--dry-run", action="store_true", help="show what would be sent; send nothing")
    p_bazaar.add_argument("--force", action="store_true", help="send even if over %d days old" % FRESH_DAYS)
    sub.add_parser("status", help="recheck whether submitted files are public on MalwareBazaar yet")
    p_uh = sub.add_parser("urlhaus", help="submit payload URLs URLhaus doesn't list (live, rechecked, once)")
    uh_target = p_uh.add_mutually_exclusive_group(required=True)
    uh_target.add_argument("sha256", nargs="?", help=target_help)
    uh_target.add_argument("--pending", action="store_true",
                           help="every URL waiting (not found down before); try --dry-run first")
    uh_target.add_argument("--url", help="one URL you spotted: sent if live, unlisted, and its file is known malware")
    p_uh.add_argument("--tag", action="append", default=[], help="extra tag (repeatable)")
    filters(p_uh)
    p_uh.add_argument("--dry-run", action="store_true", help="check everything, send nothing")
    sub.add_parser("yield", help="files found per seed source and way reached, and what became of them")
    p_add = sub.add_parser("add", help="add a file you extracted yourself as a candidate")
    p_add.add_argument("file", help="path to the file (in the container: under samples/)")
    p_add.add_argument("--source", required=True,
                       help="how you got it; sent as the MalwareBazaar comment, e.g. 'stage 2 of a PS loader'")
    p_add.add_argument("--url", action="append", default=[], help="where it was served, if known (repeatable)")
    p_add.add_argument("--tag", action="append", default=[], help="tag you confirmed, e.g. Remcos (repeatable)")
    args = parser.parse_args(argv)

    ensure_tables()
    cfg = load_config()
    try:
        return run(args, cfg)
    except SelectError as e:
        print(str(e), file=sys.stderr)
        return 1


def run(args, cfg):
    if args.command == "bazaar":
        try:
            return cmd_bazaar(args, cfg)
        except SelectError:
            raise
        except Exception as e:
            print("Upload stopped: " + str(e), file=sys.stderr)
            return 1
    if args.command == "urlhaus":
        try:
            return cmd_urlhaus(args, cfg)
        except SelectError:
            raise
        except Exception as e:
            print("URLhaus stopped: " + str(e), file=sys.stderr)
            return 1
    if args.command == "status":
        return cmd_status(args)
    return {"list": cmd_list, "show": cmd_show, "skip": cmd_skip, "unskip": cmd_unskip,
            "add": cmd_add, "yield": cmd_yield}[args.command](args, cfg)


if __name__ == "__main__":
    sys.exit(main())
