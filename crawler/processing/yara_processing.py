# © Copyright 2021 HP Development Company, L.P.
"""YARA over every rule file in the configured folders.

The module alone decides what a hit looks like (per folder: report name, generic
or off); storage modules store what they get. Compiled rules can't be pickled, so
they live in a per-process cache, never on the instance that is copied to workers.
"""
import os

import magic
import yara
from utils import SubCrawlColors, SubCrawlHelpers
from .default_processing import DefaultProcessing
from .payload_processing import magic_kind, script_kind

PRIVATE_LABEL = "private_rule"
REPORTS = ("name", "generic", "off")
EXTERNALS = {"file_type": "", "is_payload": False, "url": ""}
DEFAULT_TIMEOUT = 10

_CACHE = {}  # folders key -> (rules or None, {namespace: (report, private)})


def rule_folders(cfg, logger=None):
    """[{path, private, report}] from the yara: section, else the old crawler.yara_rules key."""
    folders = (cfg.get("yara") or {}).get("folders")
    if not folders:
        old = (cfg.get("crawler") or {}).get("yara_rules")
        if not old:
            folders = [{"path": "yara-rules"}]
        else:
            if logger:
                logger.info("[YARA] crawler.yara_rules is deprecated; use yara.folders")
            if os.path.basename(old) == "combined-rules.yar" or not os.path.exists(old):
                old = os.path.dirname(old) or "."
            folders = [{"path": old}]
    result = []
    for entry in folders:
        entry = entry if isinstance(entry, dict) else {"path": entry}
        private = bool(entry.get("private", False))
        default = "generic" if private else "name"
        report = str(entry.get("report", default)).lower()
        if report not in REPORTS:
            if logger:
                logger.warning("[YARA] unknown report setting %r; using %s" % (report, default))
            report = default
        result.append({"path": str(entry.get("path", "")), "private": private, "report": report})
    return result


def rule_files(path):
    """Every .yar/.yara file under path (or path itself if it is a file), sorted."""
    if os.path.isfile(path):
        return [path]
    found = []
    for root, dirs, files in os.walk(path):
        dirs.sort()
        found.extend(os.path.join(root, f) for f in sorted(files)
                     if f.lower().endswith((".yar", ".yara")))
    return found


def load_rules(folders, logger):
    """Compile every readable, valid file, each in its own namespace. Logs one summary line;
    private entries are shown as rules-private/<n>, never by path or rule name."""
    filepaths, namespaces, counts, broken, unreadable = {}, {}, [], [], []
    private_n = 0
    for i, folder in enumerate(folders):
        path = folder["path"]
        name = "rules-private" if folder["private"] else path
        if not os.path.exists(path):
            logger.info("[YARA] rule folder %s not found; skipped" % name)
            counts.append("%s 0" % name)
            continue
        loaded = 0
        for j, file in enumerate(rule_files(path)):
            if folder["private"]:
                private_n += 1
                shown = "rules-private/%d" % private_n
            else:
                shown = os.path.relpath(file, path) if os.path.isdir(path) else file
            try:
                with open(file, "rb") as f:
                    f.read(1)
            except OSError:
                unreadable.append(shown)
                continue
            try:
                yara.compile(filepath=file, externals=EXTERNALS)
            except yara.Error:
                broken.append(shown)
                continue
            namespace = "f%d_%d" % (i, j)
            filepaths[namespace] = file
            namespaces[namespace] = (folder["report"], folder["private"])
            loaded += 1
        counts.append("%s %d" % (name, loaded))
    logger.info("[YARA] %d rule files loaded (%s); broken: %s; unreadable: %s" % (
        len(filepaths), ", ".join(counts), ", ".join(broken) or "none", ", ".join(unreadable) or "none"))
    if not filepaths:
        return None, {}
    try:
        return yara.compile(filepaths=filepaths, externals=EXTERNALS), namespaces
    except yara.Error:
        logger.error("[YARA] the rule set failed to compile; YARA is off for this run")
        return None, {}


def _shown(url):
    """Defanged URL for a log line; the helper fails on hosts without a dot."""
    try:
        return SubCrawlHelpers.defang_url(url)
    except Exception:
        return str(url).replace("http", "hxxp")


def _key(folders):
    return tuple((f["path"], f["private"], f["report"]) for f in folders)


class YARAProcessing(DefaultProcessing):

    cfg = None
    logger = None

    def __init__(self, config, logger):
        self.cfg = config
        self.logger = logger
        yara_cfg = config.get("yara") or {}
        self.timeout = int(yara_cfg.get("match_timeout", DEFAULT_TIMEOUT) or DEFAULT_TIMEOUT)
        self.folders = rule_folders(config, logger)
        self._match_error_logged = False
        self._state()  # compile and log once at start, in the main process

    def __getstate__(self):
        state = self.__dict__.copy()
        state.pop("rules", None)  # compiled rules can't be pickled; workers use the cache
        return state

    def _state(self):
        key = _key(self.folders)
        if key not in _CACHE:  # once per process; a forked worker inherits it
            try:
                _CACHE[key] = load_rules(self.folders, self.logger)
            except Exception as e:  # never cost a URL its record
                self.logger.error("[YARA] loading rules failed (%s); YARA is off" % type(e).__name__)
                _CACHE[key] = (None, {})
        return _CACHE[key]

    def process(self, url, content):
        rules, namespaces = self._state()
        if rules is None:
            return {}
        try:
            content_magic = magic.from_buffer(content).lower()
        except Exception:
            content_magic = ""
        is_payload = (magic_kind(self.cfg, content_magic)[1] is not None
                      or bool(script_kind(url, content, content_magic)[0]))
        try:
            matches = rules.match(data=content, timeout=self.timeout, externals={
                "file_type": content_magic, "is_payload": is_payload, "url": url})
        except yara.TimeoutError:
            self.logger.warning("[YARA] timed out after %ds on %s; counted as no match"
                                % (self.timeout, _shown(url)))
            return {}
        except yara.Error as e:
            if not self._match_error_logged:
                self.logger.error("[YARA] matching failed (%s); further errors not logged"
                                  % type(e).__name__)
                self._match_error_logged = True
            return {}

        labels, generic = [], False
        for match in matches:
            report, private = namespaces.get(match.namespace, ("off", True))
            if report == "off":
                continue
            if report == "generic":
                generic = True
            else:
                labels.append(("private:" if private else "") + match.rule)
        if generic:
            labels.append(PRIVATE_LABEL)
        if not labels:
            return {}

        self.logger.debug(SubCrawlColors.CYAN + "[YARA] Matches - " + " ".join(labels) +
                          " (" + _shown(url) + ")" + SubCrawlColors.RESET)
        # Hash the bytes as received, so it matches the payload's SHA-256.
        return {"url": url, "hash": SubCrawlHelpers.get_sha256(content), "matches": labels}
