# © Copyright 2021 HP Development Company, L.P.
import hashlib
import os
import magic
import re
from urllib.parse import urlparse
from utils import SubCrawlColors, SubCrawlHelpers

from .default_processing import DefaultProcessing


# (kind, config key, log label, saved-file suffix), checked in order. MSI comes
# before Office: both are Compound Document files.
KINDS = [("pe", "pe_magics", "PE file", None), ("msi", "msi_magics", "MSI", ".msi.bin"),
         ("archive", "archive_magics", "Archive", ".archive.bin"), ("php", "php_magics", "PHP", ".php.bin"),
         ("office", "office_magics", "Doc", ".office.bin"), ("elf", "elf_magics", "ELF", ".elf.bin"),
         ("java", "java_magics", "Java", ".jar.bin"), ("lnk", "lnk_magics", "LNK", ".lnk.bin")]

# Scripts look like plain text to libmagic, so they're recognised by the URL's
# extension (or a shebang) and count only with download/execute markers, so
# that library JavaScript or a harmless shell script isn't a payload.
SCRIPT_EXTS = {".ps1": "ps1", ".psm1": "ps1", ".js": "js", ".jse": "js", ".vbs": "vbs",
               ".vbe": "vbs", ".hta": "hta", ".bat": "bat", ".cmd": "bat", ".sh": "sh"}
SCRIPT_MARKERS = {
    "ps1": ["iex", "invoke-expression", "downloadstring", "downloadfile", "frombase64string",
            "net.webclient", "invoke-webrequest", "start-process", "-encodedcommand"],
    # Not ActiveXObject alone: old jQuery uses it for XMLHTTP.
    "js": ["wscript", "shell.application", "adodb.stream", "powershell"],
    "vbs": ["createobject", "wscript.shell", "shell.application", "msxml2.xmlhttp", "adodb.stream",
            "powershell"],
    "bat": ["powershell", "bitsadmin", "certutil", "mshta", "curl ", "wget ", "start /b"],
    "sh": ["wget ", "curl ", "tftp", "busybox", "chmod +x", "chmod 777"],
}
SCRIPT_MARKERS["hta"] = SCRIPT_MARKERS["vbs"] + SCRIPT_MARKERS["js"]
SCRIPT_MAX = 5 * 1024 * 1024

# libmagic ELF machine text -> tag; first match wins (aarch64 before arm).
ELF_ARCH = [("aarch64", "aarch64"), ("arm", "arm"), ("mips", "mips"), ("x86-64", "x86-64"),
            ("80386", "x86"), ("powerpc", "ppc"), ("s/390", "s390"), ("sparc", "sparc"),
            ("m68k", "m68k"), ("renesas sh", "sh4"), ("risc-v", "riscv")]
ARCHIVE_TAGS = [("zip archive", "zip"), ("rar archive", "rar"), ("7-zip", "7z"),
                ("gzip", "gz"), ("iso 9660", "iso")]


def magic_kind(cfg, content_magic):
    """(kind, label, suffix) for a file type known by its libmagic text, else Nones."""
    for kind, key, label, suffix in KINDS:
        # .get: an older config.yml without the newer keys (msi, lnk) still works;
        # get_config would exit on a missing key.
        magics = (cfg.get("crawler") or {}).get(key) or []
        if any(str(m).lower() in content_magic for m in magics):
            return kind, label, suffix
    return None, None, None


def script_kind(url, content, content_magic):
    """(kind, markers found) for a script payload, else (None, [])."""
    if "text" not in content_magic or len(content) > SCRIPT_MAX:
        return None, []
    path = urlparse(url).path.lower()
    kind = next((k for ext, k in SCRIPT_EXTS.items() if path.endswith(ext)), None)
    if kind is None and (content.startswith(b"#!") and b"sh" in content.split(b"\n", 1)[0]
                         or "shell script" in content_magic):
        kind = "sh"
    if kind is None:
        return None, []
    text = content.decode("utf-8", errors="ignore").lower()
    # Markers must start a word: "iex" counts, "complexity" doesn't.
    found = [m.strip() for m in SCRIPT_MARKERS[kind]
             if re.search(r"(?<![a-z0-9])" + re.escape(m), text)]
    return (kind, found) if found else (None, [])


# Legitimate remote-access tools that attackers set up to call their own
# server; tagged so batch uploads hold them for a decision.
RMM_TOOLS = [("screenconnect", "ScreenConnect"), ("gotoresolve", "GoToResolve"),
             ("goto resolve", "GoToResolve"), ("anydesk", "AnyDesk"), ("atera", "Atera"),
             ("simplehelp", "SimpleHelp"), ("netsupport", "NetSupport")]


def rmm_tags(url, content):
    """Whole-word matches only: "lateral" is not Atera."""
    url, content = url.lower(), content.lower()
    tags = []
    for needle, tag in RMM_TOOLS:
        pattern = r"(?<![a-z])" + re.escape(needle) + r"(?![a-z])"
        if tag not in tags and (re.search(pattern, url) or re.search(pattern.encode(), content)):
            tags.append(tag)
    return tags


def payload_tags(cfg, url, content, content_magic):
    """abuse.ch tags for a payload, or None if it isn't one. Same rules as detection."""
    kind = magic_kind(cfg, content_magic)[0]
    if kind is None:
        kind = script_kind(url, content, content_magic)[0]
        return [kind] if kind else None
    if kind == "pe":
        tags = ["dll" if "(dll)" in content_magic else "exe"]
        if "x86-64" in content_magic:
            tags.append("x64")
        if "mono/.net" in content_magic:
            tags.extend([".NET", "MSIL"])
        # By URL only: stealers often contain these names as strings.
        return tags + rmm_tags(url, b"")
    if kind == "office":
        for text, tag in [("microsoft word", "doc"), ("microsoft office word", "doc"),
                          ("microsoft excel", "xls"), ("rich text format", "rtf"),
                          ("cdfv2 encrypted", "encrypted")]:
            if text in content_magic:
                return [tag]
        return []
    if kind == "elf":
        return ["elf"] + [tag for text, tag in ELF_ARCH if text in content_magic][:1]
    if kind == "msi":
        return ["msi"] + rmm_tags(url, content)
    if kind == "archive":
        return [tag for text, tag in ARCHIVE_TAGS if text in content_magic][:1]
    return {"java": ["jar"], "lnk": ["lnk"], "php": ["php"]}.get(kind, [])


class PayloadProcessing(DefaultProcessing):

    cfg = None
    logger = None

    def __init__(self, config, logger):
        self.cfg = config
        self.logger = logger

        if not os.path.exists(SubCrawlHelpers.get_config(
                              self.cfg, "crawler", "download_dir")):
            os.makedirs(SubCrawlHelpers.get_config(
                         self.cfg, "crawler", "download_dir"))

    # Kept as methods for callers and tests; the logic is module-level so
    # ExternalIntel tags with exactly the same classification.
    def _kind(self, content_magic):
        return magic_kind(self.cfg, content_magic)

    def script_kind(self, url, content, content_magic):
        return script_kind(url, content, content_magic)

    def process(self, url, content):
        payload = {}
        shasum = SubCrawlHelpers.get_sha256(content)
        content_magic = magic.from_buffer(content).lower()
        matches = content_magic

        _, label, file_ext = self._kind(content_magic)
        if label == "PE file":
            if "(dll)" in content_magic:
                file_ext = ".dll.bin"
            elif "x86-64" in content_magic:
                file_ext = ".64.exe.bin"
            else:
                file_ext = ".exe.bin"
        elif label is None:
            kind, markers = self.script_kind(url, content, content_magic)
            if kind:
                label, file_ext = kind.upper() + " script", "." + kind + ".bin"
                matches = "%s script (%s): %s" % (kind, ", ".join(markers), content_magic)

        if label is None:
            return payload

        self.logger.debug(SubCrawlColors.CYAN + "[PAYLOAD] " + label + " found at " +
                         SubCrawlHelpers.defang_url(url) + " (" + shasum + ")" + SubCrawlColors.RESET)
        payload = {"hash": shasum, "url": url, "matches": matches, "label": label}

        if SubCrawlHelpers.get_config(self.cfg, "crawler", "save_payload_content"):
            try:
                SubCrawlHelpers.save_content(
                    self.cfg['crawler']['download_dir'] +
                    shasum + file_ext, content)
                self.logger.info(SubCrawlColors.CYAN +
                                 "[PAYLOAD] Saved file " +
                                 SubCrawlHelpers.defang_url(url) +
                                 SubCrawlColors.RESET)
            except Exception as e:
                self.logger.error("[PAYLOAD] " + str(e))

        return payload
