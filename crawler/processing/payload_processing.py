# © Copyright 2021 HP Development Company, L.P.
import hashlib
import os
import magic
import re
from urllib.parse import urlparse
from utils import SubCrawlColors, SubCrawlHelpers

from .default_processing import DefaultProcessing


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

    # (config key, log label, saved-file suffix), checked in order. MSI comes
    # before Office: both are Compound Document files.
    KINDS = [("pe_magics", "PE file", None), ("msi_magics", "MSI", ".msi.bin"),
             ("archive_magics", "Archive", ".archive.bin"), ("php_magics", "PHP", ".php.bin"),
             ("office_magics", "Doc", ".office.bin"), ("elf_magics", "ELF", ".elf.bin"),
             ("java_magics", "Java", ".jar.bin"), ("lnk_magics", "LNK", ".lnk.bin")]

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

    def _kind(self, content_magic):
        for key, label, suffix in self.KINDS:
            magics = SubCrawlHelpers.get_config(self.cfg, "crawler", key) or []
            if any(str(m).lower() in content_magic for m in magics):
                return label, suffix
        return None, None

    def script_kind(self, url, content, content_magic):
        """(kind, markers found) for a script payload, else (None, [])."""
        if "text" not in content_magic or len(content) > self.SCRIPT_MAX:
            return None, []
        path = urlparse(url).path.lower()
        kind = next((k for ext, k in self.SCRIPT_EXTS.items() if path.endswith(ext)), None)
        if kind is None and (content.startswith(b"#!") and b"sh" in content.split(b"\n", 1)[0]
                             or "shell script" in content_magic):
            kind = "sh"
        if kind is None:
            return None, []
        text = content.decode("utf-8", errors="ignore").lower()
        # Markers must start a word: "iex" counts, "complexity" doesn't.
        found = [m.strip() for m in self.SCRIPT_MARKERS[kind]
                 if re.search(r"(?<![a-z0-9])" + re.escape(m), text)]
        return (kind, found) if found else (None, [])

    def process(self, url, content):
        payload = {}
        shasum = SubCrawlHelpers.get_sha256(content)
        content_magic = magic.from_buffer(content).lower()
        matches = content_magic

        label, file_ext = self._kind(content_magic)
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

        self.logger.info(SubCrawlColors.CYAN + "[PAYLOAD] " + label + " found at " +
                         SubCrawlHelpers.defang_url(url) + " (" + shasum + ")" + SubCrawlColors.RESET)
        payload = {"hash": shasum, "url": url, "matches": matches}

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
