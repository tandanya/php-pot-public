#!/usr/bin/env python3
"""
Harvester v4.0 — Recursive Multi-Stage Payload Harvester, Archive Unpacker & AST Normalizer
===========================================================================================
Designed for the Agora Honeypot v4 Telemetry Architecture.

Capabilities:
1. Recursive Multi-Stage Stager Harvesting (Depth <= 3):
   - Parses shell scripts (e.g., all.sh, kaizen stagers), Python/Perl scripts, and text
     artifacts for secondary download URLs (wget, curl, fetch, tftp, http/https).
   - Fetches child binaries across multi-architecture lists (x86_64, arm64, arm7, mips, mpsl)
     with content-addressed SHA-256 deduplication, dead-host circuit breaking, and safety caps.
2. Automated Compressed Archive Dissection:
   - Detects and unpacks PKZip (.zip), GZip (.gz), Tar (.tar, .tar.gz, .tgz), and BZip2 (.bz2)
     containers in memory with path-traversal (Zip-Slip) and decompression-bomb protections.
   - Quarantines extracted child artifacts as <sha256>.unpacked.sample and recursively scans them.
3. AST, Unicode & Base64 Payload Normalizer:
   - Decodes Unicode-escaped sequences (\\uXXXX), hex-escaped sequences (\\xXX), URL encoding,
     and embedded Base64 stager streams (such as React Flight RSC prototype pollution payloads).
   - Writes normalized artifacts (<sha256>.normalized.sample) and indexes structural metadata.
4. Lineage & Manifest Indexing:
   - Appends structured parent -> child telemetry records to quarantine_v4_manifest.jsonl.
"""

import argparse
import base64
import bz2
import concurrent.futures
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import socket
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

try:
    import fcntl
except ImportError:
    fcntl = None

# Default paths with automatic environment detection
DEFAULT_LOG_DIR = "/opt/honeypot/logs"
DEFAULT_QUARANTINE_DIRS = [
    "/opt/honeypot/logs/quarantine",
    "/opt/honeypot/quarantine",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "quarantine"),
]
DEFAULT_MANIFEST_NAME = "quarantine_v4_manifest.jsonl"

# Safety invariants and resource ceilings
MAX_RECURSION_DEPTH = 3
MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024       # 10 MB per network download
MAX_ARCHIVE_MEMBER_BYTES = 10 * 1024 * 1024 # 10 MB per extracted archive member
MAX_ARCHIVE_TOTAL_BYTES = 50 * 1024 * 1024  # 50 MB total per archive container
MAX_ARCHIVE_MEMBERS = 64                    # Max members extracted per archive
DEFAULT_HTTP_TIMEOUT_S = 5.0

USER_AGENTS = [
    "Wget/1.20.3 (linux-gnu)",
    "curl/7.68.0",
    "Wget/1.21.2",
]

# Denylist for local/internal addresses and benign schema namespaces
_HV4_DIR = os.path.dirname(os.path.abspath(__file__))
_HV4_ROOT = os.path.dirname(_HV4_DIR)
for _p in (os.path.join(_HV4_ROOT, "env-stack"), "/opt/honeypot/env-stack", "/opt/detonation/env-stack"):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)
try:
    from stack_loader import load_denylist_entries
    _HV4_DYNAMIC_DENY = load_denylist_entries()
except Exception:
    _HV4_DYNAMIC_DENY = ()

DENYLIST_URL_SUBSTRINGS = tuple(dict.fromkeys((
    "127.0.0.1",
    "localhost",
    "0.0.0.0",
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
    "w3.org",
    "xmlsoap.org",
    "opengis.net",
    "sitemaps.org",
    "azenv.net",
    "ip-api.com",
    "probe.invalid",
    "schemas.xmlsoap.org",
    "www.w3.org",
    "example.com",
    "example.org",
    "aka.ms",
    "nextjs.org",
    "react.dev",
    "nodejs.org",
    "python.org",
    "ubuntu.com",
    "debian.org",
    "gnu.org",
) + _HV4_DYNAMIC_DENY))

# Regex patterns for secondary URL extraction and obfuscation recognition
URL_REGEX = re.compile(
    r"""(?:https?|ftp)://[a-zA-Z0-9.\-_]+(?::[0-9]{1,5})?(?:/[a-zA-Z0-9.\-_~:/?#\[\]@!$&()*+,;=%]*)?""",
    re.IGNORECASE,
)
WGET_CURL_HOST_REGEX = re.compile(
    r"""(?:wget|curl|fetch)\s+[^\r\n;|&]*?(https?://[^\s'"<>|;&]+)""",
    re.IGNORECASE,
)
TFTP_REGEX = re.compile(
    r"""tftp\s+(?:-[a-z]\s+)*([0-9]{1,3}(?:\.[0-9]{1,3}){3})\s+(?:-[a-z]\s+)*([a-zA-Z0-9.\-_]+)""",
    re.IGNORECASE,
)
UNICODE_ESCAPE_REGEX = re.compile(r"""\\u([0-9a-fA-F]{4})""")
HEX_ESCAPE_REGEX = re.compile(r"""\\x([0-9a-fA-F]{2})""")
BASE64_INLINE_REGEX = re.compile(
    r"""(?:echo|printf)\s+['"]?([A-Za-z0-9+/]{24,}={0,2})['"]?\s*\|\s*base64\s+(?:-d|--decode)""",
    re.IGNORECASE,
)
BASE64_BLOB_REGEX = re.compile(r"""([A-Za-z0-9+/]{64,}={0,2})""")


def append_jsonl_locked(path: str, record: dict) -> None:
    """Thread-safe and process-safe JSONL writer across Linux and Windows."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    is_new = not os.path.exists(path)
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with open(path, "a", encoding="utf-8") as f:
        if fcntl is not None:
            try:
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
                f.write(line)
                f.flush()
            finally:
                try:
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)
                except Exception:
                    pass
        else:
            f.write(line)
            f.flush()
    if is_new:
        try:
            os.chmod(path, 0o666)
        except Exception:
            pass


def classify_payload_bytes(data: bytes) -> str:
    """Classifies binary or text payload based on magic bytes and structural markers."""
    if not data:
        return "empty"
    if data.startswith(b"\x7fELF"):
        return "elf_binary"
    if data.startswith(b"MZ"):
        return "pe_binary"
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        return "zip_archive"
    if data.startswith(b"\x1f\x8b"):
        return "gzip_archive"
    if data.startswith(b"BZh"):
        return "bzip2_archive"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar_archive"

    sample_text = data[:8192].decode("utf-8", errors="ignore")
    low = sample_text.lower()
    if sample_text.startswith("#!") or any(k in low for k in ("wget ", "curl ", "chmod +x", "/bin/sh", "/bin/bash")):
        return "shell_stager"
    if "<?php" in low or "<?= " in low:
        return "php_script"
    if any(k in low for k in ("__proto__", "constructor", "prototype", "$r[", "next-action")) or "\\u00" in low:
        return "ast_prototype_payload"
    if "<!doctype xml" in low or "<?xml" in low or "wfs:" in low or "soapenv:" in low:
        return "xml_payload"
    if sample_text.lstrip().startswith(("{", "[")):
        return "json_payload"
    return "generic_payload"


def extract_urls_from_text(text: str) -> list:
    """Extracts and sanitizes candidate secondary payload URLs from text or shell stagers."""
    candidates = []
    seen = set()

    for match in WGET_CURL_HOST_REGEX.findall(text):
        u = match.strip().rstrip(".,;:)']\"\\>")
        if u and u not in seen:
            seen.add(u)
            candidates.append(u)

    for match in URL_REGEX.findall(text):
        u = match.strip().rstrip(".,;:)']\"\\>")
        if u and u not in seen:
            seen.add(u)
            candidates.append(u)

    # Also check for TFTP host/file tuples and synthesize http:// fallback candidate if valid IP
    for host, fname in TFTP_REGEX.findall(text):
        synth = f"http://{host}/{fname.lstrip('/')}"
        if synth not in seen:
            seen.add(synth)
            candidates.append(synth)

    filtered = []
    for u in candidates:
        u_low = u.lower()
        if any(bad in u_low for bad in DENYLIST_URL_SUBSTRINGS):
            continue
        try:
            parsed = urllib.parse.urlparse(u)
            if parsed.scheme not in ("http", "https"):
                continue
            if not parsed.netloc or "." not in parsed.netloc:
                continue
            filtered.append(u)
        except Exception:
            continue
    return filtered


def normalize_ast_and_obfuscation(data: bytes) -> dict:
    """
    Normalizes Unicode escapes (\\uXXXX), hex escapes (\\xXX), URL encodings, and embedded Base64
    streams inside obfuscated payloads (e.g. React Flight RSC AST pollution and shell stagers).
    Returns dict with normalized_bytes, transformations_applied, extracted_indicators, and changed flag.
    """
    text = data.decode("utf-8", errors="replace")
    original_text = text
    transformations = []
    decoded_b64_snippets = []

    # 1. Decode inline base64 pipe commands (echo <b64> | base64 -d)
    for b64_match in BASE64_INLINE_REGEX.findall(text):
        try:
            raw_dec = base64.b64decode(b64_match, validate=False)
            dec_str = raw_dec.decode("utf-8", errors="replace")
            if any(32 <= ord(c) < 127 for c in dec_str[:64]):
                decoded_b64_snippets.append(dec_str[:2048])
                if "inline_base64_decode" not in transformations:
                    transformations.append("inline_base64_decode")
        except Exception:
            pass

    # 2. Decode Unicode escapes (\u0063\u006f\u006e\u0073\u0074\u0072\u0075\u0063\u0074\u006f\u0072 -> constructor)
    unicode_matches = UNICODE_ESCAPE_REGEX.findall(text)
    if len(unicode_matches) >= 3:
        def _replace_u(m):
            try:
                code = int(m.group(1), 16)
                if 9 <= code <= 126:
                    return chr(code)
            except Exception:
                pass
            return m.group(0)

        new_text = UNICODE_ESCAPE_REGEX.sub(_replace_u, text)
        if new_text != text:
            text = new_text
            transformations.append("unicode_escape_decode")

    # 3. Decode Hex escapes (\x63\x6f\x6e...)
    hex_matches = HEX_ESCAPE_REGEX.findall(text)
    if len(hex_matches) >= 4:
        def _replace_x(m):
            try:
                code = int(m.group(1), 16)
                if 9 <= code <= 126:
                    return chr(code)
            except Exception:
                pass
            return m.group(0)

        new_text = HEX_ESCAPE_REGEX.sub(_replace_x, text)
        if new_text != text:
            text = new_text
            transformations.append("hex_escape_decode")

    # 4. Decode URL percent-encoding if heavily encoded
    if text.count("%2") + text.count("%3") + text.count("%5") >= 6:
        try:
            unquoted = urllib.parse.unquote(text)
            if unquoted != text:
                text = unquoted
                transformations.append("url_percent_decode")
        except Exception:
            pass

    # 5. Append decoded base64 blocks to normalized output for downstream URL/AST inspection
    if decoded_b64_snippets:
        text = text + "\n\n# --- NORMALIZED_BASE64_SEGMENTS ---\n" + "\n".join(decoded_b64_snippets)

    # Extract key AST / command indicators from normalized text
    indicators = []
    low = text.lower()
    for token in (
        "__proto__",
        "constructor",
        "prototype",
        "child_process",
        "execsync",
        "spawnsync",
        "mainmodule",
        "process.env",
        "php_session_upload_progress",
        "/dev/tcp/",
        "busybox",
        "chmod +x",
        "chattr",
        "crontab",
        "authorized_keys",
    ):
        if token in low:
            indicators.append(token)

    changed = (text != original_text) and bool(transformations)
    norm_bytes = text.encode("utf-8", errors="replace")
    return {
        "changed": changed,
        "normalized_bytes": norm_bytes,
        "normalized_sha256": hashlib.sha256(norm_bytes).hexdigest() if changed else "",
        "transformations": transformations,
        "ast_indicators": indicators,
        "decoded_b64_count": len(decoded_b64_snippets),
        "normalized_preview": text[:512] if changed else "",
    }


class PayloadHarvesterV4:
    """
    Autonomous multi-stage payload harvester, archive dissector, and AST normalizer.
    Maintains deduplication state and dead-endpoint circuit breakers across runs.
    """

    def __init__(
        self,
        quarantine_dir: str = None,
        manifest_path: str = None,
        max_depth: int = MAX_RECURSION_DEPTH,
        http_timeout: float = DEFAULT_HTTP_TIMEOUT_S,
        allow_network: bool = True,
    ):
        self.quarantine_dir = quarantine_dir or self._detect_quarantine_dir()
        os.makedirs(self.quarantine_dir, exist_ok=True)

        if manifest_path:
            self.manifest_path = manifest_path
        else:
            log_dir = os.path.dirname(self.quarantine_dir.rstrip("/\\"))
            if os.path.exists(DEFAULT_LOG_DIR) and os.access(DEFAULT_LOG_DIR, os.W_OK):
                self.manifest_path = os.path.join(DEFAULT_LOG_DIR, DEFAULT_MANIFEST_NAME)
            else:
                self.manifest_path = os.path.join(log_dir, DEFAULT_MANIFEST_NAME)

        self.max_depth = max(1, min(int(max_depth), 5))
        self.http_timeout = float(http_timeout)
        self.allow_network = bool(allow_network)

        self._lock = threading.Lock()
        self.visited_urls = set()
        self.processed_shas = set()
        self.dead_hosts = set()  # netloc circuit breaker for unresponsive C2 IPs
        self.stats = {
            "files_scanned": 0,
            "urls_discovered": 0,
            "urls_fetched_ok": 0,
            "urls_failed": 0,
            "archives_unpacked": 0,
            "archive_members_extracted": 0,
            "payloads_normalized": 0,
            "manifest_records_written": 0,
        }
        self._load_existing_manifest()

    @staticmethod
    def _detect_quarantine_dir() -> str:
        for candidate in DEFAULT_QUARANTINE_DIRS:
            if os.path.isdir(candidate):
                return candidate
        return DEFAULT_QUARANTINE_DIRS[-1]

    def _load_existing_manifest(self) -> None:
        if not os.path.exists(self.manifest_path):
            return
        try:
            with open(self.manifest_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                        sha = rec.get("artifact_sha256")
                        url = rec.get("source_url")
                        if sha:
                            self.processed_shas.add(sha)
                        if url:
                            self.visited_urls.add(url)
                    except Exception:
                        pass
        except Exception:
            pass

    def _record_manifest(self, entry: dict) -> None:
        now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        record = {"ts": now_iso, "schema": "quarantine_v4"}
        record.update(entry)
        append_jsonl_locked(self.manifest_path, record)
        with self._lock:
            self.stats["manifest_records_written"] += 1

    def _save_quarantine_blob(self, data: bytes, suffix: str = "fetched.sample") -> tuple:
        sha = hashlib.sha256(data).hexdigest()
        fname = f"{sha}.{suffix}"
        fpath = os.path.join(self.quarantine_dir, fname)
        is_new = not os.path.exists(fpath)
        if is_new:
            with open(fpath, "wb") as f:
                f.write(data)
        return sha, fpath, is_new

    def _unpack_archive_bytes(self, data: bytes, parent_sha: str, depth: int, src_ip: str = "") -> list:
        """
        Detects and safely unpacks ZIP, TAR, GZIP, and BZIP2 archives in memory.
        Returns a list of extracted child SHA-256 hashes.
        """
        extracted_shas = []
        ptype = classify_payload_bytes(data)
        if ptype not in ("zip_archive", "gzip_archive", "bzip2_archive", "tar_archive"):
            return extracted_shas

        members_to_process = []  # list of (member_name, member_bytes, archive_format)
        total_extracted = 0

        try:
            if ptype == "zip_archive":
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    for info in zf.infolist()[:MAX_ARCHIVE_MEMBERS]:
                        if info.is_dir() or info.file_size <= 0:
                            continue
                        if info.file_size > MAX_ARCHIVE_MEMBER_BYTES:
                            continue
                        if total_extracted + info.file_size > MAX_ARCHIVE_TOTAL_BYTES:
                            break
                        safe_name = os.path.basename(info.filename.replace("\\", "/")) or "zip_member"
                        raw_member = zf.read(info.filename)[:MAX_ARCHIVE_MEMBER_BYTES]
                        total_extracted += len(raw_member)
                        members_to_process.append((safe_name, raw_member, "zip"))

            elif ptype in ("tar_archive", "gzip_archive", "bzip2_archive"):
                # Attempt opening as tar archive first (handles .tar, .tar.gz, .tar.bz2)
                opened_as_tar = False
                try:
                    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                        opened_as_tar = True
                        count = 0
                        for member in tf:
                            if count >= MAX_ARCHIVE_MEMBERS:
                                break
                            if not member.isfile() or member.size <= 0:
                                continue
                            if member.size > MAX_ARCHIVE_MEMBER_BYTES:
                                continue
                            if total_extracted + member.size > MAX_ARCHIVE_TOTAL_BYTES:
                                break
                            fobj = tf.extractfile(member)
                            if fobj is None:
                                continue
                            raw_member = fobj.read(MAX_ARCHIVE_MEMBER_BYTES)
                            total_extracted += len(raw_member)
                            safe_name = os.path.basename(member.name.replace("\\", "/")) or "tar_member"
                            members_to_process.append((safe_name, raw_member, "tar"))
                            count += 1
                except tarfile.TarError:
                    opened_as_tar = False

                # If not a tarball, try standalone GZip or BZip2 single-stream decompression
                if not opened_as_tar:
                    if ptype == "gzip_archive":
                        raw_dec = gzip.decompress(data)[:MAX_ARCHIVE_MEMBER_BYTES]
                        if raw_dec:
                            members_to_process.append(("gunzip_payload", raw_dec, "gzip"))
                    elif ptype == "bzip2_archive":
                        raw_dec = bz2.decompress(data)[:MAX_ARCHIVE_MEMBER_BYTES]
                        if raw_dec:
                            members_to_process.append(("bunzip2_payload", raw_dec, "bzip2"))
        except Exception:
            pass

        if members_to_process:
            with self._lock:
                self.stats["archives_unpacked"] += 1
                self.stats["archive_members_extracted"] += len(members_to_process)

        for m_name, m_bytes, arch_fmt in members_to_process:
            if not m_bytes:
                continue
            m_sha, m_path, _ = self._save_quarantine_blob(m_bytes, suffix="unpacked.sample")
            extracted_shas.append(m_sha)

            # Recursively process the unpacked child artifact
            self.process_payload_bytes(
                data=m_bytes,
                source_type=f"{arch_fmt}_member",
                source_url="",
                parent_sha256=parent_sha,
                depth=depth + 1,
                src_ip=src_ip,
                extra_meta={"archive_format": arch_fmt, "member_name": m_name, "local_path": os.path.basename(m_path)},
            )

        return extracted_shas

    def harvest_url(
        self,
        url: str,
        parent_sha256: str = "",
        depth: int = 1,
        src_ip: str = "",
        force: bool = False,
    ) -> dict:
        """
        Downloads a payload URL (if within recursion depth and not circuit-broken),
        quarantines the artifact, and triggers recursive inspection.
        """
        result = {"url": url, "ok": False, "sha256": "", "size": 0, "depth": depth, "error": ""}
        if depth > self.max_depth or not self.allow_network:
            result["error"] = "max_depth_or_network_disabled"
            return result

        url = url.strip().rstrip(".,;:)']\"\\>")
        if not url or any(bad in url.lower() for bad in DENYLIST_URL_SUBSTRINGS):
            result["error"] = "denylisted_url"
            return result

        try:
            parsed = urllib.parse.urlparse(url)
            netloc = parsed.netloc.lower()
        except Exception:
            result["error"] = "invalid_url"
            return result

        with self._lock:
            if not force and url in self.visited_urls:
                result["error"] = "already_visited"
                return result
            if netloc in self.dead_hosts:
                result["error"] = "host_circuit_broken"
                return result
            self.visited_urls.add(url)
            self.stats["urls_discovered"] += 1

        ua = USER_AGENTS[depth % len(USER_AGENTS)]
        req = urllib.request.Request(url, headers={"User-Agent": ua, "Accept": "*/*"})
        try:
            with urllib.request.urlopen(req, timeout=self.http_timeout) as resp:
                body = resp.read(MAX_DOWNLOAD_BYTES)
                ctype = resp.headers.get("Content-Type") or ""
                etag = resp.headers.get("ETag") or ""
                last_mod = resp.headers.get("Last-Modified") or ""

                if not body:
                    result["error"] = "empty_body"
                    return result

                sha, qpath, _ = self._save_quarantine_blob(body, suffix="fetched.sample")
                with self._lock:
                    self.stats["urls_fetched_ok"] += 1

                result["ok"] = True
                result["sha256"] = sha
                result["size"] = len(body)

                self.process_payload_bytes(
                    data=body,
                    source_type="url_download",
                    source_url=url,
                    parent_sha256=parent_sha256,
                    depth=depth,
                    src_ip=src_ip,
                    extra_meta={
                        "content_type": ctype,
                        "etag": etag,
                        "last_modified": last_mod,
                        "local_path": os.path.basename(qpath),
                    },
                )
                return result

        except urllib.error.HTTPError as he:
            with self._lock:
                self.stats["urls_failed"] += 1
            result["error"] = f"http_{he.code}"
            return result
        except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as exc:
            with self._lock:
                self.stats["urls_failed"] += 1
                self.dead_hosts.add(netloc)
            result["error"] = f"network_error:{type(exc).__name__}"
            return result
        except Exception as exc:
            with self._lock:
                self.stats["urls_failed"] += 1
            result["error"] = f"error:{type(exc).__name__}"
            return result

    def process_payload_bytes(
        self,
        data: bytes,
        source_type: str = "local_scan",
        source_url: str = "",
        parent_sha256: str = "",
        depth: int = 1,
        src_ip: str = "",
        extra_meta: dict = None,
    ) -> dict:
        """
        Inspects a raw payload buffer:
        1. Classifies artifact type.
        2. Unpacks archive containers (.zip, .tar.gz, .gz, .bz2) if applicable.
        3. Normalizes Unicode/Hex/Base64 AST obfuscation if present.
        4. Extracts secondary stager URLs and harvests them recursively up to max_depth.
        5. Records lineage in quarantine_v4_manifest.jsonl.
        """
        if not data:
            return {"sha256": "", "processed": False}

        sha = hashlib.sha256(data).hexdigest()
        with self._lock:
            already_done = sha in self.processed_shas
            self.processed_shas.add(sha)

        ptype = classify_payload_bytes(data)
        child_shas = []
        child_urls = []
        norm_info = {
            "changed": False,
            "normalized_sha256": "",
            "transformations": [],
            "ast_indicators": [],
        }

        # Step 1: Unpack archive if it is a compressed container
        if ptype in ("zip_archive", "gzip_archive", "bzip2_archive", "tar_archive") and depth <= self.max_depth:
            unpacked = self._unpack_archive_bytes(data, parent_sha=sha, depth=depth, src_ip=src_ip)
            child_shas.extend(unpacked)

        # Step 2: If non-binary/non-archive (or small buffer), run AST/Unicode normalization & URL extraction
        if ptype not in ("elf_binary", "pe_binary", "zip_archive", "gzip_archive", "bzip2_archive", "tar_archive"):
            norm_info = normalize_ast_and_obfuscation(data)
            if norm_info["changed"]:
                norm_sha, norm_path, is_new_norm = self._save_quarantine_blob(
                    norm_info["normalized_bytes"], suffix="normalized.sample"
                )
                if is_new_norm:
                    with self._lock:
                        self.stats["payloads_normalized"] += 1

            # Extract URLs from both raw and normalized text
            inspection_text = norm_info["normalized_bytes"].decode("utf-8", errors="replace") if norm_info["changed"] else data.decode("utf-8", errors="replace")
            child_urls = extract_urls_from_text(inspection_text)

            # Recursively harvest discovered child URLs
            if child_urls and depth < self.max_depth and self.allow_network:
                for c_url in child_urls[:24]:
                    if c_url == source_url:
                        continue
                    res = self.harvest_url(
                        url=c_url,
                        parent_sha256=sha,
                        depth=depth + 1,
                        src_ip=src_ip,
                    )
                    if res.get("ok") and res.get("sha256"):
                        child_shas.append(res["sha256"])

        if not already_done:
            meta = dict(extra_meta or {})
            if norm_info["changed"]:
                meta["transformations"] = norm_info["transformations"]
                meta["ast_indicators"] = norm_info["ast_indicators"]
                meta["deobfuscated_preview"] = norm_info["normalized_preview"]
            elif norm_info["ast_indicators"]:
                meta["ast_indicators"] = norm_info["ast_indicators"]

            if child_urls:
                meta["discovered_child_urls"] = child_urls[:24]

            self._record_manifest({
                "artifact_sha256": sha,
                "artifact_type": ptype,
                "size_bytes": len(data),
                "source_type": source_type,
                "source_url": source_url,
                "parent_sha256": parent_sha256,
                "depth": depth,
                "children_extracted": len(child_shas),
                "child_sha256s": child_shas,
                "normalized_sha256": norm_info["normalized_sha256"],
                "src_ip": src_ip,
                "metadata": meta,
            })

        return {
            "sha256": sha,
            "artifact_type": ptype,
            "child_urls": child_urls,
            "child_shas": child_shas,
            "normalized_sha256": norm_info["normalized_sha256"],
            "processed": True,
        }

    def scan_directory(self, directory: str = None) -> dict:
        """
        Scans all existing quarantine samples in directory, unpacking archives,
        normalizing obfuscated AST payloads, and harvesting secondary stager URLs.
        """
        target_dir = directory or self.quarantine_dir
        if not os.path.isdir(target_dir):
            return self.stats

        entries = sorted(os.listdir(target_dir))
        for fname in entries:
            # Skip already derived normalized/unpacked files to avoid redundant self-processing loops
            if fname.endswith((".normalized.sample", ".unpacked.sample", ".jsonl")):
                continue
            if not fname.endswith(".sample"):
                continue

            fpath = os.path.join(target_dir, fname)
            if not os.path.isfile(fpath):
                continue

            try:
                with open(fpath, "rb") as f:
                    data = f.read(MAX_DOWNLOAD_BYTES)
            except Exception:
                continue

            with self._lock:
                self.stats["files_scanned"] += 1

            self.process_payload_bytes(
                data=data,
                source_type="quarantine_corpus_scan",
                source_url="",
                parent_sha256="",
                depth=1,
                extra_meta={"local_path": fname},
            )

        return dict(self.stats)


def main():
    parser = argparse.ArgumentParser(
        description="Agora Honeypot v4 — Recursive Multi-Stage Payload Harvester & Archive Unpacker"
    )
    parser.add_argument(
        "target_dir",
        nargs="?",
        default=None,
        help="Optional positional path to quarantine directory to scan",
    )
    parser.add_argument(
        "--scan-dir",
        "--quarantine-dir",
        dest="scan_dir",
        default=None,
        help="Path to quarantine directory to scan and store artifacts",
    )
    parser.add_argument(
        "--manifest",
        dest="manifest_path",
        default=None,
        help="Path to output quarantine_v4_manifest.jsonl",
    )
    parser.add_argument(
        "--url",
        dest="seed_url",
        default=None,
        help="Single seed URL to harvest recursively",
    )
    parser.add_argument(
        "--file",
        dest="single_file",
        default=None,
        help="Single payload file to dissect and normalize",
    )
    parser.add_argument(
        "--max-depth",
        dest="max_depth",
        type=int,
        default=MAX_RECURSION_DEPTH,
        help="Maximum recursion depth (default: 3)",
    )
    parser.add_argument(
        "--timeout",
        dest="timeout",
        type=float,
        default=3.5,
        help="HTTP request timeout in seconds (default: 3.5)",
    )
    parser.add_argument(
        "--no-network",
        dest="no_network",
        action="store_true",
        help="Disable external HTTP fetching (offline archive unpacking and AST normalization only)",
    )
    args = parser.parse_args()

    q_dir = args.scan_dir or args.target_dir
    harvester = PayloadHarvesterV4(
        quarantine_dir=q_dir,
        manifest_path=args.manifest_path,
        max_depth=args.max_depth,
        http_timeout=args.timeout,
        allow_network=not args.no_network,
    )

    if args.seed_url:
        res = harvester.harvest_url(args.seed_url, depth=1, force=True)
        print(json.dumps({"action": "harvest_url", "result": res, "stats": harvester.stats}, indent=2))
    elif args.single_file and os.path.isfile(args.single_file):
        with open(args.single_file, "rb") as f:
            raw = f.read(MAX_DOWNLOAD_BYTES)
        res = harvester.process_payload_bytes(
            data=raw,
            source_type="cli_file_input",
            extra_meta={"local_path": os.path.basename(args.single_file)},
        )
        print(json.dumps({"action": "process_file", "result": res, "stats": harvester.stats}, indent=2))
    else:
        stats = harvester.scan_directory(q_dir)
        print(
            json.dumps(
                {
                    "action": "scan_directory",
                    "quarantine_dir": harvester.quarantine_dir,
                    "manifest_path": harvester.manifest_path,
                    "stats": stats,
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
