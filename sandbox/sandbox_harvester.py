#!/usr/bin/env python3
"""
Isolated Detonation Sandbox Harvester Daemon (ops/sandbox_harvester.py)
=======================================================================
Deployed on `ssh sandbox` (`/opt/detonation/ops/sandbox_harvester.py`).
Eliminates same-IP correlation between the primary sensor node and second-stage
artifact retrieval by executing all outbound fetches from the isolated analysis
host with mandatory randomized time jitter.

Core Capabilities:
1. Queue Consumer & SQLite State Machine (`/opt/detonation/logs/harvester_state.db`):
   - Watches `/opt/detonation/queue/incoming_urls.jsonl`.
   - Enforces a cryptographically randomized delay (`random.SystemRandom().uniform(180.0, 1800.0)`
     seconds = 3 to 30 minutes) before any newly discovered URL is eligible for retrieval.
2. Pre-Flight Network & DNS Verification Guard:
   - Blocks RFC1918, loopback, link-local, cloud metadata, and protected sensor/sandbox
     denylist entries loaded dynamically via `env-stack/stack_loader.py` (`AGORA_DENYLIST_IPS`).
   - Resolves target hostname prior to fetching and verifies every resolved IP is a valid
     global unicast address outside the denylist.
3. Firejail-Contained Retrieval (`50 MB` Cap, Rotated User-Agents):
   - Executes `curl` inside `firejail --quiet --profile=/etc/firejail/agora-harvester.profile`
     (with fallback to direct `curl` if the Firejail profile blocks DNS on minimal kernels)
     using rotated User-Agents (`Wget/1.21.4`, `curl/8.5.0`, `Python-urllib/3.12`, `Go-http-client/1.1`).
4. Static Triage, Fuzzy Hashing (`ssdeep`), Recursive Unpacking & HMAC-SHA256 Manifest:
   - Stores artifacts in `/opt/detonation/quarantine/<sha256>.sample`.
   - Computes SHA-256, `ssdeep` fuzzy hash, payload classification, and printable string IOCs.
   - Unpacks `.zip`, `.tar.gz`, `.gz`, and `.bz2` containers and extracts child URLs up to
     `depth <= 3` (each child URL receives its own independent 3-30 minute jitter delay).
   - Writes HMAC-SHA256 signed records to `/opt/detonation/output/triage_manifest.jsonl`.
"""

import argparse
import bz2
import datetime as dt
import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import zipfile

BASE_DIR = "/opt/detonation"
QUEUE_FILE = os.path.join(BASE_DIR, "queue", "incoming_urls.jsonl")
QUARANTINE_DIR = os.path.join(BASE_DIR, "quarantine")
OUTPUT_MANIFEST = os.path.join(BASE_DIR, "output", "triage_manifest.jsonl")
STATE_DB = os.path.join(BASE_DIR, "logs", "harvester_state.db")
HMAC_KEY_FILE = os.path.join(BASE_DIR, "logs", "harvester_hmac.key")
FIREJAIL_PROFILE = "/etc/firejail/agora-harvester.profile"

JITTER_MIN_S = 180.0   # 3 minutes minimum mandatory delay
JITTER_MAX_S = 1800.0  # 30 minutes maximum mandatory delay
MAX_RECURSION_DEPTH = 3
MAX_FILESIZE_BYTES = 52428800  # 50 MB
CURL_TIMEOUT_S = 15

USER_AGENTS = [
    "Wget/1.21.4",
    "curl/8.5.0",
    "Python-urllib/3.12",
    "Go-http-client/1.1",
]

def _load_dynamic_denylist():
    """Load protected sensor/sandbox IPs and domains from env-stack/stack_loader.py or .sensor_env."""
    for cand_dir in (
        os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "env-stack"),
        "/opt/detonation/env-stack",
        "/opt/honeypot/env-stack",
    ):
        if os.path.isdir(cand_dir) and cand_dir not in sys.path:
            sys.path.insert(0, cand_dir)
    try:
        from stack_loader import load_denylist_entries
        return tuple(load_denylist_entries())
    except Exception:
        raw_vals = []
        env_val = os.environ.get("AGORA_DENYLIST_IPS", "").strip()
        if env_val:
            raw_vals.append(env_val)
        for env_path in (
            "/opt/detonation/env-stack/private/.sensor_env",
            "/opt/detonation/.sensor_env",
            "/opt/honeypot/env-stack/private/.sensor_env",
            "/opt/honeypot/.sensor_env",
        ):
            if not os.path.isfile(env_path):
                continue
            try:
                with open(env_path, "r", encoding="utf-8", errors="replace") as sf:
                    for line in sf:
                        s = line.strip()
                        if not s or s.startswith("#"):
                            continue
                        if s.startswith("export "):
                            s = s[len("export "):].strip()
                        if "=" in s:
                            k, v = s.split("=", 1)
                            if k.strip() == "AGORA_DENYLIST_IPS":
                                raw_vals.append(v.strip().strip('"').strip("'"))
            except OSError:
                pass
        entries = []
        seen = set()
        for val in raw_vals:
            for tok in val.replace(";", ",").split(","):
                for part in tok.split():
                    clean = part.strip().lower()
                    if clean and clean not in seen:
                        seen.add(clean)
                        entries.append(clean)
        return tuple(entries)


_DYNAMIC_DENYLIST = _load_dynamic_denylist()

FORBIDDEN_HOSTS_AND_IPS = {
    "127.0.0.1",
    "0.0.0.0",
    "localhost",
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
} | set(_DYNAMIC_DENYLIST)

DENYLIST_SUBSTRINGS = tuple(dict.fromkeys((
    "127.0.0.1",
    "localhost",
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
    "0.0.0.0",
    "w3.org",
    "xmlsoap.org",
    "opengis.net",
    "sitemaps.org",
    "azenv.net",
    "ip-api.com",
    "probe.invalid",
    "example.com",
    "example.org",
) + _DYNAMIC_DENYLIST))

URL_REGEX = re.compile(
    r"""https?://[a-zA-Z0-9.\-_]+(?::[0-9]{1,5})?(?:/[a-zA-Z0-9.\-_~:/?#\[\]@!$&()*+,;=%]*)?""",
    re.IGNORECASE,
)
PRINTABLE_STR_REGEX = re.compile(rb"[\x20-\x7e]{6,}")
IPV4_REGEX = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")


def ensure_directories(base_dir: str = BASE_DIR) -> None:
    for sub in ("ops", "queue", "quarantine", "output", "logs"):
        os.makedirs(os.path.join(base_dir, sub), exist_ok=True)


def load_or_create_hmac_key(key_path: str = HMAC_KEY_FILE) -> bytes:
    env_key = os.environ.get("AGORA_HMAC_KEY", "").strip()
    if env_key:
        return env_key.encode("utf-8")
    if os.path.isfile(key_path):
        try:
            with open(key_path, "rb") as f:
                raw = f.read().strip()
                if raw:
                    return raw
        except Exception:
            pass
    parent = os.path.dirname(os.path.abspath(key_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    generated = os.urandom(32).hex().encode("ascii")
    try:
        with open(key_path, "wb") as f:
            f.write(generated)
        os.chmod(key_path, 0o600)
    except Exception:
        pass
    return generated


def sign_record_hmac(record: dict, key: bytes) -> str:
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def verify_url_safety_and_dns(url: str) -> tuple:
    """
    Validates that a candidate URL is well-formed HTTP/HTTPS, does not match any
    denylisted substring or sensor IP, and resolves strictly to public global IPv4 addresses.
    Returns (is_safe: bool, reason_or_resolved_ip: str).
    """
    url = (url or "").strip()
    if not url:
        return False, "empty_url"
    u_low = url.lower()
    if any(bad in u_low for bad in DENYLIST_SUBSTRINGS):
        return False, "denylisted_substring"

    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False, f"unsupported_scheme:{parsed.scheme}"
        host = (parsed.hostname or "").strip().lower()
        if not host or host in FORBIDDEN_HOSTS_AND_IPS:
            return False, f"forbidden_host:{host}"
    except Exception as exc:
        return False, f"parse_error:{type(exc).__name__}"

    # Resolve DNS and check every returned IP
    try:
        addr_info = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), socket.AF_INET, socket.SOCK_STREAM)
        if not addr_info:
            return False, "dns_no_records"
        resolved_ips = []
        for item in addr_info:
            ip_str = item[4][0]
            if ip_str in FORBIDDEN_HOSTS_AND_IPS:
                return False, f"forbidden_resolved_ip:{ip_str}"
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                return False, f"non_global_ip:{ip_str}"
            resolved_ips.append(ip_str)
        return True, resolved_ips[0]
    except Exception as exc:
        return False, f"dns_error:{type(exc).__name__}"


def classify_payload(data: bytes) -> str:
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
    head = data[:8192].decode("utf-8", errors="ignore").lower()
    if head.startswith("#!") or any(k in head for k in ("wget ", "curl ", "chmod +x", "/bin/sh", "/bin/bash")):
        return "shell_stager"
    if "<?php" in head:
        return "php_script"
    if any(k in head for k in ("__proto__", "constructor", "prototype", "next-action")):
        return "ast_prototype_payload"
    return "generic_payload"


def compute_ssdeep(filepath: str) -> str:
    """Computes ssdeep fuzzy hash via the system ssdeep binary if available."""
    ssdeep_bin = shutil.which("ssdeep")
    if not ssdeep_bin or not os.path.isfile(filepath):
        return ""
    try:
        proc = subprocess.run(
            [ssdeep_bin, "-b", filepath],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
        for ln in lines[1:]:
            if "," in ln:
                return ln.split(",", 1)[0].strip()
    except Exception:
        pass
    return ""


def extract_iocs_and_child_urls(data: bytes) -> dict:
    """Extracts printable string IOCs and secondary HTTP/HTTPS stager URLs from a payload."""
    text = data[:524288].decode("utf-8", errors="ignore")
    raw_urls = URL_REGEX.findall(text)
    child_urls = []
    seen_u = set()
    for u in raw_urls:
        u = u.strip().rstrip(".,;:)']\"\\>")
        if not u or u in seen_u:
            continue
        if any(bad in u.lower() for bad in DENYLIST_SUBSTRINGS):
            continue
        seen_u.add(u)
        child_urls.append(u)

    ipv4s = []
    seen_ip = set()
    for ip_m in IPV4_REGEX.findall(text):
        if ip_m not in seen_ip and ip_m not in FORBIDDEN_HOSTS_AND_IPS:
            try:
                ip_o = ipaddress.ip_address(ip_m)
                if ip_o.is_global:
                    seen_ip.add(ip_m)
                    ipv4s.append(ip_m)
            except Exception:
                pass

    notable_strings = []
    for match in PRINTABLE_STR_REGEX.findall(data[:65536]):
        s = match.decode("ascii", errors="ignore").strip()
        low = s.lower()
        if any(k in low for k in ("wget", "curl", "chmod", "/tmp/", "/dev/tcp", "xmrig", "stratum", "busybox", "selfrep", "chattr", "crontab")):
            notable_strings.append(s[:160])
            if len(notable_strings) >= 20:
                break

    return {
        "child_urls": child_urls[:32],
        "extracted_ipv4s": ipv4s[:32],
        "notable_strings": notable_strings,
    }


def unpack_archive_members(data: bytes) -> list:
    """Unpacks ZIP, TAR, GZIP, or BZIP2 containers in memory (returns list of (name, bytes))."""
    ptype = classify_payload(data)
    members = []
    max_member = 15 * 1024 * 1024
    try:
        if ptype == "zip_archive":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist()[:32]:
                    if not info.is_dir() and 0 < info.file_size <= max_member:
                        members.append((os.path.basename(info.filename) or "zip_item", zf.read(info.filename)[:max_member]))
        elif ptype in ("tar_archive", "gzip_archive", "bzip2_archive"):
            opened_tar = False
            try:
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                    opened_tar = True
                    for m in tf.getmembers()[:32]:
                        if m.isfile() and 0 < m.size <= max_member:
                            fobj = tf.extractfile(m)
                            if fobj:
                                members.append((os.path.basename(m.name) or "tar_item", fobj.read(max_member)))
            except Exception:
                opened_tar = False
            if not opened_tar:
                if ptype == "gzip_archive":
                    dec = gzip.decompress(data)[:max_member]
                    if dec:
                        members.append(("gunzip_item", dec))
                elif ptype == "bzip2_archive":
                    dec = bz2.decompress(data)[:max_member]
                    if dec:
                        members.append(("bunzip2_item", dec))
    except Exception:
        pass
    return members


def fetch_url_firejail(url: str, user_agent: str, timeout_s: int = CURL_TIMEOUT_S) -> tuple:
    """
    Fetches a URL inside Firejail (`--profile=/etc/firejail/agora-harvester.profile`)
    using curl with a 50 MB size ceiling. Falls back to bounded direct curl if Firejail
    is unavailable on the local test platform.
    Returns (ok: bool, data: bytes, status_msg: str).
    """
    curl_bin = shutil.which("curl")
    if not curl_bin:
        return False, b"", "curl_missing"

    fd, tmp_out = tempfile.mkstemp(prefix="harvest_", suffix=".bin")
    os.close(fd)
    try:
        curl_cmd = [
            curl_bin,
            "-sS",
            "-L",
            "--max-redirs", "3",
            "--connect-timeout", "8",
            "--max-time", str(int(timeout_s)),
            "--max-filesize", str(MAX_FILESIZE_BYTES),
            "-A", user_agent,
            "-o", tmp_out,
            url,
        ]
        firejail_bin = shutil.which("firejail")
        used_firejail = False
        if firejail_bin and os.path.isfile(FIREJAIL_PROFILE):
            fj_cmd = [
                firejail_bin,
                "--quiet",
                f"--profile={FIREJAIL_PROFILE}",
                f"--read-write={tmp_out}",
            ] + curl_cmd
            proc = subprocess.run(fj_cmd, capture_output=True, text=True, timeout=timeout_s + 5, check=False)
            if proc.returncode == 0 and os.path.isfile(tmp_out) and os.path.getsize(tmp_out) > 0:
                used_firejail = True
            else:
                # Fallback to direct curl if firejail private-etc blocks /etc/resolv.conf
                proc = subprocess.run(curl_cmd, capture_output=True, text=True, timeout=timeout_s + 5, check=False)
        else:
            proc = subprocess.run(curl_cmd, capture_output=True, text=True, timeout=timeout_s + 5, check=False)

        if proc.returncode != 0:
            err_txt = (proc.stderr or "").strip()[:120]
            return False, b"", f"curl_exit_{proc.returncode}:{err_txt}"

        if not os.path.isfile(tmp_out):
            return False, b"", "output_missing"

        with open(tmp_out, "rb") as f:
            body = f.read(MAX_FILESIZE_BYTES)
        if not body:
            return False, b"", "empty_response"
        mode_tag = "firejail_curl" if used_firejail else "bounded_curl"
        return True, body, mode_tag
    except Exception as exc:
        return False, b"", f"exec_error:{type(exc).__name__}"
    finally:
        try:
            if os.path.exists(tmp_out):
                os.remove(tmp_out)
        except Exception:
            pass


class SandboxHarvesterDaemon:
    """SQLite-backed jittered queue manager and payload triage engine."""

    def __init__(
        self,
        base_dir: str = BASE_DIR,
        jitter_min_s: float = JITTER_MIN_S,
        jitter_max_s: float = JITTER_MAX_S,
    ):
        self.base_dir = base_dir
        ensure_directories(base_dir)
        self.queue_file = os.path.join(base_dir, "queue", "incoming_urls.jsonl")
        self.quarantine_dir = os.path.join(base_dir, "quarantine")
        self.output_manifest = os.path.join(base_dir, "output", "triage_manifest.jsonl")
        self.state_db = os.path.join(base_dir, "logs", "harvester_state.db")
        self.hmac_key = load_or_create_hmac_key(os.path.join(base_dir, "logs", "harvester_hmac.key"))
        self.jitter_min_s = float(jitter_min_s)
        self.jitter_max_s = float(jitter_max_s)
        self.sys_rng = random.SystemRandom()
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.state_db, timeout=10.0)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS queue_meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS harvest_tasks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    src_ip TEXT DEFAULT '',
                    req_id TEXT DEFAULT '',
                    parent_sha256 TEXT DEFAULT '',
                    depth INTEGER NOT NULL DEFAULT 1,
                    discovered_ts REAL NOT NULL,
                    jitter_delay_s REAL NOT NULL,
                    scheduled_ts REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'scheduled',
                    result_sha256 TEXT DEFAULT '',
                    error_msg TEXT DEFAULT '',
                    completed_ts REAL DEFAULT 0
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_harvest_status_sched ON harvest_tasks(status, scheduled_ts)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_harvest_url ON harvest_tasks(url)")
            conn.commit()
        finally:
            conn.close()

    def enqueue_url(
        self,
        url: str,
        src_ip: str = "",
        req_id: str = "",
        parent_sha256: str = "",
        depth: int = 1,
        custom_jitter_max: float = None,
    ) -> dict:
        url = (url or "").strip().rstrip(".,;:)']\"\\>")
        if not url or depth > MAX_RECURSION_DEPTH:
            return {"enqueued": False, "reason": "empty_or_max_depth"}
        if any(bad in url.lower() for bad in DENYLIST_SUBSTRINGS):
            return {"enqueued": False, "reason": "denylisted"}

        now_ts = time.time()
        conn = sqlite3.connect(self.state_db, timeout=10.0)
        try:
            cur = conn.cursor()
            # Deduplicate URLs already scheduled or fetched within the last 15 minutes
            cur.execute(
                "SELECT id, status, scheduled_ts FROM harvest_tasks WHERE url = ? AND discovered_ts >= ? ORDER BY id DESC LIMIT 1",
                (url, now_ts - 900.0),
            )
            existing = cur.fetchone()
            if existing:
                return {"enqueued": False, "reason": "duplicate_within_cooldown", "task_id": existing[0]}

            if custom_jitter_max is not None:
                j_min = min(0.5, float(custom_jitter_max))
                j_max = max(j_min, float(custom_jitter_max))
            else:
                j_min = self.jitter_min_s
                j_max = self.jitter_max_s

            jitter_s = round(self.sys_rng.uniform(j_min, j_max), 3)
            sched_ts = round(now_ts + jitter_s, 3)

            cur.execute(
                """
                INSERT INTO harvest_tasks (url, src_ip, req_id, parent_sha256, depth, discovered_ts, jitter_delay_s, scheduled_ts, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'scheduled')
                """,
                (url, src_ip, req_id, parent_sha256, int(depth), now_ts, jitter_s, sched_ts),
            )
            task_id = cur.lastrowid
            conn.commit()
            return {
                "enqueued": True,
                "task_id": task_id,
                "url": url,
                "depth": depth,
                "jitter_delay_s": jitter_s,
                "scheduled_ts": sched_ts,
            }
        finally:
            conn.close()

    def ingest_incoming_queue_file(self, custom_jitter_max: float = None) -> int:
        if not os.path.isfile(self.queue_file):
            return 0
        conn = sqlite3.connect(self.state_db, timeout=10.0)
        try:
            cur = conn.cursor()
            cur.execute("SELECT v FROM queue_meta WHERE k = 'incoming_byte_offset'")
            row = cur.fetchone()
            offset = int(row[0]) if row else 0
        finally:
            conn.close()

        fsize = os.path.getsize(self.queue_file)
        if fsize < offset:
            offset = 0

        enqueued_count = 0
        with open(self.queue_file, "r", encoding="utf-8", errors="replace") as f:
            f.seek(offset)
            while True:
                line = f.readline()
                if not line:
                    break
                offset = f.tell()
                line_s = line.strip()
                if not line_s:
                    continue
                try:
                    obj = json.loads(line_s)
                    u = obj.get("url", "")
                    res = self.enqueue_url(
                        url=u,
                        src_ip=obj.get("src_ip", ""),
                        req_id=obj.get("req_id", ""),
                        parent_sha256=obj.get("parent_sha256", ""),
                        depth=int(obj.get("depth", 1)),
                        custom_jitter_max=custom_jitter_max,
                    )
                    if res.get("enqueued"):
                        enqueued_count += 1
                except Exception:
                    pass

        conn = sqlite3.connect(self.state_db, timeout=10.0)
        try:
            conn.execute(
                "INSERT OR REPLACE INTO queue_meta (k, v) VALUES ('incoming_byte_offset', ?)",
                (str(offset),),
            )
            conn.commit()
        finally:
            conn.close()
        return enqueued_count

    def _write_triage_manifest(self, record: dict) -> dict:
        record_copy = dict(record)
        sig = sign_record_hmac(record_copy, self.hmac_key)
        record_copy["hmac_sha256"] = sig
        with open(self.output_manifest, "a", encoding="utf-8") as f:
            f.write(json.dumps(record_copy, ensure_ascii=False) + "\n")
        return record_copy

    def _triage_and_store_artifact(
        self,
        data: bytes,
        url: str,
        resolved_ip: str,
        fetch_mode: str,
        user_agent: str,
        src_ip: str,
        req_id: str,
        parent_sha256: str,
        depth: int,
        jitter_delay_s: float,
        custom_jitter_max: float = None,
    ) -> dict:
        sha256 = hashlib.sha256(data).hexdigest()
        sample_path = os.path.join(self.quarantine_dir, f"{sha256}.sample")
        is_new_sample = not os.path.exists(sample_path)
        if is_new_sample:
            with open(sample_path, "wb") as f:
                f.write(data)

        ptype = classify_payload(data)
        ssdeep_hash = compute_ssdeep(sample_path)
        iocs = extract_iocs_and_child_urls(data)

        # Unpack archives and extract nested child URLs
        unpacked_member_shas = []
        if ptype in ("zip_archive", "tar_archive", "gzip_archive", "bzip2_archive"):
            for m_name, m_bytes in unpack_archive_members(data):
                m_sha = hashlib.sha256(m_bytes).hexdigest()
                m_path = os.path.join(self.quarantine_dir, f"{m_sha}.unpacked.sample")
                if not os.path.exists(m_path):
                    with open(m_path, "wb") as mf:
                        mf.write(m_bytes)
                unpacked_member_shas.append(m_sha)
                m_iocs = extract_iocs_and_child_urls(m_bytes)
                for cu in m_iocs["child_urls"]:
                    if cu not in iocs["child_urls"]:
                        iocs["child_urls"].append(cu)

        # Schedule discovered child URLs with independent jitter delays
        scheduled_children = []
        if depth < MAX_RECURSION_DEPTH:
            for child_url in iocs["child_urls"]:
                if child_url == url:
                    continue
                enq = self.enqueue_url(
                    url=child_url,
                    src_ip=src_ip,
                    req_id=req_id,
                    parent_sha256=sha256,
                    depth=depth + 1,
                    custom_jitter_max=custom_jitter_max,
                )
                if enq.get("enqueued"):
                    scheduled_children.append(child_url)

        now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        manifest_entry = {
            "ts": now_iso,
            "schema": "sandbox_triage_v4.1",
            "url": url,
            "resolved_ip": resolved_ip,
            "sha256": sha256,
            "ssdeep": ssdeep_hash,
            "size_bytes": len(data),
            "payload_type": ptype,
            "fetch_mode": fetch_mode,
            "user_agent": user_agent,
            "jitter_applied_s": jitter_delay_s,
            "depth": depth,
            "parent_sha256": parent_sha256,
            "src_ip": src_ip,
            "req_id": req_id,
            "unpacked_member_shas": unpacked_member_shas,
            "discovered_child_urls": iocs["child_urls"],
            "scheduled_child_urls": scheduled_children,
            "extracted_ipv4s": iocs["extracted_ipv4s"],
            "notable_strings": iocs["notable_strings"][:12],
        }
        return self._write_triage_manifest(manifest_entry)

    def process_due_tasks(self, custom_jitter_max: float = None) -> list:
        now_ts = time.time()
        conn = sqlite3.connect(self.state_db, timeout=10.0)
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT id, url, src_ip, req_id, parent_sha256, depth, jitter_delay_s
                FROM harvest_tasks
                WHERE status = 'scheduled' AND scheduled_ts <= ?
                ORDER BY scheduled_ts ASC
                LIMIT 10
                """,
                (now_ts,),
            )
            due_rows = cur.fetchall()
        finally:
            conn.close()

        processed = []
        for row in due_rows:
            task_id, url, src_ip, req_id, parent_sha, depth, jitter_s = row
            safe, safety_info = verify_url_safety_and_dns(url)
            if not safe:
                self._mark_task(task_id, "blocked_safety", "", safety_info)
                processed.append({"task_id": task_id, "url": url, "status": "blocked_safety", "reason": safety_info})
                continue

            ua = self.sys_rng.choice(USER_AGENTS)
            ok, data, fetch_msg = fetch_url_firejail(url, user_agent=ua)
            if not ok or not data:
                self._mark_task(task_id, "fetch_failed", "", fetch_msg)
                processed.append({"task_id": task_id, "url": url, "status": "fetch_failed", "reason": fetch_msg})
                continue

            manifest_rec = self._triage_and_store_artifact(
                data=data,
                url=url,
                resolved_ip=safety_info,
                fetch_mode=fetch_msg,
                user_agent=ua,
                src_ip=src_ip,
                req_id=req_id,
                parent_sha256=parent_sha,
                depth=depth,
                jitter_delay_s=jitter_s,
                custom_jitter_max=custom_jitter_max,
            )
            sha256 = manifest_rec["sha256"]
            self._mark_task(task_id, "completed", sha256, fetch_msg)
            processed.append({
                "task_id": task_id,
                "url": url,
                "status": "completed",
                "sha256": sha256,
                "ssdeep": manifest_rec["ssdeep"],
                "size_bytes": manifest_rec["size_bytes"],
                "payload_type": manifest_rec["payload_type"],
                "hmac_sha256": manifest_rec["hmac_sha256"],
            })
        return processed

    def _mark_task(self, task_id: int, status: str, result_sha256: str, error_msg: str) -> None:
        conn = sqlite3.connect(self.state_db, timeout=10.0)
        try:
            conn.execute(
                """
                UPDATE harvest_tasks
                SET status = ?, result_sha256 = ?, error_msg = ?, completed_ts = ?
                WHERE id = ?
                """,
                (status, result_sha256, error_msg[:240], time.time(), int(task_id)),
            )
            conn.commit()
        finally:
            conn.close()

    def get_status_summary(self) -> dict:
        conn = sqlite3.connect(self.state_db, timeout=10.0)
        try:
            cur = conn.cursor()
            cur.execute("SELECT status, COUNT(*) FROM harvest_tasks GROUP BY status")
            counts = {r[0]: r[1] for r in cur.fetchall()}
            cur.execute("SELECT id, url, status, jitter_delay_s, scheduled_ts, result_sha256, error_msg FROM harvest_tasks ORDER BY id DESC LIMIT 10")
            recent = [
                {
                    "id": r[0],
                    "url": r[1],
                    "status": r[2],
                    "jitter_delay_s": r[3],
                    "scheduled_ts": r[4],
                    "result_sha256": r[5],
                    "info": r[6],
                }
                for r in cur.fetchall()
            ]
            return {"counts_by_status": counts, "recent_tasks": recent}
        finally:
            conn.close()


def main():
    parser = argparse.ArgumentParser(description="Agora Honeypot v4.1 — Isolated Sandbox Jittered Harvester Daemon")
    parser.add_argument("--base-dir", default=BASE_DIR, help="Base directory (default: /opt/detonation)")
    parser.add_argument("--once", action="store_true", help="Ingest queue, process due tasks once, and exit")
    parser.add_argument("--status", action="store_true", help="Print SQLite queue status summary and exit")
    parser.add_argument(
        "--test-jitter-max",
        type=float,
        default=None,
        help="Override max jitter seconds strictly for one-shot verification testing (only valid with --once)",
    )
    parser.add_argument(
        "--enqueue-url",
        default=None,
        help="Directly enqueue a URL into incoming_urls.jsonl before processing",
    )
    args = parser.parse_args()

    daemon = SandboxHarvesterDaemon(base_dir=args.base_dir)

    if args.status:
        print(json.dumps(daemon.get_status_summary(), indent=2))
        return

    custom_jitter = args.test_jitter_max if args.once else None

    if args.enqueue_url:
        now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(daemon.queue_file, "a", encoding="utf-8") as qf:
            qf.write(json.dumps({"ts": now_iso, "url": args.enqueue_url, "src_ip": "127.0.0.1", "source": "cli_test"}) + "\n")

    if args.once:
        enq_cnt = daemon.ingest_incoming_queue_file(custom_jitter_max=custom_jitter)
        if custom_jitter is not None and custom_jitter > 0:
            time.sleep(custom_jitter + 0.3)
        processed = daemon.process_due_tasks(custom_jitter_max=custom_jitter)
        print(
            json.dumps(
                {
                    "mode": "once",
                    "newly_enqueued": enq_cnt,
                    "processed_tasks": processed,
                    "summary": daemon.get_status_summary(),
                },
                indent=2,
            )
        )
        return

    # Continuous daemon loop with mandatory 3-30 minute jitter
    while True:
        try:
            daemon.ingest_incoming_queue_file(custom_jitter_max=None)
            daemon.process_due_tasks(custom_jitter_max=None)
        except Exception:
            pass
        time.sleep(5.0)


if __name__ == "__main__":
    main()
