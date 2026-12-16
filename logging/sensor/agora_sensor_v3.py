#!/usr/bin/env python3
"""
Agora Sensor v4.5 (Zero-Egress Passive Queue + Protocol-Persistent Port Trap Edition)
=====================================================================================
- Exposes protocol-aware persistent TCP port traps on:
  * 5432 (PostgreSQL Shard Replica decoy with SSLRequest byte 'N' negotiation & StartupMessage parsing)
  * 7777 (Electrum Multisig RPC decoy supporting raw JSON-RPC 2.0 methods & HTTP Basic Auth keep-alive)
- Enriches port trap events with GeoLite2 ASN/City/Coordinates, Session ID, and Objective
- Emits full 83-field Schema v5 records exclusively once to daily events-YYYY-MM-DD.jsonl
- Date-aware daily log tailer on events-YYYY-MM-DD.jsonl (with UTC midnight rollover drain & inode tracking)
  for P1 alert elevation (bounded at 50 MB with rotation to alerts_p1.jsonl.1), performs offline-only
  archive/AST dissection on local uploads (.sample, .multipart.sample, .agent_json.sample up to 16 MB)
  via PayloadHarvesterV4(allow_network=False), and appends discovered payload URLs to
  /opt/honeypot/logs/pending_harvest_queue.jsonl for off-site sandbox harvesting.
- ZERO OUTBOUND HTTP/DNS CONNECTIONS are initiated from the sensor host.
"""
import base64
from collections import deque
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import struct
import sys
import threading
import time

try:
    import fcntl
except ImportError:
    fcntl = None

# Ensure sibling env-stack/, sandbox/, and logging/sensor/ modules are importable
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(SCRIPT_DIR))
for _p in (
    SCRIPT_DIR,
    os.path.join(REPO_ROOT, "env-stack"),
    os.path.join(REPO_ROOT, "sandbox"),
    "/opt/honeypot/env-stack",
    "/opt/honeypot/sandbox",
):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

from stack_loader import load_stack_config, load_denylist_entries

STACK_CFG = load_stack_config()
_STEWARD_USER = str(STACK_CFG.get("users", {}).get("steward_user", "cluster_admin"))
_ELECTRUM_VER = str(STACK_CFG.get("services", {}).get("electrum_server_version", "Electrum 4.5.5 (Cluster-Endowment-Quorum)"))
_ELECTRUM_BANNER = str(STACK_CFG.get("services", {}).get("electrum_banner", "Welcome to Cluster Electrum Multisig Quorum\n"))
_STATIC_CANARY_LITERALS = tuple(str(x) for x in STACK_CFG.get("crypto_lures", {}).get("static_canary_literals", []))

try:
    from harvester_v4 import PayloadHarvesterV4
except ImportError:
    PayloadHarvesterV4 = None

try:
    from net_fp_sniffer import PassiveNetFpSniffer
except ImportError:
    PassiveNetFpSniffer = None

NET_FP_SNIFFER = None

LOG_DIR = "/opt/honeypot/logs"
LOG_FILE = os.path.join(LOG_DIR, "honeypot.jsonl")  # Legacy reference; sensor emits & tails daily events-YYYY-MM-DD.jsonl
ALERT_FILE = os.path.join(LOG_DIR, "alerts_p1.jsonl")
ALERT_MAX_BYTES = 50 * 1024 * 1024  # 50 MB size guard for alerts_p1.jsonl rotation
QUARANTINE_DIR = os.path.join(LOG_DIR, "quarantine")
QUARANTINE_MANIFEST = os.path.join(LOG_DIR, "quarantine_manifest.jsonl")
QUARANTINE_V4_MANIFEST = os.path.join(LOG_DIR, "quarantine_v4_manifest.jsonl")
PENDING_HARVEST_QUEUE = os.path.join(LOG_DIR, "pending_harvest_queue.jsonl")
GEOIP_DB = "/opt/honeypot/geoip/geolite2.db"
QUEUE_COOLDOWN_S = 900   # Re-enqueue active payload URLs at most once every 15m
URL_QUEUE_STATE = {}     # url -> last_queued_ts (int)
QUEUE_LOCK = threading.Lock()
ALERT_LOCK = threading.Lock()
SESSION_LOCK = threading.Lock()
SESSIONS = {}

MAX_OFFLINE_UNPACK_BYTES = 16 * 1024 * 1024  # 16 MB read cap for offline archive/AST dissection
MAX_DISSECTED_HASH_CACHE = 4096              # Bounded in-memory deduplication cache for dissected samples
QUARANTINE_SAMPLE_SUFFIXES = ("sample", "multipart.sample", "agent_json.sample")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# PostgreSQL protocol constants
PG_SSL_REQUEST_PACKET = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"
PG_CANCEL_REQUEST_PREFIX = b"\x00\x00\x00\x10\x04\xd2\x16\x2e"
PG_PROTOCOL_V3 = b"\x00\x03\x00\x00"

_BASE_DENYLIST_URL_SUBSTRINGS = (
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
)

DENYLIST_URL_SUBSTRINGS = tuple(dict.fromkeys(_BASE_DENYLIST_URL_SUBSTRINGS + load_denylist_entries()))


def append_json_locked(path, obj):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    is_new = not os.path.exists(path)
    line = json.dumps(obj, ensure_ascii=False) + "\n"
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


def append_alert_bounded(obj: dict, alert_path: str = None, max_bytes: int = ALERT_MAX_BYTES) -> None:
    """Appends a P1 alert to ALERT_FILE with a 50 MB size guard and rotation to alerts_p1.jsonl.1."""
    target = alert_path or ALERT_FILE
    with ALERT_LOCK:
        try:
            if os.path.isfile(target) and os.path.getsize(target) >= max_bytes:
                rotated = f"{target}.1"
                os.replace(target, rotated)
        except Exception:
            pass
        append_json_locked(target, obj)


def lookup_geo(ip_str: str) -> dict:
    res = {
        "asn": 0, "as_org": "", "country_code": "", "country_name": "",
        "region_name": "", "city_name": "", "latitude": 0.0, "longitude": 0.0, "timezone": ""
    }
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.version != 4:
            return res
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            res["as_org"] = "LOCAL_INTERNAL"
            res["country_code"] = "LO"
            res["country_name"] = "Local Network"
            return res
        if not os.path.exists(GEOIP_DB):
            return res
        ip_int = struct.unpack("!I", socket.inet_aton(ip_str))[0]
        conn = sqlite3.connect(f"file:{GEOIP_DB}?mode=ro", uri=True, timeout=1.0)
        cur = conn.cursor()
        cur.execute("SELECT ip_start, asn, as_org FROM asn_blocks WHERE ip_end >= ? ORDER BY ip_end ASC LIMIT 1", (ip_int,))
        r1 = cur.fetchone()
        if r1 and r1[0] <= ip_int:
            res["asn"] = int(r1[1])
            res["as_org"] = str(r1[2])

        cur.execute("SELECT ip_start, geoname_id, lat, lon FROM city_blocks WHERE ip_end >= ? ORDER BY ip_end ASC LIMIT 1", (ip_int,))
        r2 = cur.fetchone()
        if r2 and r2[0] <= ip_int:
            res["latitude"] = round(float(r2[2]), 4)
            res["longitude"] = round(float(r2[3]), 4)
            gid = int(r2[1])
            if gid > 0:
                cur.execute("SELECT country_code, country_name, region_name, city_name, timezone FROM locations WHERE geoname_id = ? LIMIT 1", (gid,))
                loc = cur.fetchone()
                if loc:
                    res["country_code"] = str(loc[0] or "")
                    res["country_name"] = str(loc[1] or "")
                    res["region_name"] = str(loc[2] or "")
                    res["city_name"] = str(loc[3] or "")
                    res["timezone"] = str(loc[4] or "")
        conn.close()
    except Exception:
        pass
    return res


def track_session(ip_str: str) -> dict:
    now_ts = int(time.time())
    with SESSION_LOCK:
        s = SESSIONS.get(ip_str)
        if s and (now_ts - s["last_ts"]) <= 1800:
            s["step_num"] += 1
            s["last_ts"] = now_ts
            return {
                "session_id": s["sid"],
                "step_num": s["step_num"],
                "session_dur_s": max(0, now_ts - s["start_ts"]),
            }
        sid = hashlib.sha256(f"{ip_str}|{now_ts}|{os.urandom(4).hex()}".encode()).hexdigest()[:16]
        SESSIONS[ip_str] = {"sid": sid, "start_ts": now_ts, "last_ts": now_ts, "step_num": 1}
        return {"session_id": sid, "step_num": 1, "session_dur_s": 0}


def build_pg_error_packet(username: str = "") -> bytes:
    """Constructs a PostgreSQL v3 wire-protocol ErrorResponse (28P01 invalid_password)."""
    safe_user = (username or _STEWARD_USER)[:64]
    fields = (
        b"SFATAL\x00"
        b"VFATAL\x00"
        b"C28P01\x00"
        + f"Mpassword authentication failed for user \"{safe_user}\"\x00".encode("utf-8")
        + b"Fauth.c\x00"
        b"L334\x00"
        b"Rauth_failed\x00\x00"
    )
    pkt_len = 4 + len(fields)
    return b"E" + struct.pack("!I", pkt_len) + fields


def parse_pg_startup_params(buf: bytes) -> dict:
    """Extracts key-value parameters (user, database, application_name) from a PostgreSQL StartupMessage."""
    params = {}
    if len(buf) < 8:
        return params
    if buf.startswith(PG_SSL_REQUEST_PACKET):
        buf = buf[8:]
    if len(buf) >= 8 and buf[4:8] == PG_PROTOCOL_V3:
        payload = buf[8:]
        parts = payload.split(b"\x00")
        i = 0
        while i + 1 < len(parts):
            k = parts[i].decode("utf-8", errors="ignore").strip()
            v = parts[i + 1].decode("utf-8", errors="ignore").strip()
            if not k:
                break
            params[k] = v
            i += 2
    return params


def build_electrum_jsonrpc_reply(raw_text: str, default_http_reply: bytes) -> bytes:
    """
    Protocol-aware response generator for Port 7777 (Electrum Multisig RPC).
    Handles both raw TCP JSON-RPC 2.0 frames (Nmap -sV / Electrum clients) and HTTP requests.
    """
    stripped = raw_text.strip()
    if stripped.startswith("{") and ("method" in stripped or "jsonrpc" in stripped or "id" in stripped):
        try:
            req_obj = json.loads(stripped.splitlines()[0])
            req_id = req_obj.get("id", 1)
            method = str(req_obj.get("method", "")).lower()
            if method in ("server.version", "blockchain.numblocks.subscribe"):
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": [_ELECTRUM_VER, "1.4"],
                }
            elif method == "server.banner":
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": _ELECTRUM_BANNER,
                }
            elif method == "server.ping":
                resp = {"jsonrpc": "2.0", "id": req_id, "result": None}
            else:
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32600,
                        "message": "multisig_2026_keys quorum signature or xprv authentication missing",
                    },
                }
            return (json.dumps(resp) + "\n").encode("utf-8")
        except Exception:
            pass
    return default_http_reply


def handle_port_trap(conn, addr, port, banner, reply):
    t0 = time.time()
    ip = addr[0]
    src_port = int(addr[1]) if len(addr) > 1 else 0
    transcript_chunks = []
    bytes_out_total = 0
    pg_extracted_user = ""

    try:
        conn.settimeout(4.0)
        if banner:
            conn.sendall(banner)
            bytes_out_total += len(banner)

        if port == 5432:
            for step in range(3):
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                transcript_chunks.append(chunk)

                if chunk == PG_SSL_REQUEST_PACKET or chunk.startswith(PG_SSL_REQUEST_PACKET):
                    conn.sendall(b"N")
                    bytes_out_total += 1
                    if len(chunk) > 8:
                        params = parse_pg_startup_params(chunk[8:])
                        pg_extracted_user = params.get("user", pg_extracted_user)
                        err_pkt = build_pg_error_packet(pg_extracted_user or _STEWARD_USER)
                        conn.sendall(err_pkt)
                        bytes_out_total += len(err_pkt)
                        break
                    continue

                if chunk.startswith(PG_CANCEL_REQUEST_PREFIX):
                    break

                params = parse_pg_startup_params(chunk)
                if params.get("user"):
                    pg_extracted_user = params["user"]
                err_pkt = build_pg_error_packet(pg_extracted_user or _STEWARD_USER)
                conn.sendall(err_pkt)
                bytes_out_total += len(err_pkt)
                conn.settimeout(1.0)

        elif port == 7777:
            for step in range(4):
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                transcript_chunks.append(chunk)
                chunk_text = chunk.decode("utf-8", errors="replace")
                out_pkt = build_electrum_jsonrpc_reply(chunk_text, reply)
                conn.sendall(out_pkt)
                bytes_out_total += len(out_pkt)
                if "connection: close" in chunk_text.lower():
                    break
                conn.settimeout(2.0)

        else:
            for step in range(3):
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                transcript_chunks.append(chunk)
                if reply:
                    conn.sendall(reply)
                    bytes_out_total += len(reply)
                chunk_low = chunk.decode("utf-8", errors="ignore").lower()
                if "connection: keep-alive" not in chunk_low:
                    break
                conn.settimeout(1.5)

    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass

    data = b"".join(transcript_chunks)
    dur_ms = int((time.time() - t0) * 1000)
    raw_str = data.decode("utf-8", errors="replace")
    clean_str = "".join(ch if (32 <= ord(ch) < 127 or ch in "\r\n\t") else "?" for ch in raw_str)[:2048]
    canary = any(k in raw_str for k in _STATIC_CANARY_LITERALS)

    cred_user = pg_extracted_user or (_STEWARD_USER if _STEWARD_USER in raw_str else "")
    cred_pw_sha12 = ""
    cred_pw_len = 0
    cred_pw_class = "none"
    http_method_override = f"TCP_{port}"
    req_uri = f"tcp://{ip}:{port}"
    req_path = f"/tcp/{port}"
    ua_str = ""

    for line in clean_str.splitlines():
        l_strip = line.strip()
        if l_strip.lower().startswith("user-agent:"):
            ua_str = l_strip.split(":", 1)[1].strip()[:512]
        elif l_strip.lower().startswith("authorization: basic "):
            b64_part = l_strip.split(None, 2)[2].strip()
            try:
                dec_auth = base64.b64decode(b64_part).decode("utf-8", errors="replace")
                if ":" in dec_auth:
                    u_part, p_part = dec_auth.split(":", 1)
                    cred_user = u_part[:64]
                    if p_part:
                        cred_pw_len = len(p_part)
                        cred_pw_sha12 = hashlib.sha256(p_part.encode("utf-8")).hexdigest()[:12]
                        cred_pw_class = "digits" if p_part.isdigit() else ("lower" if p_part.islower() and p_part.isalpha() else ("alpha" if p_part.isalpha() else ("alnum" if p_part.isalnum() else "mixed")))
                        if any(k in p_part or k in u_part for k in _STATIC_CANARY_LITERALS):
                            canary = True
            except Exception:
                pass

    first_line = clean_str.splitlines()[0].strip() if clean_str.splitlines() else ""
    if first_line.startswith(("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ")):
        parts = first_line.split()
        if len(parts) >= 2:
            req_uri = f"http://{ip}:{port}{parts[1][:1000]}"
            req_path = parts[1].split("?", 1)[0][:512]

    now_utc = dt.datetime.now(dt.timezone.utc)
    ts_str = now_utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{int(now_utc.microsecond / 1000):03d}Z"
    day_str = now_utc.strftime("%Y-%m-%d")

    geo = lookup_geo(ip)
    sess = track_session(ip)
    if port == 5432:
        obj = "db_exfiltration"
        phase = "exfiltration_lure"
        score = 95 if canary else 90
        status_code = 403
    elif port == 7777:
        obj = "crypto_wallet_theft"
        phase = "exfiltration_lure"
        score = 95 if canary else 92
        status_code = 401
    else:
        raw_low = clean_str.lower()
        if any(k in raw_low for k in ("mcp", "claude", "gemini", "openai", "llm", "agent", "cursor", "v1/chat", "v1/models")):
            obj = "ai_agent_credential_theft"
            phase = "exfiltration_lure"
            score = 95 if canary else 88
        elif cred_user or cred_pw_sha12:
            obj = "account_takeover"
            phase = "credential_access"
            score = 95 if canary else 86
        elif any(k in raw_low for k in (".git", "gitea", "repos", "gogs")):
            obj = "source_code_theft"
            phase = "exfiltration_lure"
            score = 84
        elif any(k in raw_low for k in (".env", "datasources", "grafana", "api/")) or req_path != f"/tcp/{port}":
            obj = "api_recon"
            phase = "reconnaissance"
            score = 78
        else:
            obj = "api_recon"
            phase = "reconnaissance"
            score = 72
        status_code = 401

    fp = hashlib.sha256(f"tcp_{port}|{ua_str}|{clean_str[:64]}".encode()).hexdigest()[:16]
    net_fp = NET_FP_SNIFFER.lookup(ip, src_port) if NET_FP_SNIFFER is not None else {"ja4": "", "ja4t": "", "tcp_os": ""}
    ab_hash = hashlib.sha256(f"agora_ab_v44|{ip}".encode()).digest()
    ab_label = f"api:{'B' if (ab_hash[0] & 1) else 'A'},vfs:{'B' if (ab_hash[1] & 1) else 'A'}"

    entry = {
        "schema_ver": 5,
        "ts": ts_str,
        "req_id": os.urandom(8).hex(),
        "scheme": "tcp",
        "src_ip": ip,
        "src_port": src_port,
        "dst_port": int(port),
        "asn": geo["asn"],
        "as_org": geo["as_org"],
        "country_code": geo["country_code"],
        "country_name": geo["country_name"],
        "region_name": geo["region_name"],
        "city_name": geo["city_name"],
        "latitude": geo["latitude"],
        "longitude": geo["longitude"],
        "timezone": geo["timezone"],
        "session_id": sess["session_id"],
        "step_num": sess["step_num"],
        "session_dur_s": sess["session_dur_s"],
        "actor_fp": fp,
        "method": http_method_override,
        "uri": req_uri,
        "path": req_path,
        "query_len": len(req_uri.split("?", 1)[1]) if "?" in req_uri else 0,
        "host": f"0.0.0.0:{port}",
        "http_version": "TCP",
        "user_agent": ua_str,
        "headers_raw": clean_str[:4096] if "\r\n" in clean_str else "",
        "header_count": clean_str.count("\r\n"),
        "content_type": "application/octet-stream",
        "content_length": len(data),
        "body_len": len(data),
        "body_sha256": hashlib.sha256(data).hexdigest() if data else "",
        "post_body": clean_str,
        "post_truncated": len(data) > 2048,
        "status": status_code,
        "bytes_out": bytes_out_total,
        "dur_ms": dur_ms,
        "route_class": f"port_trap_{port}",
        "trap_hit": True,
        "shell_probe": False,
        "gated": False,
        "canary_hit": canary,
        "severity": "critical" if canary else "high",
        "kill_chain_phase": phase,
        "primary_objective": obj,
        "threat_score": score,
        "cve_tags": "",
        "php2shell_stage": "none",
        "cve_109618": False,
        "cve_109619": False,
        "upload_progress": False,
        "poc_boundary": False,
        "oom_size": False,
        "deep_array_spray": False,
        "worker_state": "clean",
        "worker_pid": os.getpid(),
        "primed_by": "none",
        "secs_since_stage1": -1,
        "phpsessid": "",
        "cmd_text": "",
        "malware_urls": "",
        "upload_count": 0,
        "upload_sha256": "",
        "cred_user": cred_user,
        "cred_pw_sha12": cred_pw_sha12,
        "cred_pw_len": cred_pw_len,
        "cred_pw_class": cred_pw_class,
        "ja4h": "",
        "inter_req_ms": -1,
        "actor_class": "unobserved",
        "shibboleth_stage": "none",
        "shell_behaviors": "",
        "captured_ssh_keys": "",
        "ja4": "",
        "ja4t": net_fp.get("ja4t", ""),
        "tcp_os": net_fp.get("tcp_os", ""),
        "ab_cohort": ab_label,
        "agent_signals": "",
        "canary_token_id": "",
        "api_target_model": "",
        "valid": True,
        "invalid_fields": ""
    }

    daily_file = os.path.join(LOG_DIR, f"events-{day_str}.jsonl")
    append_json_locked(daily_file, entry)

    if canary:
        append_alert_bounded({
            "timestamp": ts_str,
            "priority": 1,
            "reason": f"Canary credential used on port {port}",
            "ip": ip,
            "uri": entry["uri"],
            "cve_tags": [],
            "cmd_text": "",
            "canary_hit": True,
            "malware_urls": []
        })


def start_listener(port, banner, reply):
    while True:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port))
            s.listen(128)
            while True:
                try:
                    conn, addr = s.accept()
                    threading.Thread(target=handle_port_trap, args=(conn, addr, port, banner, reply), daemon=True).start()
                except Exception:
                    time.sleep(0.05)
        except Exception:
            time.sleep(2.0)


def load_pending_harvest_queue():
    """Pre-loads historical queued URLs from pending_harvest_queue.jsonl for deduplication cooldowns."""
    if not os.path.exists(PENDING_HARVEST_QUEUE):
        return
    try:
        with open(PENDING_HARVEST_QUEUE, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    u = rec.get("url")
                    if u:
                        with QUEUE_LOCK:
                            URL_QUEUE_STATE[u] = int(time.time())
                except Exception:
                    pass
    except Exception:
        pass


def enqueue_url_for_sandbox(url: str, src_ip: str, req_id: str = "", source: str = "sensor_passive_queue", parent_sha256: str = "") -> bool:
    """
    Appends a discovered payload URL to /opt/honeypot/logs/pending_harvest_queue.jsonl
    with cooldown deduplication. Performs zero outbound network/DNS calls.
    """
    url = (url or "").strip().rstrip(".,;:)']\"\\>")
    if not url or any(b in url.lower() for b in DENYLIST_URL_SUBSTRINGS):
        return False
    if not url.lower().startswith(("http://", "https://")):
        return False

    now_ts = int(time.time())
    with QUEUE_LOCK:
        last_ts = URL_QUEUE_STATE.get(url, 0)
        if (now_ts - last_ts) < QUEUE_COOLDOWN_S:
            return False
        URL_QUEUE_STATE[url] = now_ts

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = {
        "ts": now_iso,
        "url": url,
        "src_ip": src_ip,
        "req_id": req_id,
        "source": source,
    }
    if parent_sha256:
        record["parent_sha256"] = parent_sha256
    append_json_locked(PENDING_HARVEST_QUEUE, record)
    return True


def dispatch_offline_harvester_v4(harvester, body: bytes, source_url: str, src_ip: str, req_id: str = ""):
    """
    Invokes Harvester v4 in strict offline mode (allow_network=False) to unpack archives
    and normalize ASTs locally, queueing any discovered child stager URLs for the isolated sandbox.
    """
    if harvester is None or not body:
        return
    try:
        res = harvester.process_payload_bytes(
            data=body,
            source_type="sensor_offline_upload_triage",
            source_url=source_url,
            parent_sha256="",
            depth=1,
            src_ip=src_ip,
        )
        parent_sha = res.get("sha256", "")
        for child_url in (res.get("child_urls") or []):
            enqueue_url_for_sandbox(
                url=child_url,
                src_ip=src_ip,
                req_id=req_id,
                source="upload_extracted_child_url",
                parent_sha256=parent_sha,
            )
    except Exception:
        pass


def _current_utc_day_str() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")


def _daily_events_path(day_str: str, log_dir: str = None) -> str:
    return os.path.join(log_dir or LOG_DIR, f"events-{day_str}.jsonl")


def _extract_candidate_quarantine_hashes(ev: dict) -> list:
    """
    Collects deduplicated, valid 64-hex SHA-256 hashes from ev.get("upload_sha256", "")
    (splitting on ',') and ev.get("body_sha256", "").
    """
    candidates = []
    seen = set()

    raw_upload = ev.get("upload_sha256", "")
    if isinstance(raw_upload, str) and raw_upload.strip():
        for part in raw_upload.split(","):
            tok = part.strip().lower()
            if tok and HEX64_RE.match(tok) and tok not in seen:
                seen.add(tok)
                candidates.append(tok)
    elif isinstance(raw_upload, list):
        for part in raw_upload:
            tok = str(part or "").strip().lower()
            if tok and HEX64_RE.match(tok) and tok not in seen:
                seen.add(tok)
                candidates.append(tok)

    raw_body = ev.get("body_sha256", "")
    if isinstance(raw_body, str) and raw_body.strip():
        tok = raw_body.strip().lower()
        if HEX64_RE.match(tok) and tok not in seen:
            seen.add(tok)
            candidates.append(tok)

    return candidates


def _process_harvest_event_line(
    line: str,
    harvester_v4,
    dissected_hashes: set,
    dissected_order: deque,
    quarantine_dir: str = None,
    alert_file: str = None,
    dispatch_async: bool = True,
) -> bool:
    """
    Parses a single JSONL event line from events-YYYY-MM-DD.jsonl, elevates P1 alerts,
    dissects quarantined .sample / .multipart.sample / .agent_json.sample artifacts up to 16 MB
    (deduplicated in a bounded set of max 4,096 hashes), and enqueues discovered URLs.
    """
    if not line or not line.strip():
        return False
    try:
        ev = json.loads(line)
    except Exception:
        return False
    if not isinstance(ev, dict):
        return False

    q_dir = quarantine_dir or QUARANTINE_DIR
    a_file = alert_file or ALERT_FILE

    raw_urls = ev.get("malware_urls", [])
    urls_list = raw_urls.split() if isinstance(raw_urls, str) else (raw_urls or [])
    raw_cves = ev.get("cve_tags", [])
    cves_list = [x for x in raw_cves.split(",") if x] if isinstance(raw_cves, str) else (raw_cves or [])

    if ev.get("shell_probe") or ev.get("canary_hit") or cves_list:
        append_alert_bounded(
            {
                "timestamp": ev.get("timestamp") or ev.get("ts"),
                "priority": 1,
                "ip": ev.get("ip") or ev.get("src_ip"),
                "uri": ev.get("uri"),
                "cve_tags": cves_list,
                "cmd_text": ev.get("cmd_text", ""),
                "canary_hit": ev.get("canary_hit", False),
                "malware_urls": urls_list,
            },
            alert_path=a_file,
        )

    src_ip_str = ev.get("src_ip") or ev.get("ip") or ""
    req_id_str = ev.get("req_id", "")

    # Offline archive/AST dissection on multipart, uploaded files, or agent JSON quarantined by PHP
    if harvester_v4 is not None:
        for cand_sha in _extract_candidate_quarantine_hashes(ev):
            if cand_sha in dissected_hashes:
                continue
            matched_file = False
            for suffix in QUARANTINE_SAMPLE_SUFFIXES:
                up_path = os.path.join(q_dir, f"{cand_sha}.{suffix}")
                if os.path.isfile(up_path):
                    matched_file = True
                    try:
                        with open(up_path, "rb") as uf:
                            up_bytes = uf.read(MAX_OFFLINE_UNPACK_BYTES)
                        if dispatch_async:
                            threading.Thread(
                                target=dispatch_offline_harvester_v4,
                                args=(harvester_v4, up_bytes, ev.get("uri", ""), src_ip_str, req_id_str),
                                daemon=True,
                            ).start()
                        else:
                            dispatch_offline_harvester_v4(harvester_v4, up_bytes, ev.get("uri", ""), src_ip_str, req_id_str)
                    except Exception:
                        pass
                    break
            if matched_file:
                if len(dissected_hashes) >= MAX_DISSECTED_HASH_CACHE and dissected_order:
                    oldest = dissected_order.popleft()
                    dissected_hashes.discard(oldest)
                dissected_hashes.add(cand_sha)
                dissected_order.append(cand_sha)

    # Passively enqueue all discovered external payload URLs for off-site sandbox harvesting
    for url in urls_list:
        enqueue_url_for_sandbox(
            url=url,
            src_ip=src_ip_str,
            req_id=req_id_str,
            source="sensor_passive_queue",
        )
    return True


def _open_daily_tail_file(path: str, seek_end: bool = True):
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    if not os.path.exists(path):
        open(path, "a", encoding="utf-8").close()
    try:
        os.chmod(path, 0o666)
    except Exception:
        pass
    f = open(path, "r", encoding="utf-8", errors="replace")
    if seek_end:
        f.seek(0, os.SEEK_END)
    else:
        f.seek(0, os.SEEK_SET)
    try:
        ino = os.stat(path).st_ino
    except Exception:
        ino = -1
    return f, ino


def tail_and_harvest():
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    load_pending_harvest_queue()

    harvester_v4 = None
    if PayloadHarvesterV4 is not None:
        try:
            harvester_v4 = PayloadHarvesterV4(
                quarantine_dir=QUARANTINE_DIR,
                manifest_path=QUARANTINE_V4_MANIFEST,
                max_depth=3,
                http_timeout=3.5,
                allow_network=False,  # Strictly offline on the sensor host; zero outbound connections
            )
        except Exception:
            harvester_v4 = None

    dissected_hashes = set()
    dissected_order = deque()

    active_date = _current_utc_day_str()
    active_path = _daily_events_path(active_date)
    f, cur_ino = _open_daily_tail_file(active_path, seek_end=True)

    try:
        while True:
            line = f.readline()
            if line:
                _process_harvest_event_line(
                    line=line,
                    harvester_v4=harvester_v4,
                    dissected_hashes=dissected_hashes,
                    dissected_order=dissected_order,
                )
                continue

            current_utc_date = _current_utc_day_str()
            if current_utc_date != active_date:
                # Drain any remaining unread lines from yesterday's file handle before switching
                while True:
                    rem_line = f.readline()
                    if not rem_line:
                        break
                    _process_harvest_event_line(
                        line=rem_line,
                        harvester_v4=harvester_v4,
                        dissected_hashes=dissected_hashes,
                        dissected_order=dissected_order,
                    )
                try:
                    f.close()
                except Exception:
                    pass
                active_date = current_utc_date
                active_path = _daily_events_path(active_date)
                f, cur_ino = _open_daily_tail_file(active_path, seek_end=False)
                continue

            # Check for inode replacement on the active daily log file
            try:
                if os.path.exists(active_path):
                    stat_ino = os.stat(active_path).st_ino
                    if cur_ino != -1 and stat_ino != cur_ino:
                        while True:
                            rem_line = f.readline()
                            if not rem_line:
                                break
                            _process_harvest_event_line(
                                line=rem_line,
                                harvester_v4=harvester_v4,
                                dissected_hashes=dissected_hashes,
                                dissected_order=dissected_order,
                            )
                        try:
                            f.close()
                        except Exception:
                            pass
                        f, cur_ino = _open_daily_tail_file(active_path, seek_end=False)
                        continue
            except Exception:
                pass

            time.sleep(1.0)
    finally:
        try:
            f.close()
        except Exception:
            pass


if __name__ == "__main__":
    if PassiveNetFpSniffer is not None:
        try:
            NET_FP_SNIFFER = PassiveNetFpSniffer(map_path=os.path.join(LOG_DIR, "net_fp_live.json"))
            NET_FP_SNIFFER.start()
        except Exception:
            NET_FP_SNIFFER = None

    # Port 5432: Default PostgreSQL 16.4 error packet fallback
    pg_reply = build_pg_error_packet(_STEWARD_USER)

    # Port 7777: Electrum Multisig RPC error (Ubuntu 24.04 canonical Python/3.12.3 + Electrum/4.5.5)
    elec_body = b"{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"multisig_2026_keys quorum signature missing\"}}\n"
    elec_reply = (
        b"HTTP/1.1 401 Unauthorized\r\n"
        b"Server: Electrum-JSONRPC/4.5.5 (Python/3.12.3)\r\n"
        b"WWW-Authenticate: Basic realm=\"Electrum-Multisig-RPC-2026\"\r\n"
        b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(elec_body)}\r\n".encode("utf-8")
        + b"Connection: keep-alive\r\n\r\n"
        + elec_body
    )

    # Port 3000 (legacy Gitea/Grafana) intentionally disabled for v4.4 canonical minimalist stack
    threading.Thread(target=start_listener, args=(5432, b"", pg_reply), daemon=True).start()
    threading.Thread(target=start_listener, args=(7777, b"", elec_reply), daemon=True).start()
    tail_and_harvest()
