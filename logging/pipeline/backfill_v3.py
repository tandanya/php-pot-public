#!/usr/bin/env python3
"""
Backfills all historical logs (Oct 23, Oct 24, Oct 25) from honeypot.jsonl and events-*.jsonl*
into unified 70-field Schema v3 records with GeoLite2 ASN/City/Lat-Lon, chronological session_id/step_num/session_dur_s,
cross-IP actor_fp, and MITRE-aligned kill_chain_phase, primary_objective, and threat_score.
"""
import datetime as dt
import glob
import gzip
import hashlib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import struct
import urllib.parse

_ENV_STACK_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "env-stack")
if os.path.isdir(_ENV_STACK_DIR) and _ENV_STACK_DIR not in sys.path:
    sys.path.insert(0, _ENV_STACK_DIR)
try:
    from stack_loader import load_stack_config
    _DEFAULT_HOST = str(load_stack_config().get("domain", "compute-archive.example.org"))
except Exception:
    _DEFAULT_HOST = "compute-archive.example.org"
LOG_DIR = "/opt/honeypot/logs"
GEOIP_DB = "/opt/honeypot/geoip/geolite2.db"
GEO_CACHE = {}


def lookup_geo(ip_str: str) -> dict:
    if ip_str in GEO_CACHE:
        return GEO_CACHE[ip_str]
    res = {
        "asn": 0, "as_org": "", "country_code": "", "country_name": "",
        "region_name": "", "city_name": "", "latitude": 0.0, "longitude": 0.0, "timezone": ""
    }
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.version == 4:
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
                res["as_org"] = "LOCAL_INTERNAL"
                res["country_code"] = "LO"
                res["country_name"] = "Local Network"
            elif os.path.exists(GEOIP_DB):
                ip_int = struct.unpack("!I", socket.inet_aton(ip_str))[0]
                conn = lookup_geo.conn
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
    except Exception:
        pass
    GEO_CACHE[ip_str] = res
    return res


def infer_route_class(uri: str, status: int, existing_rc: str) -> str:
    VALID_RC = {
        'http_notice','home','forum_page','login_wall','login','register','donate','robots','sitemap',
        'lure_env','lure_git','lure_trap','api_trap','image_trap','shell_emulator','shell_emulator_v3',
        'upload_sim','oom_sim','port_trap_5432','port_trap_7777','not_found','other'
    }
    if existing_rc in VALID_RC:
        return existing_rc
    if status == 426:
        return "http_notice"
    path = urllib.parse.urlsplit(uri).path or "/"
    if path in ("/", "/index.php"):
        return "home"
    if path.startswith("/login"):
        return "login"
    if path.startswith("/register"):
        return "register"
    if path.startswith("/donate"):
        return "donate"
    if path == "/robots.txt":
        return "robots"
    if path == "/sitemap.xml":
        return "sitemap"
    if ".env" in path or "aws" in path:
        return "lure_env"
    if "/.git" in path:
        return "lure_git"
    if path.startswith("/api/"):
        return "api_trap"
    if any(k in path for k in ("/backups", "/wallet_info", ".sql", ".csv", "id_rsa")):
        return "lure_trap"
    if any(k in path for k in ("/t/", "/c/", "/u/", "/archives", "/members")):
        return "login_wall" if status in (401, 403) else "forum_page"
    if status == 404:
        return "not_found"
    return "other"


def classify_intent(r: dict) -> tuple:
    uri = r["uri"]
    cmd = r["cmd_text"]
    body = r["post_body"]
    rc = r["route_class"]
    ua = r["user_agent"]
    combined = f"{uri} {cmd} {body}"

    if r["malware_urls"] or re.search(r"(wget\s+http|curl\s+http|chmod\s+777|Mozi\.|akbarniga|busybox|/GponForm)", combined, re.I):
        return "command_and_control", "botnet_recruitment", 95

    if rc in ("port_trap_7777", "donate") or re.search(r"(wallet|electrum|multisig|mnemonic|xprv|seed\.txt|id_rsa)", combined, re.I):
        score = 92 if (r["canary_hit"] or rc == "port_trap_7777") else 78
        return "exfiltration_lure", "crypto_wallet_theft", score

    if rc == "port_trap_5432" or re.search(r"(\.sql|pg_dump|mysqldump|backups/|users\.csv|database\.sql)", combined, re.I):
        score = 90 if (r["canary_hit"] or rc == "port_trap_5432") else 75
        return "exfiltration_lure", "db_exfiltration", score

    if r["php2shell_stage"] == "stage2" or r["shell_probe"] or cmd or r["cve_tags"]:
        score = 90 if (r["php2shell_stage"] == "stage2" or cmd) else 82
        return "exploitation", "rce_shell", score

    if (r["php2shell_stage"] == "stage1" or r["upload_progress"] or r["poc_boundary"] or r["oom_size"] or r["deep_array_spray"]
            or re.search(r"(phpunit|eval-stdin|cmd_realtime|allow_url_include|actuator/|thinkphp)", uri, re.I)):
        if "internet-census" in combined.lower() or "internet_census" in uri.lower():
            return "weaponization_probe", "mass_scan", 35
        return "weaponization_probe", "rce_shell", 72

    if r["cred_user"] or r["cred_pw_sha12"] or (rc == "login" and r["method"] == "POST"):
        score = 95 if r["canary_hit"] else 68
        return "credential_access", "account_takeover", score

    if rc in ("login", "register", "login_wall"):
        return "reconnaissance", "account_takeover", 30

    if rc == "lure_env" or re.search(r"(\.env|aws/credentials|aws\.env|config\.php|debug\.log|phpinfo)", uri, re.I):
        return "exfiltration_lure", "secret_harvest", 65

    if rc == "lure_git" or "/.git" in uri:
        return "exfiltration_lure", "source_code_theft", 62

    if rc in ("api_trap", "lure_trap") or uri.startswith("/api/"):
        return "reconnaissance", "api_recon", 55

    if re.search(r"(Googlebot|bingbot|DuckDuckBot|YandexBot|Applebot|CensysInspect|Expanse|iiSec)", ua, re.I) and rc in ("home", "robots", "sitemap", "http_notice", "forum_page"):
        return "benign_noise", "benign_crawler", 5

    score = 25 if rc == "not_found" else (15 if rc == "http_notice" else 10)
    return "reconnaissance", "mass_scan", score


def normalize_timestamp(ts_raw: str):
    if not ts_raw:
        return None, None
    ts_raw = ts_raw.strip()
    try:
        dt_obj = dt.datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        ms = int(dt_obj.microsecond / 1000)
        norm_str = dt_obj.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms:03d}Z"
        return norm_str, int(dt_obj.timestamp())
    except Exception:
        return None, None


def main():
    lookup_geo.conn = sqlite3.connect(f"file:{GEOIP_DB}?mode=ro", uri=True)

    raw_events = []
    source_files = sorted(glob.glob(os.path.join(LOG_DIR, "events-*.jsonl*"))) + [os.path.join(LOG_DIR, "honeypot.jsonl")]

    seen_keys = set()
    # Read events-*.jsonl* first (richer v2 fields), then honeypot.jsonl (which also has Oct 23 events)
    for path in source_files:
        if not os.path.exists(path):
            continue
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                ts_raw = ev.get("ts") or ev.get("timestamp")
                norm_ts, unix_ts = normalize_timestamp(ts_raw)
                if not norm_ts:
                    continue
                ip = str(ev.get("src_ip") or ev.get("ip") or "0.0.0.0")
                uri = str(ev.get("uri") or "/")
                method = str(ev.get("method") or "GET").upper()
                status = int(ev.get("status") or 200)
                # Deduplicate to 1-second resolution on (ip, method, uri, status)
                dedup_key = (norm_ts[:19], ip, method, uri, status)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)
                raw_events.append((unix_ts, norm_ts, ev))

    raw_events.sort(key=lambda x: (x[0], x[1]))
    print(f"Loaded {len(raw_events)} unique chronological events across Oct 23-25.")

    sessions_state = {}
    by_day = {}
    all_v3 = []

    VALID_METHODS = {'GET','POST','HEAD','PUT','DELETE','OPTIONS','PATCH','CONNECT','TRACE','TCP_5432','TCP_7777','OTHER'}

    for unix_ts, norm_ts, ev in raw_events:
        ip = str(ev.get("src_ip") or ev.get("ip") or "0.0.0.0")
        uri = str(ev.get("uri") or "/")[:2048]
        path = (urllib.parse.urlsplit(uri).path or "/")[:1024]
        method = str(ev.get("method") or "GET").upper()
        if method not in VALID_METHODS:
            method = "OTHER"
        status = int(ev.get("status") or 200)
        if status < 100 or status > 599:
            status = 200

        scheme = str(ev.get("scheme") or ("tcp" if method.startswith("TCP_") else ("http" if status == 426 else "https")))
        if scheme not in ("http", "https", "tcp"):
            scheme = "https"

        dst_port = int(ev.get("dst_port") or (443 if scheme == "https" else 80))
        src_port = int(ev.get("src_port") or 0)

        geo = lookup_geo(ip)

        # Rolling 30-min session tracking
        s = sessions_state.get(ip)
        if s and (unix_ts - s["last_ts"]) <= 1800:
            s["step_num"] += 1
            s["last_ts"] = unix_ts
            sid = s["sid"]
            step_num = s["step_num"]
            dur_s = max(0, unix_ts - s["start_ts"])
        else:
            sid = hashlib.sha256(f"{ip}|{unix_ts}".encode()).hexdigest()[:16]
            sessions_state[ip] = {"sid": sid, "start_ts": unix_ts, "last_ts": unix_ts, "step_num": 1}
            step_num = 1
            dur_s = 0

        ua = str(ev.get("user_agent") or ev.get("ua") or "")[:512]
        headers_raw = str(ev.get("headers_raw") or "")[:4096]
        post_body = str(ev.get("post_body") or ev.get("raw_body") or "")[:2048]

        raw_urls = ev.get("malware_urls") or ""
        if isinstance(raw_urls, list):
            raw_urls = " ".join(str(x) for x in raw_urls)
        malware_urls = str(raw_urls)[:1024]

        raw_cves = ev.get("cve_tags") or ""
        if isinstance(raw_cves, list):
            raw_cves = ",".join(str(x) for x in raw_cves)
        cve_tags = str(raw_cves)[:256]

        rc = infer_route_class(uri, status, str(ev.get("route_class") or ""))

        # Compute actor_fp
        h_keys = []
        for hline in headers_raw.splitlines():
            if ":" in hline:
                hk = hline.split(":", 1)[0].strip().lower()
                if hk not in ("host", "cookie", "content-length", "x-forwarded-for", "connection"):
                    h_keys.append(hk)
        h_sig = ",".join(h_keys)
        http_ver = str(ev.get("http_version") or "HTTP/1.1")[:16]
        poc_boundary = bool(ev.get("poc_boundary") or False)
        upload_progress = bool(ev.get("upload_progress") or False)

        if malware_urls:
            fp_sig = f"dropper|{malware_urls}|{ua.lower().strip()}"
        elif poc_boundary or upload_progress:
            fp_sig = f"upload_probe|{ua.lower().strip()}|{h_sig}|{post_body[:64]}"
        else:
            fp_sig = f"http|{ua.lower().strip()}|{h_sig}|{http_ver}"
        actor_fp = hashlib.sha256(fp_sig.encode()).hexdigest()[:16]

        req_id = str(ev.get("req_id") or "")
        if not re.match(r"^[0-9a-f]{16}$", req_id):
            req_id = hashlib.sha256(f"{norm_ts}|{ip}|{uri}|{method}".encode()).hexdigest()[:16]

        cmd_text = str(ev.get("cmd_text") or "")[:1024]
        shell_probe = bool(ev.get("shell_probe") or bool(cmd_text))
        trap_hit = bool(ev.get("trap_hit") or rc.startswith("lure_") or rc.startswith("port_trap") or rc in ("api_trap", "image_trap"))
        canary_hit = bool(ev.get("canary_hit") or False)
        php2shell_stage = str(ev.get("php2shell_stage") or "none")
        if php2shell_stage not in ("none", "stage1", "stage2"):
            php2shell_stage = "none"

        cred_user = str(ev.get("cred_user") or "")[:64]
        cred_pw_sha12 = str(ev.get("cred_pw_sha12") or "")[:12]
        if not re.match(r"^[0-9a-f]{0,12}$", cred_pw_sha12):
            cred_pw_sha12 = ""
        cred_pw_len = int(ev.get("cred_pw_len") or 0)
        cred_pw_class = str(ev.get("cred_pw_class") or "none")
        if cred_pw_class not in ('none','empty','digits','lower','alpha','alnum','mixed'):
            cred_pw_class = "none"

        # If legacy Oct 23 login post had user=...&pass=... in raw_body, extract cred_user
        if rc == "login" and method == "POST" and not cred_user and "user=" in post_body:
            qs = urllib.parse.parse_qs(post_body)
            if "user" in qs and qs["user"]:
                cred_user = qs["user"][0][:64]
            if "pass" in qs and qs["pass"]:
                pw_val = qs["pass"][0]
                cred_pw_sha12 = hashlib.sha256(pw_val.encode()).hexdigest()[:12]
                cred_pw_len = len(pw_val)
                cred_pw_class = "mixed"

        upload_sha = ev.get("upload_sha256") or ""
        if isinstance(upload_sha, list):
            upload_sha = ",".join(str(x) for x in upload_sha)

        body_sha = str(ev.get("body_sha256") or (hashlib.sha256(post_body.encode()).hexdigest() if post_body else ""))
        if not re.match(r"^[0-9a-f]{0,64}$", body_sha):
            body_sha = ""

        v3 = {
            "schema_ver": 3,
            "ts": norm_ts,
            "req_id": req_id,
            "scheme": scheme,
            "src_ip": ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "asn": geo["asn"],
            "as_org": geo["as_org"],
            "country_code": geo["country_code"],
            "country_name": geo["country_name"],
            "region_name": geo["region_name"],
            "city_name": geo["city_name"],
            "latitude": geo["latitude"],
            "longitude": geo["longitude"],
            "timezone": geo["timezone"],
            "session_id": sid,
            "step_num": step_num,
            "session_dur_s": dur_s,
            "actor_fp": actor_fp,
            "method": method,
            "uri": uri,
            "path": path,
            "query_len": int(ev.get("query_len") or len(urllib.parse.urlsplit(uri).query)),
            "host": str(ev.get("host") or _DEFAULT_HOST)[:255],
            "http_version": http_ver,
            "user_agent": ua,
            "headers_raw": headers_raw,
            "header_count": int(ev.get("header_count") or len(h_keys)),
            "content_type": str(ev.get("content_type") or "")[:128],
            "content_length": int(ev.get("content_length") or len(post_body)),
            "body_len": int(ev.get("body_len") or len(post_body)),
            "body_sha256": body_sha,
            "post_body": post_body,
            "post_truncated": bool(ev.get("post_truncated") or (len(post_body) >= 2048)),
            "status": status,
            "bytes_out": int(ev.get("bytes_out") or 0),
            "dur_ms": int(ev.get("dur_ms") or 1),
            "route_class": rc,
            "trap_hit": trap_hit,
            "shell_probe": shell_probe,
            "gated": bool(ev.get("gated") or False),
            "canary_hit": canary_hit,
            "severity": "info",
            "kill_chain_phase": "reconnaissance",
            "primary_objective": "mass_scan",
            "threat_score": 10,
            "cve_tags": cve_tags,
            "php2shell_stage": php2shell_stage,
            "cve_109618": bool(ev.get("cve_109618") or False),
            "cve_109619": bool(ev.get("cve_109619") or False),
            "upload_progress": upload_progress,
            "poc_boundary": poc_boundary,
            "oom_size": bool(ev.get("oom_size") or False),
            "deep_array_spray": bool(ev.get("deep_array_spray") or False),
            "worker_state": str(ev.get("worker_state") or "clean") if str(ev.get("worker_state") or "clean") in ('clean','stage1_oom_primed','primed_uaf') else "clean",
            "worker_pid": int(ev.get("worker_pid") or 1),
            "primed_by": str(ev.get("primed_by") or "none") if str(ev.get("primed_by") or "none") in ('none','session','ip') else "none",
            "secs_since_stage1": int(ev.get("secs_since_stage1") if ev.get("secs_since_stage1") is not None else -1),
            "phpsessid": str(ev.get("phpsessid") or "")[:64],
            "cmd_text": cmd_text,
            "malware_urls": malware_urls,
            "upload_count": int(ev.get("upload_count") or 0),
            "upload_sha256": str(upload_sha)[:512],
            "cred_user": cred_user,
            "cred_pw_sha12": cred_pw_sha12,
            "cred_pw_len": cred_pw_len,
            "cred_pw_class": cred_pw_class,
            "valid": True,
            "invalid_fields": ""
        }

        phase, obj, score = classify_intent(v3)
        v3["kill_chain_phase"] = phase
        v3["primary_objective"] = obj
        v3["threat_score"] = score

        if v3["php2shell_stage"] == "stage2" and v3["cmd_text"]:
            v3["severity"] = "critical"
        elif v3["canary_hit"] or v3["malware_urls"]:
            v3["severity"] = "critical"
        elif v3["php2shell_stage"] != "none" or v3["upload_count"] > 0:
            v3["severity"] = "high"
        elif v3["cve_tags"] or v3["shell_probe"]:
            v3["severity"] = "medium"
        elif v3["trap_hit"] or v3["cred_pw_sha12"]:
            v3["severity"] = "low"
        else:
            v3["severity"] = "info"

        day_str = norm_ts[:10]
        by_day.setdefault(day_str, []).append(v3)
        all_v3.append(v3)

    lookup_geo.conn.close()

    today_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    for day_str, day_rows in sorted(by_day.items()):
        raw_path = os.path.join(LOG_DIR, f"events-{day_str}.jsonl")
        with open(raw_path, "w", encoding="utf-8") as f:
            for r in day_rows:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        os.chmod(raw_path, 0o666)
        print(f"Wrote {len(day_rows)} Schema v3 events to {raw_path}")

    # Also rewrite honeypot.jsonl in Schema v3
    hp_path = os.path.join(LOG_DIR, "honeypot.jsonl")
    with open(hp_path, "w", encoding="utf-8") as f:
        for r in all_v3:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    os.chmod(hp_path, 0o666)
    print(f"Updated {hp_path} with {len(all_v3)} total Schema v3 events.")


if __name__ == "__main__":
    main()
