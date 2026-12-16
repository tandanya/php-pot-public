#!/usr/bin/env python3
"""
Validate events-*.jsonl against Schema v3 (70 fields), write zstd Parquet with dictionary encoding,
update the companion actors_sessions.parquet & analytics.db rollup stores, gzip raw logs, and enforce retention.
"""
import datetime as dt
import glob
import gzip
import json
import os
import re
import shutil
import sqlite3
import sys
import urllib.parse
from collections import Counter
import pyarrow as pa
import pyarrow.parquet as pq

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(BASE_DIR))
_ENV_STACK_DIR = os.path.join(REPO_ROOT, "env-stack")
if os.path.isdir(_ENV_STACK_DIR) and _ENV_STACK_DIR not in sys.path:
    sys.path.insert(0, _ENV_STACK_DIR)
try:
    from stack_loader import load_stack_config
    _DOMAIN_SHORT = str(load_stack_config().get("domain_short", "compute-archive"))
except Exception:
    _DOMAIN_SHORT = "compute-archive"
SCHEMA_PATH = os.path.join(BASE_DIR, "schema.json")
with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
    FIELDS = json.load(f)

ISO_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$")
RAW_KEEP_DAYS = 7


def reclassify_event(r: dict) -> dict:
    """Clean cmd_text and malware_urls, enrich cve_tags, and apply the v3.2 14-objective classifier."""
    import base64
    uri_raw = str(r.get("uri") or "/")
    uri = urllib.parse.unquote(uri_raw)
    body_raw = str(r.get("post_body") or "")
    body = urllib.parse.unquote(body_raw)
    rc = str(r.get("route_class") or "other")
    ua = str(r.get("user_agent") or "")
    method = str(r.get("method") or "GET")
    up_cnt = int(r.get("upload_count") or 0)

    all_input = f"{uri} {body}"
    for b64_str in re.findall(r"(?:base64_decode\s*\(\s*['\"]|resource=|base64,)([A-Za-z0-9+/=]{12,})", all_input, re.I):
        try:
            dec = base64.b64decode(b64_str).decode("utf-8", errors="replace")
            all_input += f" [DECODED_B64: {dec}]"
        except Exception:
            pass

    # 1. Clean and sanitize malware_urls
    raw_url_candidates = re.findall(r"https?://[^\s\"'<>\\;|)`]+", f"{all_input} {r.get('malware_urls') or ''}", re.I)
    clean_urls = []
    for u in raw_url_candidates:
        u_clean = re.sub(r"(\$\{IFS\}|\$[a-zA-Z_]+|\|\||&&|\+-[a-zA-Z]|\+[0-9/]|[;|)&]+).*$", "", u)
        u_clean = u_clean.rstrip(".,;:+)']\"")
        if not u_clean or len(u_clean) < 12 or re.match(rf"^https?://(x/|www\.w3\.org|schemas\.xmlsoap\.org|www\.opengis\.net|www\.sitemaps\.org|{re.escape(_DOMAIN_SHORT)})", u_clean, re.I):
            continue
        if u_clean not in clean_urls:
            clean_urls.append(u_clean)
    r["malware_urls"] = " ".join(clean_urls)[:1024]

    # 2. Enrich cve_tags
    cves = [c.strip() for c in str(r.get("cve_tags") or "").split(",") if c.strip()]
    if re.search(r"(\/tmp\/sess_|\/var\/lib\/php\/sessions\/sess_|upload_progress_)", all_input, re.I) and "LFI-UPLOAD-PROGRESS" not in cves:
        cves.append("LFI-UPLOAD-PROGRESS")
    if re.search(r"(php:\/\/filter|convert\.iconv|ISO-2022-CN-EXT|CSISO2022KR|zlib\.inflate)", all_input, re.I) and "CVE-2024-2961" not in cves:
        cves.append("CVE-2024-2961")
    if re.search(r"(^|&|\?)(%ADd|%2dd|-d|\+d).*?(allow_url_include|auto_prepend_file|cgi\.force_redirect)", uri_raw, re.I):
        tag = "CVE-2024-4577" if "%ad" in uri_raw.lower() else "CVE-2012-1823"
        if tag not in cves:
            cves.append(tag)
    if re.search(r"(PHP_VALUE|PHP_ADMIN_VALUE|session\.auto_start|QSRP=)", uri_raw, re.I) and "CVE-2019-11043" not in cves:
        cves.append("CVE-2019-11043")
    if re.search(r"(phpunit|eval-stdin)", uri, re.I) and "CVE-2017-9841" not in cves:
        cves.append("CVE-2017-9841")
    if "gponform" in uri.lower() and "CVE-2018-10561" not in cves:
        cves.append("CVE-2018-10561")
    if "class.module.classloader" in all_input.lower() and "CVE-2022-22965" not in cves:
        cves.append("CVE-2022-22965")
    if "invokefunction" in all_input.lower() and "CVE-2018-20062" not in cves:
        cves.append("CVE-2018-20062")
    if "pearcmd" in all_input.lower() and "CVE-2022-47945" not in cves:
        cves.append("CVE-2022-47945")
    if "geoserver" in uri.lower() and "CVE-2024-36401" not in cves:
        cves.append("CVE-2024-36401")
    if re.search(r"(\/code\/blocks\/exec|os\.system\s*\()", all_input, re.I) and "CODE-RUNNER-RCE" not in cves:
        cves.append("CODE-RUNNER-RCE")
    if re.search(r"\/proc\/self\/(cwd|environ|cmdline|maps)", all_input, re.I) and "PROC-SELF-LFI" not in cves:
        cves.append("PROC-SELF-LFI")
    r["cve_tags"] = ",".join(cves)[:256]

    # 3. Clean and accurately extract OS shell command text (cmd_text)
    old_cmd = str(r.get("cmd_text") or "").strip()
    cmd_text = ""
    m_os = re.search(r'os\.system\s*\(\s*["\'](.+?)["\']\s*\)', body_raw) or re.search(r'os\.system\s*\(\s*["\'](.+?)["\']\s*\)', all_input)
    m_php = re.search(r'(?:shell_exec|passthru|system|exec|popen)\s*\(\s*["\']([^"\']+)["\']\s*\)', all_input, re.I)
    m_sh = re.search(r'\/shell\?([^\s"\']+)', uri_raw, re.I)
    m_q = re.search(r'(?:^|[?&])(?:cmd|exec|shell|mdc)=([^&\s]+)', uri_raw, re.I)
    m_dl = re.search(r'((?:cd\s+\/tmp|wget\s+[^\s]+|curl\s+[^\s]+)[^"\'<>]*)', all_input, re.I)

    if m_os:
        cmd_text = m_os.group(1).strip()
    elif m_php:
        cmd_text = m_php.group(1).strip()
    elif m_sh:
        cmd_text = urllib.parse.unquote_plus(m_sh.group(1)).strip()
    elif m_q:
        cmd_text = urllib.parse.unquote_plus(m_q.group(1)).strip()
    elif m_dl and not uri.startswith("/?url=") and not uri.startswith("/?proxy="):
        cmd_text = m_dl.group(1).strip()
    elif "PHPUNIT_OK" in all_input and ".env" in all_input:
        cmd_text = "php -r \"echo 'PHPUNIT_OK'; foreach(['.env','../.env'] as $f) @readfile($f);\""
    elif re.search(r"echo\s+['\"]L9['\"]\s*\.\s*\(7\*7\)", all_input, re.I):
        cmd_text = "php -r \"echo 'L9'.(7*7).'X';\""
    elif "adminer(" in all_input.lower() and "uname" in all_input.lower():
        cmd_text = "php -r \"eval(base64_decode('...')); /* php_uname() & credential probe */\""
    elif "$env[\"username\"]" in all_input.lower() or "get_current_user()" in all_input.lower():
        cmd_text = "php -r \"echo get_current_user().' '.gethostname();\""
    elif old_cmd and old_cmd not in ("QuickUpload", "env", "\\", "15", "___S_O_S_T_R_E_A_MAX___", "((X=~/.configrc6/a/xmrig.pid", "((curl") and not old_cmd.startswith("http://") and not old_cmd.startswith("https://") and not old_cmd.startswith("/"):
        cmd_text = old_cmd
    else:
        m_rec = re.search(r"(?<![./a-zA-Z0-9_-])(uname\s+-[a-zA-Z]+|uname|whoami|id|hostname|uptime|pwd|ls\s+-[a-zA-Z]+|cat\s+\/etc\/passwd|cat\s+~\/\.aws\/credentials|ps\s+aux|printenv|ip\s+a|ifconfig|netstat|ss|df|free|nproc|lscpu)(?![./a-zA-Z0-9_-])", all_input, re.I)
        if m_rec and "internet_census" not in uri.lower():
            cmd_text = m_rec.group(1).strip()

    r["cmd_text"] = cmd_text[:1024]

    # Fix false shell_probe on CKFinder QuickUpload or benign census
    if "ckfinder/" in uri.lower() and not r["cmd_text"] and not r["cve_tags"]:
        r["shell_probe"] = False
    if "internet_census" in uri.lower():
        r["shell_probe"] = False
        r["cmd_text"] = ""

    # 4. Classify intent using the 14-objective v3.2 taxonomy
    combined = f"{uri} {r['cmd_text']} {body} {r['malware_urls']}"
    cves_str = r["cve_tags"]

    if "internet-census" in combined.lower() or "internet_census" in uri.lower() or "tu-dresden.de" in combined.lower():
        phase, obj, score = "benign_noise", "benign_crawler", 15
    elif re.search(r"(Googlebot|bingbot|DuckDuckBot|YandexBot|Applebot|CensysInspect|Expanse|iiSec)", ua, re.I) and rc in ("home", "robots", "sitemap", "http_notice", "forum_page"):
        phase, obj, score = "benign_noise", "benign_crawler", 5
    elif re.search(r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|(?:[?&](?:url|proxy|fetch|load|target|endpoint|dest|redirect|uri|src|page|file|path|host)=https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0))|file:\/\/\/proc\/self\/environ)", combined, re.I):
        phase, obj, score = "exploitation", "ssrf_cloud_metadata", 91
    elif re.search(r"(xmrig|configrc6|badmonner|dota-download|stratum\+tcp|moneroocean|c3pool|nanopool|minerd|cryptonight)", combined, re.I):
        phase, obj, score = "command_and_control", "cryptominer_deployment", 95
    else:
        has_real_dropper = bool(r["malware_urls"] and not re.search(r"^https?:\/\/(www\.w3\.org|schemas\.xmlsoap\.org|www\.opengis\.net|169\.254\.169\.254|metadata\.google\.internal|localhost|127\.0\.0\.1|azenv\.net|ip-api\.com|probe\.invalid|evil\.com|pentest-tools\.com)", r["malware_urls"], re.I))
        if has_real_dropper or re.search(r"(wget\s+https?:\/\/|curl\s+[^|;]*https?:\/\/|chmod\s+777|Mozi\.|akbarniga|nopixel|Sakura\.sh|eclipse\.(?:mips|arm)|\/m[1-9]a7f3|tangible-drink\.surge\.sh|\/GponForm|device\.rsp.*___S_O_S)", combined, re.I):
            phase, obj, score = "command_and_control", "botnet_recruitment", 95
        elif re.search(r"(\.claude|\.gemini|\.antigravity|\.cursor\/|\.codex\/|\.qwen\/|\.grok\/|\.kimi-code|\.codeium|windsurf|mcp_config|\/api\/mcp|github-copilot|huggingface\/token|opencode|\.aider|\.continue\/|\.goose\/|aichat|shell_gpt|\.ollama\/|kiro-auth-token|mimocode|muse-code)", combined, re.I):
            phase, obj, score = "exfiltration_lure", "ai_agent_credential_theft", 86
        elif rc in ("port_trap_7777", "donate") or re.search(r"(wallet|electrum|multisig|mnemonic|xprv|seed\.txt|seed\.seco|id_rsa|id_ed25519|\.bitcoin\/|\.litecoin\/|\.dogecoin\/|\.dashcore\/|Exodus\/|\.sui\/|sui\.keystore|\.aptos\/|Anchor\.toml|hardhat-node-js|dfx\/identity)", combined, re.I):
            score = 92 if (r.get("canary_hit") or rc == "port_trap_7777") else 80
            phase, obj = "exfiltration_lure", "crypto_wallet_theft"
        else:
            is_php2shell = (r.get("php2shell_stage", "none") != "none" or r.get("upload_progress") or r.get("poc_boundary") or r.get("deep_array_spray") or "CVE-2026-10961" in cves_str)
            if not is_php2shell and (rc == "upload_sim" or up_cnt > 0 or re.search(r"(ckfinder\/|elfinder\/|kcfinder\/|laravel-filemanager|responsivefilemanager|jquery-file-upload|blueimp|\/shell_[0-9a-f]+\.jsp|admin-ajax\.php\?action=(?:upload|wpr_addons_upload|wmuUpload|nd_shortcodes_upload|eventon_upload|vulnerable_upload)|formcraft\/file-upload|contact-form-7-db\/img\/upload|async-upload\.php|media-new\.php)", uri, re.I)):
                is_active_up = (up_cnt > 0 or rc == "upload_sim" or method in ("POST", "PUT") or "quickupload" in uri.lower() or ".jsp" in uri.lower())
                phase = "exploitation" if is_active_up else "weaponization_probe"
                obj = "webshell_implant"
                score = 91 if is_active_up else 78
            elif rc == "port_trap_5432" or re.search(r"(\.sql\b|\.sql\.gz|\.sqlite3|pg_dump|mysqldump|backups\/|users\.csv|database\.yml|ConnectionStrings\.config)", combined, re.I):
                score = 90 if (r.get("canary_hit") or rc == "port_trap_5432") else 75
                phase, obj = "exfiltration_lure", "db_exfiltration"
            elif r.get("php2shell_stage") == "stage2" or r.get("shell_probe") or r["cmd_text"] or cves_str or re.search(r"(\/code\/blocks\/exec|class\.module\.classLoader|eval-stdin|phpunit|cmd_realtime|allow_url_include|invokefunction|pearcmd|geoserver\/wfs|\/etc\/passwd|\/proc\/self\/)", combined, re.I):
                is_stage1_only = (r.get("php2shell_stage") == "stage1" and not r["cmd_text"]) or rc == "oom_sim"
                if is_stage1_only:
                    phase, obj, score = "weaponization_probe", "rce_shell", 76
                else:
                    score = 90 if (r.get("php2shell_stage") == "stage2" or r["cmd_text"]) else 82
                    phase, obj = "exploitation", "rce_shell"
            elif r.get("cred_user") or r.get("cred_pw_sha12") or (rc == "login" and method == "POST") or "formlogin" in uri.lower():
                score = 95 if r.get("canary_hit") else 68
                phase, obj = "credential_access", "account_takeover"
            elif rc in ("login", "register", "login_wall"):
                phase, obj, score = "reconnaissance", "account_takeover", 30
            elif rc == "lure_env" or re.search(r"(\.env|\/env\b|env\.js|aws\/credentials|aws\/config|aws\.env|\.s3cfg|\.npmrc|\.docker\/config\.json|\.netrc|docker-compose\.ya?ml|\.vscode\/sftp\.json|service-account\.json|credentials\.json|secrets\.json|secrets\.ya?ml|wp-config\.php|config\.php|parameters\.yml|appsettings\.json|settings\.py|debug\.log|phpinfo|actuator\/env|actuator\/configprops|actuator\/heapdump)", uri, re.I):
                score = 48 if rc == "http_notice" else 65
                phase, obj = "exfiltration_lure", "secret_harvest"
            elif rc == "lure_git" or re.search(r"(\/\.git|\/git\/agora|\.gitlab-ci\.yml|\.git-credentials|\.travis\.yml|backup\.zip|backup\.tar\.gz|www\.zip|composer\.json)", uri, re.I):
                score = 45 if rc == "http_notice" else 62
                phase, obj = "exfiltration_lure", "source_code_theft"
            elif rc in ("port_trap_3000", "api_trap", "lure_trap") or uri.startswith("/api/") or re.search(r"(\/graphql|\/gql\b|\/actuator\/|crumbIssuer\/api|nagiosxi\/api|microsoft\.exchange\.ediscovery|\/phpmyadmin|\/adminer|\/manager\/html|\/debug\/default\/view)", uri, re.I):
                score = (95 if r.get("canary_hit") else 78) if rc == "port_trap_3000" else 55
                phase, obj = "reconnaissance", "api_recon"
            else:
                score = 25 if rc == "not_found" else (15 if rc == "http_notice" else 10)
                phase, obj = "reconnaissance", "mass_scan"

    r["kill_chain_phase"] = phase
    r["primary_objective"] = obj
    r["threat_score"] = int(score)
    return r


V5_DEFAULTS = {
    "ja4h": "",
    "inter_req_ms": -1,
    "actor_class": "unobserved",
    "shibboleth_stage": "none",
    "shell_behaviors": "",
    "captured_ssh_keys": "",
    "ja4": "",
    "ja4t": "",
    "tcp_os": "",
    "ab_cohort": "",
    "agent_signals": "",
    "canary_token_id": "",
    "api_target_model": "",
}


def backfill_v5(r):
    if isinstance(r, dict) and r.get("schema_ver") in (3, 4, 5):
        for k, default_val in V5_DEFAULTS.items():
            if k not in r:
                r[k] = default_val
    return r


def is_valid(r):
    if not isinstance(r, dict):
        return False
    backfill_v5(r)
    if set(r.keys()) != set(FIELDS.keys()):
        return False
    for k, t in FIELDS.items():
        v = r[k]
        if t == "int" and (not isinstance(v, int) or isinstance(v, bool)):
            return False
        if t == "float" and (not isinstance(v, (int, float)) or isinstance(v, bool)):
            return False
        if t == "bool" and not isinstance(v, bool):
            return False
        if t == "str" and not isinstance(v, str):
            return False
    return bool(ISO_RE.match(r["ts"]))


def rebuild_rollups(log_dir="/opt/honeypot/logs", out_dir="/opt/honeypot/parquet"):
    """Build actors_sessions.parquet and /opt/honeypot/logs/analytics.db across all Parquet partitions + today's active JSONL."""
    rows = []
    seen_req_ids = set()

    # Load from all date=*/events.parquet partitions
    for pq_path in sorted(glob.glob(os.path.join(out_dir, "date=*", "events.parquet"))):
        try:
            tbl = pq.read_table(pq_path)
            for r in tbl.to_pylist():
                if r.get("schema_ver") not in (3, 4, 5):
                    continue
                backfill_v5(r)
                rid = r.get("req_id")
                if rid and rid not in seen_req_ids:
                    seen_req_ids.add(rid)
                    rows.append(r)
        except Exception as e:
            print(f"Warning reading {pq_path}: {e}")

    # Also load from any active uncompressed events-*.jsonl
    for jl_path in sorted(glob.glob(os.path.join(log_dir, "events-*.jsonl"))):
        try:
            with open(jl_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        r = json.loads(line)
                        if is_valid(r) and r["req_id"] not in seen_req_ids:
                            seen_req_ids.add(r["req_id"])
                            rows.append(r)
                    except Exception:
                        pass
        except Exception as e:
            print(f"Warning reading {jl_path}: {e}")

    if not rows:
        print("No valid v3 rows found for rollup.")
        return

    rows.sort(key=lambda x: x["ts"])

    # Group by session_id
    sessions = {}
    actors = {}

    PHASE_ORDER = [
        "benign_noise",
        "reconnaissance",
        "weaponization_probe",
        "credential_access",
        "exfiltration_lure",
        "exploitation",
        "command_and_control",
    ]
    phase_rank = {p: i for i, p in enumerate(PHASE_ORDER)}

    for r in rows:
        sid = r["session_id"] or "unknown"
        fp = r["actor_fp"] or "unknown"
        ip = r["src_ip"]
        ts = r["ts"]
        score = int(r["threat_score"])
        phase = r["kill_chain_phase"]
        obj = r["primary_objective"]
        rc = r["route_class"]

        if sid not in sessions:
            sessions[sid] = {
                "session_id": sid,
                "actor_fp": fp,
                "src_ip": ip,
                "asn": int(r["asn"]),
                "as_org": r["as_org"],
                "country_code": r["country_code"],
                "country_name": r["country_name"],
                "city_name": r["city_name"],
                "latitude": float(r["latitude"]),
                "longitude": float(r["longitude"]),
                "start_ts": ts,
                "end_ts": ts,
                "event_count": 0,
                "duration_s": 0,
                "max_threat_score": score,
                "peak_phase": phase,
                "primary_objective": obj,
                "phases_seen": [],
                "routes_seen": Counter(),
                "obj_counts": Counter(),
                "obj_max_score": Counter(),
                "cves_triggered": set(),
                "commands_run": [],
                "malware_urls": set(),
                "creds_attempted": 0,
                "trap_hits": 0,
                "user_agent": r["user_agent"],
            }

        s = sessions[sid]
        s["end_ts"] = ts
        s["event_count"] += 1
        s["duration_s"] = max(s["duration_s"], int(r["session_dur_s"]))
        s["obj_counts"][obj] += 1
        if score > s["obj_max_score"][obj]:
            s["obj_max_score"][obj] = score
        if score >= s["max_threat_score"]:
            s["max_threat_score"] = score
            if obj != "mass_scan" or s["primary_objective"] == "mass_scan":
                s["primary_objective"] = obj
        if phase_rank.get(phase, 0) > phase_rank.get(s["peak_phase"], 0):
            s["peak_phase"] = phase
        if phase not in s["phases_seen"]:
            s["phases_seen"].append(phase)
        s["routes_seen"][rc] += 1
        if r["cve_tags"]:
            for c in r["cve_tags"].split(","):
                if c.strip():
                    s["cves_triggered"].add(c.strip())
        if r["cmd_text"] and r["cmd_text"] not in s["commands_run"]:
            s["commands_run"].append(r["cmd_text"][:120])
        if r["malware_urls"]:
            for u in r["malware_urls"].split():
                if u.strip():
                    s["malware_urls"].add(u.strip())
        if r["cred_pw_sha12"] or (rc == "login" and r["method"] == "POST"):
            s["creds_attempted"] += 1
        if r["trap_hit"]:
            s["trap_hits"] += 1

        # Actor FP aggregation across IPs
        if fp not in actors:
            actors[fp] = {
                "actor_fp": fp,
                "first_seen": ts,
                "last_seen": ts,
                "total_events": 0,
                "ips": set(),
                "countries": set(),
                "asns": set(),
                "sessions_count": set(),
                "max_threat_score": score,
                "primary_objective": obj,
                "peak_phase": phase,
                "sample_ua": r["user_agent"],
            }
        a = actors[fp]
        a["last_seen"] = ts
        a["total_events"] += 1
        a["ips"].add(ip)
        if r["country_code"]:
            a["countries"].add(r["country_code"])
        if r["asn"]:
            a["asns"].add(str(r["asn"]))
        a["sessions_count"].add(sid)
        if score >= a["max_threat_score"]:
            a["max_threat_score"] = score
            if obj != "mass_scan" or a["primary_objective"] == "mass_scan":
                a["primary_objective"] = obj
        if phase_rank.get(phase, 0) > phase_rank.get(a["peak_phase"], 0):
            a["peak_phase"] = phase

    session_records = []
    for sid, s in sessions.items():
        # Pick dominant high-threat objective within 15 points of max_threat_score
        non_noise = [
            (o, cnt) for o, cnt in s["obj_counts"].items()
            if o not in ("mass_scan", "benign_crawler") and s["obj_max_score"][o] >= max(45, s["max_threat_score"] - 15)
        ]
        if non_noise:
            non_noise.sort(key=lambda x: (x[1], s["obj_max_score"][x[0]]), reverse=True)
            s["primary_objective"] = non_noise[0][0]

        session_records.append({
            "session_id": s["session_id"],
            "actor_fp": s["actor_fp"],
            "src_ip": s["src_ip"],
            "asn": s["asn"],
            "as_org": s["as_org"],
            "country_code": s["country_code"],
            "country_name": s["country_name"],
            "city_name": s["city_name"],
            "latitude": s["latitude"],
            "longitude": s["longitude"],
            "start_ts": s["start_ts"],
            "end_ts": s["end_ts"],
            "event_count": s["event_count"],
            "duration_s": s["duration_s"],
            "max_threat_score": s["max_threat_score"],
            "peak_phase": s["peak_phase"],
            "primary_objective": s["primary_objective"],
            "kill_chain_path": " -> ".join(s["phases_seen"]),
            "top_routes": ", ".join(f"{k}:{v}" for k, v in s["routes_seen"].most_common(5)),
            "cves_triggered": ",".join(sorted(s["cves_triggered"])),
            "commands_run": " | ".join(s["commands_run"][:10]),
            "malware_urls": " ".join(sorted(s["malware_urls"])),
            "creds_attempted": s["creds_attempted"],
            "trap_hits": s["trap_hits"],
            "user_agent": s["user_agent"],
        })

    actor_records = []
    for fp, a in actors.items():
        actor_records.append({
            "actor_fp": a["actor_fp"],
            "first_seen": a["first_seen"],
            "last_seen": a["last_seen"],
            "total_events": a["total_events"],
            "unique_ips": len(a["ips"]),
            "ip_list": ",".join(sorted(a["ips"])[:25]),
            "countries": ",".join(sorted(a["countries"])),
            "asns": ",".join(sorted(a["asns"])[:15]),
            "session_count": len(a["sessions_count"]),
            "max_threat_score": a["max_threat_score"],
            "primary_objective": a["primary_objective"],
            "peak_phase": a["peak_phase"],
            "sample_ua": a["sample_ua"],
        })

    # Write actors_sessions.parquet
    os.makedirs(out_dir, exist_ok=True)
    sess_pq_path = os.path.join(out_dir, "actors_sessions.parquet")
    pq.write_table(pa.Table.from_pylist(session_records), sess_pq_path, compression="zstd", use_dictionary=True)

    actors_pq_path = os.path.join(out_dir, "actors_profiles.parquet")
    pq.write_table(pa.Table.from_pylist(actor_records), actors_pq_path, compression="zstd", use_dictionary=True)

    # Write SQLite analytics.db
    db_path = os.path.join(log_dir, "analytics.db")
    tmp_db = db_path + ".tmp"
    if os.path.exists(tmp_db):
        os.remove(tmp_db)
    conn = sqlite3.connect(tmp_db)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE sessions (
            session_id TEXT PRIMARY KEY,
            actor_fp TEXT,
            src_ip TEXT,
            asn INTEGER,
            as_org TEXT,
            country_code TEXT,
            country_name TEXT,
            city_name TEXT,
            latitude REAL,
            longitude REAL,
            start_ts TEXT,
            end_ts TEXT,
            event_count INTEGER,
            duration_s INTEGER,
            max_threat_score INTEGER,
            peak_phase TEXT,
            primary_objective TEXT,
            kill_chain_path TEXT,
            top_routes TEXT,
            cves_triggered TEXT,
            commands_run TEXT,
            malware_urls TEXT,
            creds_attempted INTEGER,
            trap_hits INTEGER,
            user_agent TEXT
        )
    """)
    cur.executemany(
        "INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [tuple(r.values()) for r in session_records]
    )

    cur.execute("""
        CREATE TABLE actors (
            actor_fp TEXT PRIMARY KEY,
            first_seen TEXT,
            last_seen TEXT,
            total_events INTEGER,
            unique_ips INTEGER,
            ip_list TEXT,
            countries TEXT,
            asns TEXT,
            session_count INTEGER,
            max_threat_score INTEGER,
            primary_objective TEXT,
            peak_phase TEXT,
            sample_ua TEXT
        )
    """)
    cur.executemany(
        "INSERT INTO actors VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [tuple(r.values()) for r in actor_records]
    )
    conn.commit()
    conn.close()
    if os.path.exists(db_path):
        os.remove(db_path)
    os.rename(tmp_db, db_path)
    print(f"Updated rollups: {len(session_records)} sessions, {len(actor_records)} actor profiles -> {sess_pq_path} & {db_path}")


def compact_day(day_str, log_dir="/opt/honeypot/logs", out_dir="/opt/honeypot/parquet", keep_uncompressed=False):
    src = os.path.join(log_dir, f"events-{day_str}.jsonl")
    gz_src = src + ".gz"
    if not os.path.exists(src) and os.path.exists(gz_src):
        opener = lambda p: gzip.open(p, "rt", encoding="utf-8", errors="replace")
        read_path = gz_src
    elif os.path.exists(src):
        opener = lambda p: open(p, "r", encoding="utf-8", errors="replace")
        read_path = src
    else:
        print(f"File not found: {src}")
        return 0, 0

    good = []
    bad = 0
    with opener(read_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except Exception:
                bad += 1
                continue
            if is_valid(row):
                good.append(reclassify_event(row))
            else:
                bad += 1

    if good:
        day_out = os.path.join(out_dir, f"date={day_str}")
        os.makedirs(day_out, exist_ok=True)
        parquet_file = os.path.join(day_out, "events.parquet")
        table = pa.Table.from_pylist(good)
        pq.write_table(table, parquet_file, compression="zstd", use_dictionary=True)
        print(f"Wrote {len(good)} records to {parquet_file}")

    if os.path.exists(src) and not keep_uncompressed:
        gz_target = src + ".gz"
        with open(src, "rb") as f_in, gzip.open(gz_target, "wb", 9) as f_out:
            shutil.copyfileobj(f_in, f_out)
        os.remove(src)
        print(f"Compacted {day_str}: {len(good)} valid, {bad} rejected. Compressed to {gz_target}")
    else:
        print(f"Compacted {day_str}: {len(good)} valid, {bad} rejected.")

    # Enforce retention on old .gz files
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=RAW_KEEP_DAYS)
    for fn in os.listdir(log_dir):
        if fn.endswith(".jsonl.gz"):
            fp = os.path.join(log_dir, fn)
            try:
                mtime = dt.datetime.fromtimestamp(os.path.getmtime(fp), dt.timezone.utc)
                if mtime < cutoff:
                    os.remove(fp)
                    print(f"Pruned expired log archive: {fn}")
            except Exception as e:
                print(f"Error checking {fn}: {e}")

    rebuild_rollups(log_dir, out_dir)
    return len(good), bad


def reclassify_all_partitions(log_dir="/opt/honeypot/logs", out_dir="/opt/honeypot/parquet"):
    """Re-apply v3.2 classification, cmd_text cleanup, and URL sanitization across all Parquet partitions."""
    total_updated = 0
    for pq_path in sorted(glob.glob(os.path.join(out_dir, "date=*", "events.parquet"))):
        tbl = pq.read_table(pq_path)
        rows = [reclassify_event(r) for r in tbl.to_pylist()]
        pq.write_table(pa.Table.from_pylist(rows), pq_path, compression="zstd", use_dictionary=True)
        total_updated += len(rows)
        print(f"Reclassified {len(rows)} events in {pq_path}")
    print(f"Total reclassified events across all partitions: {total_updated}")
    rebuild_rollups(log_dir, out_dir)


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--reclassify-all":
        log_dir = sys.argv[2] if len(sys.argv) > 2 else "/opt/honeypot/logs"
        out_dir = sys.argv[3] if len(sys.argv) > 3 else "/opt/honeypot/parquet"
        reclassify_all_partitions(log_dir, out_dir)
        return
    target_day = sys.argv[1] if len(sys.argv) > 1 else (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)).strftime("%Y-%m-%d")
    log_dir = sys.argv[2] if len(sys.argv) > 2 else "/opt/honeypot/logs"
    out_dir = sys.argv[3] if len(sys.argv) > 3 else "/opt/honeypot/parquet"
    today_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    keep_raw = (target_day == today_str)
    print(f"Running compaction for day={target_day}, log_dir={log_dir}, out_dir={out_dir}")
    compact_day(target_day, log_dir, out_dir, keep_uncompressed=keep_raw)


if __name__ == "__main__":
    main()
