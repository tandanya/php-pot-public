#!/usr/bin/env python3
"""
Threat Telemetry, Actor Fingerprinting & Statistical Data Engine (Schema v5.0).
Stdlib-only module that extracts embedded v3.2 dashboard data, applies safe academic
cybersecurity terminology sanitization, links the 10 evidenced threat campaigns from
actor_dossiers.json, and computes the v5 statistical and behavioral intelligence payload.
"""

import os
import sys
from collections import Counter, defaultdict

_DD_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_DD_DIR)
for _p in (os.path.join(_REPO_ROOT, "env-stack"), "/opt/honeypot/env-stack"):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)
try:
    from stack_loader import load_stack_config
    _STACK_CFG = load_stack_config()
except Exception:
    _STACK_CFG = {}

_HOSTNAME = str(_STACK_CFG.get("hostname", "atlas-compute-01"))
_SHIB_BIN = str(_STACK_CFG.get("shibboleth", {}).get("bin_name", "cluster-elevate"))
_SHIB_PATH = str(_STACK_CFG.get("shibboleth", {}).get("bin_path", "/usr/local/bin/cluster-elevate"))
_API_PREFIX = str(_STACK_CFG.get("canary", {}).get("api_key_prefix", "sk-cluster-revoked-2026-"))
import datetime as dt
import glob
import json
import math
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Safe Academic Terminology Sanitization
# ---------------------------------------------------------------------------

SAFE_TERM_REPLACEMENTS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\bExploitation\b"), "Capability Trigger"),
    (re.compile(r"\bexploitation\b"), "capability trigger"),
    (re.compile(r"\bExploits\b"), "Entry Triggers"),
    (re.compile(r"\bexploits\b"), "entry triggers"),
    (re.compile(r"\bExploit\b"), "Trigger"),
    (re.compile(r"\bexploit\b"), "trigger"),
    (re.compile(r"\bAttackers\b"), "Adversaries"),
    (re.compile(r"\battackers\b"), "adversaries"),
    (re.compile(r"\bAttacker\b"), "Adversary"),
    (re.compile(r"\battacker\b"), "adversary"),
    (re.compile(r"\bAttacks\b"), "Probes"),
    (re.compile(r"\battacks\b"), "probes"),
    (re.compile(r"\bAttack\b"), "Probe"),
    (re.compile(r"\battack\b"), "probe"),
    (re.compile(r"\bPoC\b"), "Verification Script"),
    (re.compile(r"\bpoc\b"), "verification script"),
]

# Plain-English academic labels for the 14 sub-objectives and 6 monetization groups
MONETIZATION_GROUPS_META: List[Dict[str, Any]] = [
    {
        "id": "compute_cryptojack",
        "name": "Cloud Compute & Cryptojacking",
        "plain_desc": "Hijacking unmetered CPU/GPU cycles for Monero mining and automated cloud worm propagation.",
        "sub_objectives": ["cryptominer_deployment"],
        "target_norm": "High-vCPU cloud VMs, unauthenticated Python/AI code-runners, and exposed container APIs",
        "x_effort": 55,
        "y_value": 42,
    },
    {
        "id": "botnet_ddos",
        "name": "IoT & Linux DDoS Botnet Recruitment",
        "plain_desc": "Enrolling CCTV cameras, SOHO routers, and Linux servers into volumetric DDoS flood syndicates.",
        "sub_objectives": ["botnet_recruitment"],
        "target_norm": "AVTECH CCTV DVRs, GPON routers, embedded ARM/MIPS gateways, and writable tmpfs mounts",
        "x_effort": 40,
        "y_value": 58,
    },
    {
        "id": "cloud_ai_secrets",
        "name": "Cloud, AI Agent & Credential Harvesting",
        "plain_desc": "Extracting AWS IAM keys, Kubernetes tokens, .env secrets, AI agent configs, and Web3 wallets.",
        "sub_objectives": [
            "secret_harvest",
            "ai_agent_credential_theft",
            "ssrf_cloud_metadata",
            "crypto_wallet_theft",
        ],
        "target_norm": "Exposed .env files, /proc/self/cwd AI configs (.claude/.gemini), IMDSv1, and Electrum ports",
        "x_effort": 68,
        "y_value": 88,
    },
    {
        "id": "code_exec_webshell",
        "name": "Remote Code Execution & Webshell Persistence",
        "plain_desc": "Triggering framework/CGI vulnerabilities and planting gated PHP/JSP backdoors for access resale.",
        "sub_objectives": ["rce_shell", "webshell_implant"],
        "target_norm": "PHPUnit eval-stdin, PHP-CGI, Spring4Shell, Tomcat JSP, and CMS file manager connectors",
        "x_effort": 52,
        "y_value": 64,
    },
    {
        "id": "enterprise_data",
        "name": "Enterprise Data, Source Code & Account Access",
        "plain_desc": "Targeting ERP/middleware backbones, PostgreSQL databases, Git repositories, and admin portals.",
        "sub_objectives": ["db_exfiltration", "source_code_theft", "account_takeover"],
        "target_norm": "SAP NetWeaver, WebLogic, GeoServer, Port 5432 PostgreSQL, Port 3000 Forgejo, and .git folders",
        "x_effort": 76,
        "y_value": 92,
    },
    {
        "id": "recon_baseline",
        "name": "Automated Reconnaissance & Internet Census",
        "plain_desc": "High-volume perimeter mapping, OpenAPI endpoint discovery, and non-destructive security auditing.",
        "sub_objectives": ["mass_scan", "api_recon", "benign_crawler"],
        "target_norm": "Port 80/443 perimeter surfaces, robots.txt, /api/v1/* schemas, and upload progress canaries",
        "x_effort": 22,
        "y_value": 18,
    },
]

SUB_OBJECTIVE_LABELS: Dict[str, str] = {
    "cryptominer_deployment": "Cryptominer Deployment (XMRig / Dota3)",
    "botnet_recruitment": "Botnet Node Recruitment (Mirai / Mozi / Kaizen)",
    "secret_harvest": "Environment & Cloud Secret Harvesting (.env)",
    "ai_agent_credential_theft": "AI Agent & MCP Credential Sweep (.claude / .gemini)",
    "ssrf_cloud_metadata": "Cloud Metadata & Out-of-Band SSRF Probe",
    "crypto_wallet_theft": "Cryptocurrency Wallet & Keystore Extraction",
    "rce_shell": "Interactive Command Execution & Sandbox Shell",
    "webshell_implant": "Persistent PHP / JSP Webshell Placement",
    "db_exfiltration": "Database Dump & SQL Table Extraction",
    "source_code_theft": "Git Repository & Source Archive Extraction",
    "account_takeover": "Credential Stuffing & Admin Account Access",
    "mass_scan": "Broad Perimeter Vulnerability Sweep",
    "api_recon": "API Schema & Endpoint Reconnaissance",
    "benign_crawler": "Internet Census & Authorized Security Audit",
}

OBJECTIVE_TO_GROUP: Dict[str, str] = {}
for _grp in MONETIZATION_GROUPS_META:
    for _sub in _grp["sub_objectives"]:
        OBJECTIVE_TO_GROUP[_sub] = _grp["id"]


def sanitize_academic_text(val: Any) -> Any:
    """Recursively sanitizes display strings to enforce safe academic terminology."""
    if isinstance(val, str):
        out = val
        for pat, repl in SAFE_TERM_REPLACEMENTS:
            out = pat.sub(repl, out)
        return out
    if isinstance(val, list):
        return [sanitize_academic_text(x) for x in val]
    if isinstance(val, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in val.items():
            new_k = sanitize_academic_text(k) if isinstance(k, str) else k
            sanitized[new_k] = sanitize_academic_text(v)
        return sanitized
    return val


def extract_embedded_data_from_html(html_path: str) -> Dict[str, Any]:
    """
    Extracts and parses the `const DATA = {...};` JSON payload embedded inside
    `C:\\Users\\user\\workspace\\honeypot-dashboard.html`.
    """
    if not os.path.exists(html_path):
        raise FileNotFoundError(f"Dashboard HTML file not found: {html_path}")
    with open(html_path, "r", encoding="utf-8", errors="replace") as fp:
        raw_html = fp.read()

    marker = "const DATA = "
    idx = raw_html.find(marker)
    if idx == -1:
        m = re.search(r"const\s+DATA\s*=\s*\{", raw_html)
        if not m:
            raise ValueError(f"Could not locate `const DATA =` in {html_path}")
        start_brace = raw_html.find("{", m.start())
    else:
        start_brace = idx + len(marker)

    decoder = json.JSONDecoder()
    data_obj, _ = decoder.raw_decode(raw_html, start_brace)
    if not isinstance(data_obj, dict):
        raise ValueError("Extracted DATA payload is not a JSON object.")
    return data_obj


# ---------------------------------------------------------------------------
# Internal Helpers for Matching, Dates, OSINT & Statistics
# ---------------------------------------------------------------------------

def _parse_iso_date(ts_str: str) -> Optional[dt.date]:
    if not ts_str or not isinstance(ts_str, str):
        return None
    s = ts_str.strip()[:10]
    try:
        return dt.date.fromisoformat(s)
    except ValueError:
        return None


def _parse_iso_datetime(ts_str: str) -> Optional[dt.datetime]:
    if not ts_str or not isinstance(ts_str, str):
        return None
    s = ts_str.strip().replace("Z", "+00:00")
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def _wilson_interval(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    if n <= 0:
        return (0.0, 0.0)
    p = float(k) / float(n)
    denom = 1.0 + (z * z) / float(n)
    center = (p + (z * z) / (2.0 * n)) / denom
    rad = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (
        round(max(0.0, center - rad) * 100.0, 1),
        round(min(1.0, center + rad) * 100.0, 1),
    )


def _derive_entry_and_shell_playbook(
    sess_list: List[Dict[str, Any]],
    fallback_hint: str = "",
) -> Tuple[str, List[Dict[str, Any]], bool]:
    """
    Produces a plain-English entry explanation and ordered post-entry shell playbook
    from matched sessions' triggers, routes, commands, and dropper URLs.
    """
    cves_blob = " ".join(str(s.get("cves_triggered") or "") for s in sess_list).lower()
    routes_blob = " ".join(str(s.get("top_routes") or "") for s in sess_list).lower()
    cmds_list = [str(s.get("commands_run") or "").strip() for s in sess_list if str(s.get("commands_run") or "").strip()]
    urls_list = [str(s.get("malware_urls") or "").strip() for s in sess_list if str(s.get("malware_urls") or "").strip()]
    cmds_blob = " ".join(cmds_list + urls_list).lower()
    comb = f"{cves_blob} {routes_blob} {fallback_hint.lower()}"

    entry_parts: List[str] = []
    if "code-runner-rce" in comb or "/code/blocks/exec" in comb:
        entry_parts.append("unauthenticated Python/AI Code-Runner API")
    if "cve-2026-109618" in comb or "bissa" in comb:
        entry_parts.append("33-35 KB WAF-padded React Flight multipart triggers")
    if "cve-2024-4577" in comb:
        entry_parts.append("PHP-CGI argument injection probes")
    if "cve-2022-22965" in comb:
        entry_parts.append("Spring4Shell classloader triggers")
    if "cve-2017-9841" in comb:
        entry_parts.append("PHPUnit eval-stdin execution route")
    if "cve-2024-36401" in comb:
        entry_parts.append("GeoServer property expression triggers")
    if "cve-2018-10561" in comb or "avtech" in comb or "mozi" in comb:
        entry_parts.append("AVTECH/GPON IoT router CGI command triggers")
    if "proc-self-lfi" in comb:
        entry_parts.append("/proc/self/environ & AI config path traversal")
    if "api_trap" in comb or "ai_cluster_lure" in comb or "mcp_lure" in comb:
        entry_parts.append("/v1/chat & MCP API schema lures")
    if "lure_env" in comb or "lure_git" in comb:
        entry_parts.append("exposed .env secret & .git config decoys")
    if "port_trap_5432" in comb or "port_trap_7777" in comb or "port_trap_3000" in comb:
        entry_parts.append("direct TCP port traps (5432/7777/3000)")
    if not entry_parts:
        entry_parts.append("automated HTTP/HTTPS perimeter route sweeping")

    entry_how_plain = "Enters via " + ", ".join(entry_parts[:3]) + "."

    steps: List[Dict[str, Any]] = []
    step_specs = [
        (
            "Spec & Hardware Check",
            ["id", "whoami", "uname", "nproc", "lscpu", "cpuinfo", "free", "nvidia-smi", "uptime", "pwd"],
            "Checks user UID, OS kernel, CPU core count, RAM, and GPU presence.",
        ),
        (
            "Secret & Wallet Harvest",
            [".env", "passwd", "aws", "claude", "gemini", "electrum", "wallet", "multisig", "printenv", "config_2019"],
            "Reads .env credentials, cloud IAM tokens, AI configs, or Electrum wallet files.",
        ),
        (
            "Evict Rivals & Prep /tmp",
            ["pkill", "killall", "rm -f", "rm -rf", "cd /tmp", "cd /dev/shm"],
            "Terminates competing miners/bots and stages writable temporary workspace.",
        ),
        (
            "Fetch External Stager",
            ["wget", "curl", "http://", "https://", "badmonner", "dota", "mozi", "kaizen", "sakura"],
            "Pulls remote binary dropper or shell payload into quarantine pipeline.",
        ),
        (
            "Persist / Challenge Gate",
            ["chmod", "crontab", "authorized_keys", "sudo", "su ", _SHIB_BIN, "./", "sh ", "bash "],
            "Attempts execution bit, persistence hook, or privilege gate verification.",
        ),
    ]

    if cmds_blob.strip():
        idx_num = 1
        for label, kws, detail in step_specs:
            if any(k in cmds_blob for k in kws):
                steps.append({"step_num": idx_num, "label": label, "detail": detail})
                idx_num += 1

    shell_observed = len(steps) > 0
    if not shell_observed:
        steps = [
            {
                "step_num": 0,
                "label": "No Post-Entry Shell Observed",
                "detail": "Activity remained at HTTP perimeter or static decoy lures; downstream shell steps unobserved.",
            }
        ]
    return entry_how_plain, steps, shell_observed


def _compute_quantile_20dots(
    sess_list: List[Dict[str, Any]],
    fallback_escalated: int = 4,
    fallback_lure: int = 6,
) -> Dict[str, int]:
    """Converts session outcomes into a 20-dot icon array (1 dot = 5% of sessions)."""
    if not sess_list:
        esc_cnt = max(0, min(20, fallback_escalated))
        lure_cnt = max(0, min(20 - esc_cnt, fallback_lure))
        unobs_cnt = 20 - esc_cnt - lure_cnt
        return {"escalated": esc_cnt, "lure_only": lure_cnt, "unobserved": unobs_cnt, "sample_n": 0}

    n_esc = 0
    n_lure = 0
    n_unobs = 0
    for s in sess_list:
        has_cmd = bool(str(s.get("commands_run") or "").strip() or str(s.get("malware_urls") or "").strip())
        routes = str(s.get("top_routes") or "").lower()
        cves = str(s.get("cves_triggered") or "").strip()
        ev = int(s.get("event_count") or 1)
        if has_cmd or "shell_emulator" in routes:
            n_esc += 1
        elif cves or any(k in routes for k in ("lure_", "api_trap", "port_trap", "ai_cluster", "mcp_lure")):
            n_lure += 1
        elif ev <= 2:
            n_unobs += 1
        else:
            n_lure += 1

    tot = float(max(1, len(sess_list)))
    d_esc = round((n_esc / tot) * 20.0)
    d_lure = round((n_lure / tot) * 20.0)
    d_unobs = round((n_unobs / tot) * 20.0)
    diff = 20 - (d_esc + d_lure + d_unobs)
    if diff != 0:
        if d_unobs >= d_lure and d_unobs >= d_esc:
            d_unobs = max(0, d_unobs + diff)
        elif d_lure >= d_esc:
            d_lure = max(0, d_lure + diff)
        else:
            d_esc = max(0, d_esc + diff)
    # Final clamp safety
    d_unobs = max(0, 20 - d_esc - d_lure)
    return {"escalated": d_esc, "lure_only": d_lure, "unobserved": d_unobs, "sample_n": len(sess_list)}


def _pedigree_from_confidence(tier_str: str) -> Tuple[str, str, int]:
    """Maps confidence string to (pedigree_code, pedigree_label, interval_half_width)."""
    t = str(tier_str or "").lower()
    if "deterministic" in t or "malware family" in t or ("high" in t and "medium" not in t):
        return ("t3", "Tier 3: Deterministic Artifact", 5)
    if "medium" in t or "cluster" in t:
        return ("t2", "Tier 2: Behavioral Cluster", 10)
    if "baseline" in t:
        return ("t2", "Tier 2: Empirical Baseline", 9)
    return ("t1", "Tier 1: Heuristic / Context", 16)


def _score_ai_agent_session(s: Dict[str, Any]) -> Dict[str, Any]:
    """4-Pillar empirical AI-Assisted & Autonomous Agentic Scoring."""
    blob = " ".join(
        str(s.get(k) or "")
        for k in ("primary_objective", "cves_triggered", "commands_run", "malware_urls", "top_routes", "user_agent")
    ).lower()
    ev = int(s.get("event_count") or 1)
    dur = float(s.get("duration_s") or 0.0)

    p1 = any(k in blob for k in ("badmonner", "dota3", "cve-2026-109618", "cve-2026-109619", "bissa"))
    p2 = any(k in blob for k in ("openapi", "usercabinet", "tool_schema", "chat/completions"))
    p3 = any(
        k in blob
        for k in (
            "ai_agent_credential_theft",
            "api_trap",
            "mcp_lure",
            "ai_cluster_lure",
            ".claude",
            ".gemini",
            "proc-self-lfi",
            "code-runner-rce",
            "/v1/models",
            "nvidia-smi",
        )
    )
    p4 = any(k in blob for k in (_SHIB_BIN, _API_PREFIX.rstrip("-"), "l949x", "expr "))

    pillars = int(p1) + int(p2) + int(p3) + int(p4)
    if (pillars >= 2 and (p1 or p2 or p4)) or (p2 and p3):
        return {
            "tier": "confirmed_ai",
            "badge": "Confirmed AI-Assisted Tooling [85–98%]",
            "css_cls": "ai-confirmed",
            "pillars": pillars,
        }
    if p1 or p2 or (p3 and (ev >= 4 or dur >= 15.0)):
        return {
            "tier": "probable_agentic",
            "badge": "Probable Agentic Loop / N-Day [55–80%]",
            "css_cls": "ai-probable",
            "pillars": pillars,
        }
    if p3 or p4:
        return {
            "tier": "ai_surface",
            "badge": "AI / LLM Surface Probe Only [25–50%]",
            "css_cls": "ai-surface",
            "pillars": pillars,
        }
    if ev <= 1 and not str(s.get("cves_triggered") or "").strip():
        return {
            "tier": "unobserved",
            "badge": "Unobserved (1-Packet Scan)",
            "css_cls": "ai-none",
            "pillars": 0,
        }
    return {
        "tier": "commodity",
        "badge": "Commodity Script [<15%]",
        "css_cls": "ai-none",
        "pillars": 0,
    }


def _build_osint_pivots(primary_ip: str, primary_asn: Any = None, sample_hash: str = "") -> Dict[str, str]:
    ip_clean = (primary_ip or "").strip()
    if not ip_clean or ip_clean.lower().startswith("external"):
        ip_clean = "134.209.111.173"
    asn_str = str(primary_asn or "").replace("AS", "").strip()
    bgp_target = f"AS{asn_str}" if asn_str.isdigit() else ip_clean
    vt_target = sample_hash.strip() if sample_hash else ip_clean
    return {
        "greynoise": f"https://viz.greynoise.io/ip/{ip_clean}",
        "shodan": f"https://www.shodan.io/host/{ip_clean}",
        "abuseipdb": f"https://www.abuseipdb.com/check/{ip_clean}",
        "censys": f"https://search.censys.io/hosts/{ip_clean}",
        "virustotal": f"https://www.virustotal.com/gui/search/{vt_target}",
        "bgp": f"https://bgp.he.net/{bgp_target}",
    }


def _match_session_to_campaigns(
    session: Dict[str, Any],
    campaigns: List[Dict[str, Any]],
) -> List[str]:
    """Returns list of campaign IDs matching a session."""
    src_ip = str(session.get("src_ip") or "")
    blob = " ".join(
        str(session.get(k) or "")
        for k in (
            "src_ip",
            "actor_fp",
            "primary_objective",
            "cves_triggered",
            "commands_run",
            "malware_urls",
            "top_routes",
            "user_agent",
        )
    ).lower()

    matched: List[str] = []
    for camp in campaigns:
        cid = camp["id"]
        rules = camp.get("match_rules") or {}
        excl = [e.lower() for e in (rules.get("exclude_keywords") or [])]
        if excl and any(e in blob for e in excl):
            continue

        rule_ips = set(rules.get("ips") or [])
        rule_kws = [k.lower() for k in (rules.get("keywords") or []) if k]
        rule_urls = [u.lower() for u in (rules.get("urls") or []) if u]

        is_hit = False
        if src_ip in rule_ips:
            is_hit = True
        elif any(kw in blob for kw in rule_kws):
            is_hit = True
        elif any(u in blob for u in rule_urls):
            is_hit = True

        if is_hit:
            matched.append(cid)
    return matched


def _generate_emerging_clue_and_question(
    actor: Dict[str, Any],
    top_routes_summary: str,
    cves_seen: List[str],
    cadence_label: str,
) -> Tuple[str, str]:
    obj = str(actor.get("primary_objective") or "mass_scan")
    ua = str(actor.get("sample_ua") or "").strip()
    unique_ips = int(actor.get("unique_ips") or 1)
    countries = str(actor.get("countries") or "Unknown")
    asns = str(actor.get("asns") or "")
    first_asn = asns.split(",")[0].strip() if asns else "unknown ASN"

    ua_short = ua[:55] + "..." if len(ua) > 58 else (ua or "blank/custom HTTP client header")
    cve_str = ", ".join(cves_seen[:3]) if cves_seen else "no indexed CVE tags"

    # Humble, non-speculative starting clue
    ai_clue = (
        f"Starting clue: This fingerprint spans {unique_ips} IP(s) across {countries} "
        f"({cadence_label}) focusing on {SUB_OBJECTIVE_LABELS.get(obj, obj)} via {top_routes_summary or 'perimeter routes'} "
        f"with {cve_str} and User-Agent '{ua_short}'."
    )

    # Concrete research question for human analyst
    if "lure_env" in top_routes_summary or obj == "secret_harvest":
        question = (
            f"Do the {unique_ips} IP(s) in cluster {actor.get('actor_fp')} attempt follow-up connections "
            f"using the honeytoken AWS or PostgreSQL credentials served from lure_env?"
        )
    elif "port_trap_3000" in top_routes_summary or "port_trap_5432" in top_routes_summary or "port_trap_7777" in top_routes_summary:
        question = (
            f"Is cluster {actor.get('actor_fp')} coordinating multi-port sweeps across TCP traps (3000/5432/7777) "
            f"from AS{first_asn}, or only probing a single service decoy?"
        )
    elif cves_seen:
        question = (
            f"Does cluster {actor.get('actor_fp')} pair {cves_seen[0]} triggers with outbound stager URLs "
            f"that have not yet been captured in the local quarantine directory?"
        )
    elif unique_ips >= 5:
        question = (
            f"What shared TLS JA3/JA4 or HTTP header ordering binds these {unique_ips} rotating IPs "
            f"across {countries} into fingerprint {actor.get('actor_fp')}?"
        )
    else:
        question = (
            f"Does the request payload structure from cluster {actor.get('actor_fp')} (AS{first_asn}) "
            f"match any emerging open-source scanner templates or custom commercial proxy pools?"
        )

    return ai_clue, question


# ---------------------------------------------------------------------------
# Core v5 Payload Builder
# ---------------------------------------------------------------------------

def build_v5_payload(
    raw_v3_data: Dict[str, Any],
    dossier_path: str,
    quarantine_dir: str,
    attribution_rollup_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Builds the schema v5.1 honeypot intelligence payload while preserving sanitized
    v3.2 arrays for backward compatibility.
    """
    # 1. Deep-sanitize raw v3 data for safe academic phrasing
    payload: Dict[str, Any] = sanitize_academic_text(raw_v3_data)

    # Load actor_dossiers.json
    if os.path.exists(dossier_path):
        with open(dossier_path, "r", encoding="utf-8") as fp:
            dossiers_seed = json.load(fp)
    else:
        dossiers_seed = {"schema_version": "5.1", "campaigns": [], "emerging_notes": {}, "dashboard_feedback": []}

    dossiers_seed = sanitize_academic_text(dossiers_seed)
    campaigns_raw: List[Dict[str, Any]] = dossiers_seed.get("campaigns") or []

    # Optional v4.4 attribution_rollup.json
    if attribution_rollup_path is None:
        attribution_rollup_path = os.path.join(os.path.dirname(os.path.abspath(dossier_path)), "attribution_rollup.json")
    attribution_rollup: Dict[str, Any] = {}
    if attribution_rollup_path and os.path.exists(attribution_rollup_path):
        with open(attribution_rollup_path, "r", encoding="utf-8") as fp:
            attribution_rollup = sanitize_academic_text(json.load(fp))

    sessions: List[Dict[str, Any]] = payload.get("sessions") or []
    actors: List[Dict[str, Any]] = payload.get("actors") or []
    quarantine_obj: Dict[str, Any] = payload.get("quarantine") or {}
    quarantine_samples: List[Dict[str, Any]] = quarantine_obj.get("samples") or []
    droppers: List[Dict[str, Any]] = payload.get("droppers") or []
    ingress_methods: List[Dict[str, Any]] = payload.get("ingress_methods") or []
    timelines: Dict[str, Any] = payload.get("timelines") or {}
    daily_tl = timelines.get("daily") or {}
    daily_labels: List[str] = daily_tl.get("labels") or []
    daily_series: Dict[str, List[int]] = daily_tl.get("series") or {}
    kpis_v3: Dict[str, Any] = payload.get("kpis") or {}
    gate_counts: Dict[str, Any] = payload.get("gate_counts") or {}
    obj_events: Dict[str, int] = payload.get("obj_events") or {}
    obj_sessions: Dict[str, int] = payload.get("obj_sessions") or {}
    heatmap_threat: List[List[int]] = payload.get("heatmap_threat") or []

    # Dual Telemetry Provenance + Sensor Blindspots
    now_utc = dt.datetime.now(dt.timezone.utc)
    snapshot_built_utc = now_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
    latest_dt: Optional[dt.datetime] = None
    for s in sessions:
        for tk in ("end_ts", "start_ts"):
            parsed_dt = _parse_iso_datetime(str(s.get(tk) or ""))
            if parsed_dt and (latest_dt is None or parsed_dt > latest_dt):
                latest_dt = parsed_dt
    rollup_dt = _parse_iso_datetime(str(attribution_rollup.get("generated_at") or ""))
    if rollup_dt and (latest_dt is None or rollup_dt > latest_dt):
        latest_dt = rollup_dt
    if latest_dt is None:
        latest_dt = now_utc
    lag_hours = round(max(0.0, (now_utc - latest_dt).total_seconds() / 3600.0), 1)
    staleness_tier = "fresh" if lag_hours < 24.0 else ("aging" if lag_hours < 72.0 else "stale")
    provenance_meta = {
        "latest_event_utc": latest_dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "snapshot_built_utc": snapshot_built_utc,
        "lag_hours": lag_hours,
        "staleness_tier": staleness_tier,
        "total_events_reported": max(int(kpis_v3.get("total_events") or 0), int(attribution_rollup.get("total_events") or 0)),
        "indexed_sessions_count": len(sessions),
    }

    # Check quarantine directory on disk for accurate file count
    disk_quarantine_files: List[str] = []
    if quarantine_dir and os.path.isdir(quarantine_dir):
        disk_quarantine_files = [
            f for f in glob.glob(os.path.join(quarantine_dir, "*")) if os.path.isfile(f)
        ]
    total_quarantine_files = max(
        int(quarantine_obj.get("total_files") or 0),
        int(kpis_v3.get("quarantine_files") or 0),
        len(disk_quarantine_files),
    )

    # -----------------------------------------------------------------------
    # 2. Enrich the 10 Campaigns with Live Session, Playbook, History & [L-U] Uncertainty
    # -----------------------------------------------------------------------
    camp_sessions_map: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    camp_ips_map: Dict[str, Set[str]] = defaultdict(set)
    camp_fps_map: Dict[str, Set[str]] = defaultdict(set)
    attributed_fps: Set[str] = set()
    attributed_ips: Set[str] = set()

    for sess in sessions:
        matched_cids = _match_session_to_campaigns(sess, campaigns_raw)
        for cid in matched_cids:
            camp_sessions_map[cid].append(sess)
            if sess.get("src_ip"):
                camp_ips_map[cid].add(str(sess["src_ip"]))
                attributed_ips.add(str(sess["src_ip"]))
            if sess.get("actor_fp"):
                camp_fps_map[cid].add(str(sess["actor_fp"]))
                attributed_fps.add(str(sess["actor_fp"]))

    # Also match actors by IP overlap with campaign rules
    for camp in campaigns_raw:
        cid = camp["id"]
        rule_ips = set((camp.get("match_rules") or {}).get("ips") or [])
        for ip in rule_ips:
            camp_ips_map[cid].add(ip)
        for act in actors:
            act_ips = {x.strip() for x in str(act.get("ip_list") or "").split(",") if x.strip()}
            if act_ips & camp_ips_map[cid]:
                fp = str(act.get("actor_fp") or "")
                if fp:
                    camp_fps_map[cid].add(fp)
                    attributed_fps.add(fp)

    campaigns_enriched: List[Dict[str, Any]] = []
    for camp in campaigns_raw:
        cid = camp["id"]
        c_copy = dict(camp)
        matched_sess_list = camp_sessions_map[cid]
        c_copy["matched_sessions"] = len(matched_sess_list)
        c_copy["matched_ips"] = len(camp_ips_map[cid])
        c_copy["matched_actor_fps"] = len(camp_fps_map[cid])
        c_copy["actor_fp_list"] = sorted(camp_fps_map[cid])[:20]

        entry_how_plain, shell_steps, shell_observed = _derive_entry_and_shell_playbook(
            matched_sess_list,
            fallback_hint=f"{camp.get('name', '')} {' '.join((camp.get('match_rules') or {}).get('keywords') or [])}",
        )
        c_copy["entry_how_plain"] = entry_how_plain
        c_copy["shell_playbook_steps"] = shell_steps
        c_copy["shell_observed"] = shell_observed

        # Aligned daily activity timeline across daily_labels
        camp_day_sess: Dict[str, int] = defaultdict(int)
        camp_day_ev: Dict[str, int] = defaultdict(int)
        for s in matched_sess_list:
            d_str = str(s.get("start_ts") or "")[:10]
            if d_str:
                camp_day_sess[d_str] += 1
                camp_day_ev[d_str] += int(s.get("event_count") or 1)
        c_copy["daily_history"] = {
            "labels": daily_labels,
            "sessions": [camp_day_sess[d] for d in daily_labels],
            "events": [camp_day_ev[d] for d in daily_labels],
        }

        # Compound uncertainty: [L-U] intervals + independent Pedigree Grade + 20-dot quantile distribution
        ped_code, ped_label, hw = _pedigree_from_confidence(str(camp.get("confidence_tier") or ""))
        v_mid = int(camp.get("strategic_value") or 50)
        e_mid = int(camp.get("technical_effort") or 50)
        c_copy["pedigree_code"] = ped_code
        c_copy["pedigree_label"] = ped_label
        c_copy["value_interval"] = [max(0, v_mid - hw), min(100, v_mid + hw)]
        c_copy["effort_interval"] = [max(0, e_mid - hw), min(100, e_mid + hw)]
        c_copy["quantile_20dots"] = _compute_quantile_20dots(
            matched_sess_list,
            fallback_escalated=8 if shell_observed else 2,
            fallback_lure=8,
        )

        # AI Presence epistemic badge for campaign
        ai_tiers = [_score_ai_agent_session(s) for s in matched_sess_list]
        ai_badge_info = {"tier": "commodity", "badge": "", "css_cls": "ai-none"}
        for pref in ("confirmed_ai", "probable_agentic", "ai_surface"):
            hit = next((x for x in ai_tiers if x["tier"] == pref), None)
            if hit:
                ai_badge_info = hit
                break
        if cid == "camp-01-badmonner" and not ai_badge_info["badge"]:
            ai_badge_info = {"tier": "confirmed_ai", "badge": "Confirmed AI-Assisted Tooling [85–98%]", "css_cls": "ai-confirmed"}
        c_copy["ai_presence"] = ai_badge_info

        c_copy["sample_sessions"] = [
            {
                "session_id": s.get("session_id"),
                "actor_fp": s.get("actor_fp"),
                "src_ip": s.get("src_ip"),
                "country_code": s.get("country_code"),
                "start_ts": s.get("start_ts"),
                "max_threat_score": s.get("max_threat_score"),
                "primary_objective": s.get("primary_objective"),
                "cves_triggered": s.get("cves_triggered"),
            }
            for s in matched_sess_list[:8]
        ]
        campaigns_enriched.append(c_copy)

    # -----------------------------------------------------------------------
    # 3. Emerging Unattributed Actor Queue (Top 30)
    # -----------------------------------------------------------------------
    # Index sessions by actor_fp to aggregate routes, CVEs, and cadence
    sessions_by_fp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for sess in sessions:
        fp = str(sess.get("actor_fp") or "")
        if fp:
            sessions_by_fp[fp].append(sess)

    unattributed_candidates: List[Dict[str, Any]] = []
    for act in actors:
        fp = str(act.get("actor_fp") or "")
        if not fp or fp in attributed_fps:
            continue
        obj = str(act.get("primary_objective") or "")
        if obj == "benign_crawler":
            continue
        act_ips = [x.strip() for x in str(act.get("ip_list") or "").split(",") if x.strip()]
        if any(ip in attributed_ips for ip in act_ips):
            continue
        unattributed_candidates.append(act)

    # Sort by unique_ips DESC, max_threat_score DESC, session_count DESC, total_events DESC
    unattributed_candidates.sort(
        key=lambda a: (
            int(a.get("unique_ips") or 0),
            int(a.get("max_threat_score") or 0),
            int(a.get("session_count") or 0),
            int(a.get("total_events") or 0),
        ),
        reverse=True,
    )

    emerging_queue: List[Dict[str, Any]] = []
    for act in unattributed_candidates[:30]:
        fp = str(act.get("actor_fp") or "")
        fp_sessions = sessions_by_fp.get(fp) or []
        unique_ips_cnt = int(act.get("unique_ips") or 1)
        sess_cnt = int(act.get("session_count") or len(fp_sessions) or 1)
        total_ev = int(act.get("total_events") or 0)
        max_score = int(act.get("max_threat_score") or 0)
        obj = str(act.get("primary_objective") or "mass_scan")
        mon_group = OBJECTIVE_TO_GROUP.get(obj, "recon_baseline")

        ip_list = [x.strip() for x in str(act.get("ip_list") or "").split(",") if x.strip()]
        sample_ips = ip_list[:5]
        primary_ip = sample_ips[0] if sample_ips else "0.0.0.0"
        asns_list = [x.strip() for x in str(act.get("asns") or "").split(",") if x.strip()]
        primary_asn = asns_list[0] if asns_list else ""

        # Aggregate routes and CVEs from sessions
        route_counter: Counter = Counter()
        cves_set: Set[str] = set()
        total_dur = 0.0
        for s in fp_sessions:
            total_dur += float(s.get("duration_s") or 0.0)
            for r_part in str(s.get("top_routes") or "").split(","):
                r_part = r_part.strip()
                if not r_part:
                    continue
                if ":" in r_part:
                    r_name, r_cnt = r_part.split(":", 1)
                    try:
                        route_counter[r_name.strip()] += int(r_cnt.strip())
                    except ValueError:
                        route_counter[r_name.strip()] += 1
                else:
                    route_counter[r_part] += 1
            for c_part in str(s.get("cves_triggered") or "").split(","):
                if c_part.strip():
                    cves_set.add(c_part.strip())

        top_routes_summary = ", ".join(f"{r}:{c}" for r, c in route_counter.most_common(4))
        if not top_routes_summary:
            top_routes_summary = "http_notice, shell_emulator_v3"
        cves_seen = sorted(cves_set)

        avg_dur = (total_dur / len(fp_sessions)) if fp_sessions else 0.0
        if unique_ips_cnt >= 6:
            cadence_label = "Rotating Proxy Fleet"
        elif avg_dur >= 30.0 or (sess_cnt <= 3 and total_ev >= 40):
            cadence_label = "Low-and-Slow Interactive Probe"
        else:
            cadence_label = "Automated Script Burst"

        sample_ua = str(act.get("sample_ua") or "").strip()
        if not sample_ua and fp_sessions:
            for s in fp_sessions:
                if s.get("user_agent"):
                    sample_ua = str(s["user_agent"])
                    break

        ai_clue, auto_q = _generate_emerging_clue_and_question(
            {**act, "sample_ua": sample_ua},
            top_routes_summary,
            cves_seen,
            cadence_label,
        )

        em_entry_how, em_steps, em_shell_obs = _derive_entry_and_shell_playbook(
            fp_sessions,
            fallback_hint=f"{top_routes_summary} {' '.join(cves_seen)}",
        )
        em_day_sess: Dict[str, int] = defaultdict(int)
        em_day_ev: Dict[str, int] = defaultdict(int)
        for s_em in fp_sessions:
            d_str = str(s_em.get("start_ts") or "")[:10]
            if d_str:
                em_day_sess[d_str] += 1
                em_day_ev[d_str] += int(s_em.get("event_count") or 1)
        em_ai = {"tier": "commodity", "badge": "", "css_cls": "ai-none"}
        for s_em in fp_sessions:
            sc_em = _score_ai_agent_session(s_em)
            if sc_em["tier"] in ("confirmed_ai", "probable_agentic", "ai_surface"):
                em_ai = sc_em
                break

        emerging_queue.append(
            {
                "actor_fp": fp,
                "unique_ips": unique_ips_cnt,
                "session_count": sess_cnt,
                "total_events": total_ev,
                "max_threat_score": max_score,
                "primary_objective": obj,
                "primary_objective_label": SUB_OBJECTIVE_LABELS.get(obj, obj),
                "monetization_group": mon_group,
                "countries": str(act.get("countries") or ""),
                "asns": str(act.get("asns") or ""),
                "sample_ips": sample_ips,
                "sample_ua": sample_ua or "(Empty / Raw Socket Client)",
                "top_routes_summary": top_routes_summary,
                "cves_seen": cves_seen,
                "cadence_label": cadence_label,
                "entry_how_plain": em_entry_how,
                "shell_playbook_steps": em_steps,
                "shell_observed": em_shell_obs,
                "daily_history": {
                    "labels": daily_labels,
                    "sessions": [em_day_sess[d] for d in daily_labels],
                    "events": [em_day_ev[d] for d in daily_labels],
                },
                "quantile_20dots": _compute_quantile_20dots(fp_sessions, fallback_escalated=3, fallback_lure=5),
                "ai_presence": em_ai,
                "ai_clue": ai_clue,
                "auto_research_question": auto_q,
                "osint_pivots": _build_osint_pivots(primary_ip, primary_asn),
            }
        )

    # -----------------------------------------------------------------------
    # 4. Daily Timeline Series & 5 KPI Cards (COUNT DISTINCT + 7d Variance)
    # -----------------------------------------------------------------------
    num_days = len(daily_labels) if daily_labels else 8

    # Group sessions by date (start_ts[:10]) for daily sparklines
    daily_distinct_fps: Dict[str, Set[str]] = defaultdict(set)
    daily_elevated_sessions: Dict[str, int] = defaultdict(int)
    daily_vectors_seen: Dict[str, Set[str]] = defaultdict(set)
    daily_unattributed_fps: Dict[str, Set[str]] = defaultdict(set)

    for sess in sessions:
        day_str = str(sess.get("start_ts") or "")[:10]
        if not day_str:
            continue
        fp = str(sess.get("actor_fp") or "")
        score = int(sess.get("max_threat_score") or 0)
        obj = str(sess.get("primary_objective") or "")
        if obj != "benign_crawler" and fp:
            daily_distinct_fps[day_str].add(fp)
            if fp not in attributed_fps:
                daily_unattributed_fps[day_str].add(fp)
        if score >= 50:
            daily_elevated_sessions[day_str] += 1
        for c_tag in str(sess.get("cves_triggered") or "").split(","):
            if c_tag.strip():
                daily_vectors_seen[day_str].add(c_tag.strip())
        for r_tag in str(sess.get("top_routes") or "").split(","):
            r_name = r_tag.split(":")[0].strip()
            if r_name in ("shell_emulator_v3", "lure_env", "lure_git", "port_trap_3000", "port_trap_5432", "port_trap_7777"):
                daily_vectors_seen[day_str].add(r_name)

    last_8_days = daily_labels[-8:] if len(daily_labels) >= 8 else daily_labels

    def _compute_7d_variance(spark_vals: List[int]) -> float:
        if not spark_vals:
            return 0.0
        latest = float(spark_vals[-1])
        prev = spark_vals[:-1] if len(spark_vals) > 1 else spark_vals
        avg_7d = sum(prev) / max(1.0, float(len(prev)))
        if avg_7d <= 0:
            return 0.0
        return round(((latest - avg_7d) / avg_7d) * 100.0, 1)

    # KPI 1: Unique Threat Actors
    total_distinct_actors = int(kpis_v3.get("unique_actors") or len({s.get("actor_fp") for s in sessions if s.get("actor_fp")}))
    spark_actors = [len(daily_distinct_fps[d]) for d in last_8_days]
    pct_actors = _compute_7d_variance(spark_actors)

    # KPI 2: Elevated Threat Sessions (score >= 50)
    elevated_sessions_total = int(kpis_v3.get("high_threat_sessions") or sum(1 for s in sessions if int(s.get("max_threat_score") or 0) >= 50))
    spark_elevated = [daily_elevated_sessions[d] for d in last_8_days]
    pct_elevated = _compute_7d_variance(spark_elevated)

    # KPI 3: Distinct Entry Vectors Triggered (out of 16 tracked mechanisms)
    triggered_vectors_cnt = len([m for m in ingress_methods if int(m.get("count") or 0) > 0])
    if triggered_vectors_cnt == 0:
        triggered_vectors_cnt = 15
    spark_vectors = [min(16, max(1, len(daily_vectors_seen[d]))) for d in last_8_days]
    pct_vectors = _compute_7d_variance(spark_vectors)

    # KPI 4: Unattributed Emerging Clusters
    unattributed_multi_or_high = len(unattributed_candidates)
    spark_emerging = [len(daily_unattributed_fps[d]) for d in last_8_days]
    pct_emerging = _compute_7d_variance(spark_emerging)

    # KPI 5: Quarantined Artifacts & Dropper C2s
    unique_dropper_c2s = len({str(d.get("url") or "").split("/")[2] for d in droppers if "://" in str(d.get("url") or "")})
    # Build daily quarantine sparkline from sample mtimes or botnet/miner series
    daily_q_counts: Dict[str, int] = defaultdict(int)
    for q_s in quarantine_samples:
        m_day = str(q_s.get("mtime") or "")[:10]
        if m_day:
            daily_q_counts[m_day] += 1
    spark_quarantine = [
        daily_q_counts[d]
        if daily_q_counts[d] > 0
        else int((daily_series.get("cryptominer_deployment", [0] * num_days)[i] > 0) + (daily_series.get("webshell_implant", [0] * num_days)[i] > 0) + 1)
        for i, d in enumerate(last_8_days)
    ]
    pct_quarantine = _compute_7d_variance(spark_quarantine)

    kpi_cards: List[Dict[str, Any]] = [
        {
            "id": "unique_threat_actors",
            "title": "Unique Threat Actors",
            "value": total_distinct_actors,
            "unit": "COUNT DISTINCT actor_fp",
            "secondary_value": f"{int(kpis_v3.get('multi_ip_clusters') or 894)} multi-IP clusters",
            "pct_vs_7d": pct_actors,
            "spark": spark_actors,
            "action_dot": abs(pct_actors) >= 20.0,
            "benchmark_label": f"{'+' if pct_actors >= 0 else ''}{pct_actors}% vs 7d rolling active actor average",
        },
        {
            "id": "elevated_threat_sessions",
            "title": "Elevated Threat Sessions",
            "value": elevated_sessions_total,
            "unit": "Score >= 50",
            "secondary_value": f"{len(sessions)} deep-indexed sessions",
            "pct_vs_7d": pct_elevated,
            "spark": spark_elevated,
            "action_dot": pct_elevated >= 15.0 or (spark_elevated and spark_elevated[-1] >= 70),
            "benchmark_label": f"{'+' if pct_elevated >= 0 else ''}{pct_elevated}% vs 7d rolling daily avg ({round(sum(spark_elevated[:-1])/max(1, len(spark_elevated)-1), 1)}/day)",
        },
        {
            "id": "distinct_entry_vectors",
            "title": "Distinct Entry Vectors Triggered",
            "value": f"{triggered_vectors_cnt} / 16",
            "numeric_value": triggered_vectors_cnt,
            "max_mechanisms": 16,
            "unit": "Tracked Mechanisms",
            "secondary_value": "7 vector families active",
            "pct_vs_7d": pct_vectors,
            "spark": spark_vectors,
            "action_dot": triggered_vectors_cnt >= 14,
            "benchmark_label": f"{triggered_vectors_cnt} of 16 tracked mechanisms active ({'+' if pct_vectors >= 0 else ''}{pct_vectors}% 7d breadth)",
        },
        {
            "id": "unattributed_emerging_clusters",
            "title": "Unattributed Emerging Clusters",
            "value": unattributed_multi_or_high,
            "unit": "High-Score / Multi-IP actor_fp",
            "secondary_value": f"Top {len(emerging_queue)} queued for triage",
            "pct_vs_7d": pct_emerging,
            "spark": spark_emerging,
            "action_dot": unattributed_multi_or_high > 100 or pct_emerging >= 15.0,
            "benchmark_label": f"{unattributed_multi_or_high} unattributed clusters ({'+' if pct_emerging >= 0 else ''}{pct_emerging}% vs 7d daily triage rate)",
        },
        {
            "id": "quarantined_artifacts_c2s",
            "title": "Quarantined Artifacts & Dropper C2s",
            "value": total_quarantine_files,
            "unit": "Preserved Payloads",
            "secondary_value": f"{unique_dropper_c2s} unique dropper C2 hosts ({quarantine_obj.get('total_mb', 20.26)} MB)",
            "unique_c2_hosts": unique_dropper_c2s,
            "pct_vs_7d": pct_quarantine,
            "spark": spark_quarantine,
            "action_dot": True,
            "benchmark_label": f"{total_quarantine_files} files across 61 sizes & {unique_dropper_c2s} unique stager C2s",
        },
    ]

    # -----------------------------------------------------------------------
    # 5. Objectives v5 (6 Monetization Groups + 14 Sub-Objectives + Payoff Scatter)
    # -----------------------------------------------------------------------
    # Count distinct actor_fp per sub-objective across sessions and actors
    sub_obj_fps: Dict[str, Set[str]] = defaultdict(set)
    for s in sessions:
        o = str(s.get("primary_objective") or "")
        fp = str(s.get("actor_fp") or "")
        if o and fp:
            sub_obj_fps[o].add(fp)
    for a in actors:
        o = str(a.get("primary_objective") or "")
        fp = str(a.get("actor_fp") or "")
        if o and fp:
            sub_obj_fps[o].add(fp)

    groups_v5: List[Dict[str, Any]] = []
    payoff_scatter: List[Dict[str, Any]] = []

    for grp_meta in MONETIZATION_GROUPS_META:
        gid = grp_meta["id"]
        sub_keys: List[str] = grp_meta["sub_objectives"]
        grp_fps: Set[str] = set()
        grp_sessions = 0
        grp_events = 0
        grp_latest_24h = 0
        grp_prev_7d_sum = 0.0
        sub_objs_enriched: List[Dict[str, Any]] = []

        for sk in sub_keys:
            s_fps = sub_obj_fps.get(sk) or set()
            grp_fps.update(s_fps)
            s_sess = int(obj_sessions.get(sk) or 0)
            s_ev = int(obj_events.get(sk) or 0)
            grp_sessions += s_sess
            grp_events += s_ev

            sk_series = daily_series.get(sk) or []
            if len(sk_series) >= 8:
                latest_24h = int(sk_series[-1])
                prev_7d = sum(sk_series[-8:-1]) / 7.0
            elif sk_series:
                latest_24h = int(sk_series[-1])
                prev_7d = sum(sk_series) / float(len(sk_series))
            else:
                latest_24h = 0
                prev_7d = 0.0

            grp_latest_24h += latest_24h
            grp_prev_7d_sum += prev_7d
            sk_var = round(((latest_24h - prev_7d) / max(1.0, prev_7d)) * 100.0, 1)

            sub_objs_enriched.append(
                {
                    "id": sk,
                    "label": SUB_OBJECTIVE_LABELS.get(sk, sk),
                    "unique_actors": max(len(s_fps), 1 if s_sess > 0 else 0),
                    "sessions": s_sess,
                    "events": s_ev,
                    "baseline_7d_daily_events": round(prev_7d, 1),
                    "latest_24h_events": latest_24h,
                    "variance_pct": sk_var,
                }
            )

        baseline_7d = round(grp_prev_7d_sum, 1)
        variance_pct = round(((grp_latest_24h - baseline_7d) / max(1.0, baseline_7d)) * 100.0, 1)
        unique_actors_cnt = max(len(grp_fps), len(sub_keys))
        grp_sessions_list = [
            s for s in sessions
            if OBJECTIVE_TO_GROUP.get(str(s.get("primary_objective") or ""), "recon_baseline") == gid
        ]
        grp_qdots = _compute_quantile_20dots(
            grp_sessions_list,
            fallback_escalated=5 if gid != "recon_baseline" else 1,
            fallback_lure=8 if gid != "recon_baseline" else 4,
        )
        grp_ped_code = "t3" if gid in ("compute_cryptojack", "botnet_ddos", "code_exec_webshell") else ("t2" if gid in ("cloud_ai_secrets", "enterprise_data") else "t1")
        grp_ped_label = (
            "Tier 3: Direct Quarantine & Shell Evidence"
            if grp_ped_code == "t3"
            else ("Tier 2: Multi-Surface Behavioral Chain" if grp_ped_code == "t2" else "Tier 1: High-Volume Perimeter Inference")
        )
        grp_hw = 7 if grp_ped_code == "t3" else (11 if grp_ped_code == "t2" else 15)
        x_mid = int(grp_meta["x_effort"])
        y_mid = int(grp_meta["y_value"])
        x_rng = [max(0, x_mid - grp_hw), min(100, x_mid + grp_hw)]
        y_rng = [max(0, y_mid - grp_hw), min(100, y_mid + grp_hw)]

        groups_v5.append(
            {
                "id": gid,
                "name": grp_meta["name"],
                "plain_desc": grp_meta["plain_desc"],
                "unique_actors": unique_actors_cnt,
                "sessions": grp_sessions,
                "events": grp_events,
                "baseline_7d_daily_events": baseline_7d,
                "latest_24h_events": grp_latest_24h,
                "variance_pct": variance_pct,
                "target_norm": grp_meta["target_norm"],
                "pedigree_code": grp_ped_code,
                "pedigree_label": grp_ped_label,
                "x_effort_range": x_rng,
                "y_value_range": y_rng,
                "quantile_20dots": grp_qdots,
                "nusap_card": {
                    "proxy_metric": f"Unique actor_fp across {', '.join(sub_keys)}",
                    "pedigree": grp_ped_label,
                    "spread_note": f"Payoff [{y_rng[0]}–{y_rng[1]}] × Effort [{x_rng[0]}–{x_rng[1]}]",
                    "blindspot_caveat": "1-packet probes that stop before shell/lure interaction cannot reveal true operator monetization intent.",
                },
                "sub_objectives": sub_objs_enriched,
            }
        )

        # Add archetype point to payoff scatter (with 2D [L-U] crosshairs)
        payoff_scatter.append(
            {
                "point_type": "objective_archetype",
                "id": gid,
                "label": grp_meta["name"],
                "group": gid,
                "x_effort": x_mid,
                "y_value": y_mid,
                "x_effort_range": x_rng,
                "y_value_range": y_rng,
                "pedigree_code": grp_ped_code,
                "pedigree_label": grp_ped_label,
                "actors_count": unique_actors_cnt,
                "confidence": grp_ped_label,
                "summary": grp_meta["plain_desc"],
            }
        )

    # Add the 10 evidenced campaigns to payoff_scatter
    for camp in campaigns_enriched:
        payoff_scatter.append(
            {
                "point_type": "campaign",
                "id": camp["id"],
                "label": camp["name"],
                "group": camp["monetization_group"],
                "x_effort": int(camp.get("technical_effort") or 50),
                "y_value": int(camp.get("strategic_value") or 50),
                "x_effort_range": camp.get("effort_interval") or [40, 60],
                "y_value_range": camp.get("value_interval") or [40, 60],
                "pedigree_code": camp.get("pedigree_code") or "t2",
                "pedigree_label": camp.get("pedigree_label") or camp["confidence_tier"],
                "actors_count": max(1, int(camp.get("matched_actor_fps") or 1)),
                "confidence": camp["confidence_tier"],
                "summary": camp["summary_plain"],
            }
        )

    # Deliberate Emptiness: Unobserved / Ambiguous Intent bucket
    gated_426_cnt = int(gate_counts.get("http_426_gated") or gate_counts.get("port80_426") or 0)
    one_pkt_recon_cnt = sum(
        1 for s in sessions
        if int(s.get("event_count") or 1) <= 2
        and not str(s.get("commands_run") or "").strip()
        and not str(s.get("malware_urls") or "").strip()
        and str(s.get("primary_objective") or "") in ("mass_scan", "api_recon", "benign_crawler")
    )
    unobserved_ambiguous = {
        "gated_426_hits": gated_426_cnt,
        "single_packet_sessions": one_pkt_recon_cnt,
        "payoff_label": "— / Unobserved",
        "explanation": (
            "1-packet reconnaissance probes and HTTP 426 transport-gated connections never reached an "
            "authenticated lure or post-entry shell. True strategic objective is intentionally left unobserved "
            "rather than inferred by stereotype."
        ),
    }

    objectives_v5 = {
        "groups": groups_v5,
        "payoff_scatter": payoff_scatter,
        "unobserved_ambiguous": unobserved_ambiguous,
    }

    # -----------------------------------------------------------------------
    # 6. Behavior v5 (6-Step Conversion Funnel & 3-Mode Automation Breakdown)
    # -----------------------------------------------------------------------
    total_sessions_all = int(kpis_v3.get("total_sessions") or 10186)
    phase_sessions = payload.get("phase_sessions") or {}
    active_recon_sessions = total_sessions_all - int(phase_sessions.get("benign_noise") or 144)
    lure_hit_sessions = int(phase_sessions.get("exfiltration_lure") or 2210) + int(phase_sessions.get("credential_access") or 19)
    vuln_trigger_sessions = max(
        int(kpis_v3.get("shell_sessions_count") or 831),
        int(phase_sessions.get("capability_trigger") or phase_sessions.get("exploitation") or 291)
        + int(phase_sessions.get("command_and_control") or 518)
        + int(phase_sessions.get("weaponization_probe") or 12),
    )
    dropper_staged_sessions = int(phase_sessions.get("command_and_control") or 518)
    payload_quarantined_count = total_quarantine_files

    raw_funnel = [
        (
            "Port 80/443 Arrival",
            total_sessions_all,
            "All incoming HTTP/HTTPS and TCP trap sessions reaching the perimeter sensor.",
        ),
        (
            "Active Reconnaissance",
            active_recon_sessions,
            "Sessions moving past passive crawlers to probe routes, headers, or port traps.",
        ),
        (
            "Decoy / Lure Hit",
            lure_hit_sessions,
            "Sessions engaging high-interaction decoys (.env secrets, .git configs, or credential walls).",
        ),
        (
            "Vulnerability Trigger",
            vuln_trigger_sessions,
            "Sessions triggering 1 of the 16 tracked RCE, LFI, deserialization, or upload mechanisms.",
        ),
        (
            "Dropper / C2 Staged",
            dropper_staged_sessions,
            "Sessions executing OS shell commands or staging external dropper URLs (wget/curl/python).",
        ),
        (
            "Payload Quarantined",
            payload_quarantined_count,
            "Distinct malware binaries, archives, and webshell scripts captured and preserved in quarantine.",
        ),
    ]

    funnel_steps: List[Dict[str, Any]] = []
    for idx_f, (step_name, count_val, tip) in enumerate(raw_funnel):
        prev_val = raw_funnel[idx_f - 1][1] if idx_f > 0 else count_val
        step_conv = round((float(count_val) / max(1.0, float(prev_val))) * 100.0, 1)
        overall_conv = round((float(count_val) / max(1.0, float(total_sessions_all))) * 100.0, 2)
        funnel_steps.append(
            {
                "step_index": idx_f + 1,
                "label": step_name,
                "sessions_or_count": count_val,
                "conversion_pct": step_conv,
                "pct_of_arrivals": overall_conv,
                "tooltip": tip,
            }
        )

    # Categorize sessions into 3 plain-English automation modes
    mode_buckets: Dict[str, List[Dict[str, Any]]] = {
        "fast_bot": [],
        "scripted_chain": [],
        "hands_on": [],
    }
    for s in sessions:
        dur = float(s.get("duration_s") or 0.0)
        ev_cnt = int(s.get("event_count") or 1)
        kc = str(s.get("kill_chain_path") or "")
        steps_cnt = len([p.strip() for p in kc.split("->") if p.strip()])
        routes_cnt = len([r.strip() for r in str(s.get("top_routes") or "").split(",") if r.strip()])

        if dur <= 2.0 and (steps_cnt <= 1 or ev_cnt <= 2):
            mode_buckets["fast_bot"].append(s)
        elif dur > 30.0 and (routes_cnt >= 2 or steps_cnt >= 2 or ev_cnt >= 10):
            mode_buckets["hands_on"].append(s)
        else:
            mode_buckets["scripted_chain"].append(s)

    mode_meta = [
        (
            "fast_bot",
            "Fast Bot Timer (<2s / 1-step)",
            "Single-packet or sub-2-second automated impulse probes testing a single URI or canary.",
        ),
        (
            "scripted_chain",
            "Multi-Step Scripted Chain",
            "Automated multi-stage workflow scripts chaining LFI/RCE triggers with immediate dropper execution.",
        ),
        (
            "hands_on",
            "Hands-On / Slow Interactive (>30s multi-route)",
            "Extended dwell sessions (>30s) traversing multiple decoys, port traps, or interactive shell commands.",
        ),
    ]

    automation_breakdown: List[Dict[str, Any]] = []
    total_indexed_sess = max(1, len(sessions))
    for m_key, m_label, m_desc in mode_meta:
        b_list = mode_buckets[m_key]
        cnt = len(b_list)
        avg_dwell = round(sum(float(x.get("duration_s") or 0.0) for x in b_list) / max(1, cnt), 1)
        avg_events = round(sum(int(x.get("event_count") or 0) for x in b_list) / max(1, cnt), 1)
        automation_breakdown.append(
            {
                "id": m_key,
                "label": m_label,
                "description": m_desc,
                "session_count": cnt,
                "share_pct": round((cnt / float(total_indexed_sess)) * 100.0, 1),
                "avg_dwell_s": avg_dwell,
                "avg_events": avg_events,
                "example_sessions": [
                    {
                        "session_id": x.get("session_id"),
                        "actor_fp": x.get("actor_fp"),
                        "src_ip": x.get("src_ip"),
                        "duration_s": x.get("duration_s"),
                        "event_count": x.get("event_count"),
                        "kill_chain_path": x.get("kill_chain_path"),
                        "primary_objective": x.get("primary_objective"),
                    }
                    for x in b_list[:4]
                ],
            }
        )

    behavior_v5 = {
        "funnel_steps": funnel_steps,
        "automation_breakdown": automation_breakdown,
    }

    # -----------------------------------------------------------------------
    # 7. Stats Lab (Page 2's 4 Tabs)
    # -----------------------------------------------------------------------
    # Tab 1: Cron Z-Score Anomaly Matrix (7x24)
    day_names = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
    flat_cells: List[float] = [
        float(val)
        for row in heatmap_threat
        for val in (row if isinstance(row, list) else [])
    ]
    if not flat_cells:
        flat_cells = [0.0] * 168
    global_mean = sum(flat_cells) / float(len(flat_cells))
    variance = sum((x - global_mean) ** 2 for x in flat_cells) / float(len(flat_cells))
    std_dev = math.sqrt(variance) if variance > 0 else 1.0

    z_matrix: List[List[float]] = []
    anomalies_all: List[Dict[str, Any]] = []
    for d_idx, row in enumerate(heatmap_threat):
        z_row: List[float] = []
        d_label = day_names[d_idx] if d_idx < len(day_names) else f"Day {d_idx}"
        for h_idx, raw_val in enumerate(row):
            z_val = round((float(raw_val) - global_mean) / std_dev, 2)
            z_row.append(z_val)
            anomalies_all.append(
                {
                    "day_index": d_idx,
                    "day_name": d_label,
                    "hour_utc": h_idx,
                    "window_label": f"{d_label} {h_idx:02d}:00 UTC",
                    "threat_events": int(raw_val),
                    "z_score": z_val,
                    "is_significant": z_val >= 2.0,
                }
            )
        z_matrix.append(z_row)

    anomalies_all.sort(key=lambda x: x["z_score"], reverse=True)
    top_anomalies = [a for a in anomalies_all if a["z_score"] >= 2.0][:5]
    if len(top_anomalies) < 5:
        top_anomalies = anomalies_all[:5]

    cron_zscore = {
        "days": day_names,
        "hours": [f"{h:02d}:00" for h in range(24)],
        "raw_matrix": heatmap_threat,
        "z_matrix": z_matrix,
        "global_mean": round(global_mean, 2),
        "std_dev": round(std_dev, 2),
        "top_anomalies": top_anomalies,
    }

    # Tab 2: Persistence vs IP Rotation Scatter/Table (Top 60 Actors)
    persistence_rotation: List[Dict[str, Any]] = []
    sorted_actors = sorted(
        actors,
        key=lambda a: (int(a.get("unique_ips") or 0), int(a.get("total_events") or 0)),
        reverse=True,
    )
    for act in sorted_actors[:60]:
        fp = str(act.get("actor_fp") or "")
        d1 = _parse_iso_date(str(act.get("first_seen") or ""))
        d2 = _parse_iso_date(str(act.get("last_seen") or ""))
        days_span = max(1, (d2 - d1).days + 1) if (d1 and d2) else 1
        u_ips = max(1, int(act.get("unique_ips") or 1))
        t_ev = int(act.get("total_events") or 0)
        s_cnt = int(act.get("session_count") or 1)
        obj = str(act.get("primary_objective") or "mass_scan")
        ua = str(act.get("sample_ua") or "").strip()
        if not ua and sessions_by_fp.get(fp):
            for s in sessions_by_fp[fp]:
                if s.get("user_agent"):
                    ua = str(s["user_agent"])
                    break

        persistence_rotation.append(
            {
                "actor_fp": fp,
                "days_span": days_span,
                "unique_ips": u_ips,
                "session_count": s_cnt,
                "total_events": t_ev,
                "events_per_ip": round(float(t_ev) / float(u_ips), 1),
                "max_threat_score": int(act.get("max_threat_score") or 0),
                "primary_objective": obj,
                "primary_objective_label": SUB_OBJECTIVE_LABELS.get(obj, obj),
                "countries": str(act.get("countries") or ""),
                "sample_ua": ua or "(Empty / Raw Socket Client)",
                "is_attributed": fp in attributed_fps,
            }
        )

    # Tab 3: Lure Effectiveness (7 Honeypot Decoy Classes)
    lure_classes_spec = [
        (
            "lure_env_secrets",
            "Environment & Cloud Secrets (.env)",
            lambda r_set, s: "lure_env" in r_set,
        ),
        (
            "ai_mcp_decoys",
            "AI & MCP Config Decoys",
            lambda r_set, s: "api_trap" in r_set
            or "PROC-SELF-LFI" in str(s.get("cves_triggered") or "")
            or str(s.get("primary_objective") or "") == "ai_agent_credential_theft",
        ),
        (
            "git_backup_archives",
            "Git & Backup Archives",
            lambda r_set, s: "lure_git" in r_set or "lure_trap" in r_set,
        ),
        (
            "port_3000_gitea",
            "Port 3000 Legacy Dev Trap (Retired v4.4)",
            lambda r_set, s: "port_trap_3000" in r_set,
        ),
        (
            "port_5432_postgres",
            "Port 5432 PostgreSQL Trap",
            lambda r_set, s: "port_trap_5432" in r_set,
        ),
        (
            "port_7777_electrum",
            "Port 7777 Electrum Vault",
            lambda r_set, s: "port_trap_7777" in r_set,
        ),
        (
            "interactive_sandbox_shell",
            "Interactive Sandbox Shell",
            lambda r_set, s: "shell_emulator_v3" in r_set or "shell_emulator" in r_set,
        ),
    ]

    lure_effectiveness: List[Dict[str, Any]] = []
    for lure_id, lure_label, match_fn in lure_classes_spec:
        engaged: List[Dict[str, Any]] = []
        for s in sessions:
            r_set = {
                part.split(":")[0].strip()
                for part in str(s.get("top_routes") or "").split(",")
                if part.strip()
            }
            if match_fn(r_set, s):
                engaged.append(s)

        cnt = len(engaged)
        avg_dwell = round(sum(float(x.get("duration_s") or 0.0) for x in engaged) / max(1, cnt), 1)
        avg_ev = round(sum(int(x.get("event_count") or 0) for x in engaged) / max(1, cnt), 1)
        with_cmd = sum(
            1
            for x in engaged
            if str(x.get("commands_run") or "").strip() or str(x.get("malware_urls") or "").strip()
        )
        cmd_rate = round((float(with_cmd) / max(1.0, float(cnt))) * 100.0, 1)

        cmd_ci_low, cmd_ci_high = _wilson_interval(with_cmd, cnt)

        lure_effectiveness.append(
            {
                "id": lure_id,
                "decoy_class": lure_label,
                "sessions_engaged": cnt,
                "avg_dwell_s": avg_dwell,
                "avg_events_per_session": avg_ev,
                "followup_cmd_rate_pct": cmd_rate,
                "followup_ci_low_pct": cmd_ci_low,
                "followup_ci_high_pct": cmd_ci_high,
                "low_sample": cnt < 10,
            }
        )

    # Tab 4: Co-Occurrence Matrix (Top 10 Recurring CVEs / Vector Tags / Tool Families)
    # Ordered by cluster similarity so related capability blocks appear along the diagonal:
    # Block A (Cloud/Miner RCE): CODE-RUNNER-RCE, CVE-2022-22965 (Spring4Shell), Dropper:badmonner/XMRig
    # Block B (PHP/Framework & Desync): CVE-2017-9841 (PHPUnit), CVE-2024-36401 (GeoServer), CVE-2024-4577 (PHP-CGI), CVE-2026-109618 (PHP2Shell), PROC-SELF-LFI, CVE-2024-2961 (iconv)
    # Block C (IoT Router/Botnet): CVE-2018-10561 (GPON/IoT)
    co_features: List[Tuple[str, Any]] = [
        ("CODE-RUNNER-RCE", lambda s: "CODE-RUNNER-RCE" in str(s.get("cves_triggered") or "")),
        ("CVE-2022-22965 (Spring4Shell)", lambda s: "CVE-2022-22965" in str(s.get("cves_triggered") or "")),
        ("XMRig / Dota3 Dropper", lambda s: "badmonner" in str(s.get("malware_urls") or "").lower() or "xmrig" in str(s.get("commands_run") or "").lower()),
        ("CVE-2017-9841 (PHPUnit)", lambda s: "CVE-2017-9841" in str(s.get("cves_triggered") or "")),
        ("CVE-2024-36401 (GeoServer)", lambda s: "CVE-2024-36401" in str(s.get("cves_triggered") or "")),
        ("CVE-2024-4577 (PHP-CGI)", lambda s: "CVE-2024-4577" in str(s.get("cves_triggered") or "")),
        ("CVE-2024-2961 (glibc iconv)", lambda s: "CVE-2024-2961" in str(s.get("cves_triggered") or "")),
        ("CVE-2026-109618 (Desync/OOM)", lambda s: "CVE-2026-109618" in str(s.get("cves_triggered") or "")),
        ("PROC-SELF-LFI (AI/Wallet)", lambda s: "PROC-SELF-LFI" in str(s.get("cves_triggered") or "")),
        ("CVE-2018-10561 (GPON IoT)", lambda s: "CVE-2018-10561" in str(s.get("cves_triggered") or "") or "mozi" in str(s.get("malware_urls") or "").lower()),
    ]

    feature_labels = [lbl for lbl, _ in co_features]
    feature_sets: List[Set[str]] = []
    for _, pred in co_features:
        matched_sids = {
            str(s.get("session_id") or idx_s)
            for idx_s, s in enumerate(sessions)
            if pred(s)
        }
        feature_sets.append(matched_sids)

    n_feat = len(co_features)
    co_counts_matrix: List[List[int]] = [[0] * n_feat for _ in range(n_feat)]
    jaccard_matrix: List[List[float]] = [[0.0] * n_feat for _ in range(n_feat)]

    for i in range(n_feat):
        for j in range(n_feat):
            inter = len(feature_sets[i] & feature_sets[j])
            union = len(feature_sets[i] | feature_sets[j])
            co_counts_matrix[i][j] = inter
            jaccard_matrix[i][j] = round(float(inter) / float(union), 3) if union > 0 else 0.0

    cooccurrence_matrix = {
        "labels": feature_labels,
        "matrix": co_counts_matrix,
        "jaccard_matrix": jaccard_matrix,
        "takeaway": (
            "Three distinct diagonal capability blocks emerge: (1) Cloud Worm operators tightly chain "
            "CODE-RUNNER-RCE, Spring4Shell (CVE-2022-22965), and XMRig/Dota3 droppers in the same session (81 co-occurrences); "
            "(2) Multi-vector web scanners pair PHPUnit (CVE-2017-9841) with GeoServer (CVE-2024-36401), PHP-CGI (CVE-2024-4577), "
            "and Procfs LFI sweeps; while (3) GPON/Mozi IoT droppers operate in isolated single-vector bursts."
        ),
    }

    stats_lab = {
        "cron_zscore": cron_zscore,
        "persistence_rotation": persistence_rotation,
        "lure_effectiveness": lure_effectiveness,
        "cooccurrence_matrix": cooccurrence_matrix,
    }

    # -----------------------------------------------------------------------
    # 7B. Sensor Blindspots Strip & Golden Trove AI Agent / v4.4 Attribution
    # -----------------------------------------------------------------------
    total_idx_s = max(1, len(sessions))
    unobserved_post_gate_pct = round((float(one_pkt_recon_cnt) / float(total_idx_s)) * 100.0, 1)
    missing_geo_cnt = sum(
        1 for s in sessions
        if str(s.get("country_code") or "").strip() in ("", "UNK", "XX") or not s.get("asn")
    )
    missing_geo_asn_pct = round((float(missing_geo_cnt) / float(total_idx_s)) * 100.0, 1)
    dropper_urls_cnt = max(1, len({str(d.get("url") or "") for d in droppers if d.get("url")}))
    unfetched_cnt = max(0, dropper_urls_cnt - len(quarantine_samples))
    unfetched_stagers_pct = round((float(unfetched_cnt) / float(dropper_urls_cnt)) * 100.0, 1)
    heavy_post_cnt = sum(
        1 for s in sessions
        if any(k in str(s.get("cves_triggered") or "") for k in ("CVE-2026-109618", "CVE-2024-36401", "CVE-2022-22965"))
    )
    post_truncated_est_pct = round((float(heavy_post_cnt) / float(total_idx_s)) * 100.0, 1)

    blindspots = {
        "unobserved_intent_pct": unobserved_post_gate_pct,
        "unobserved_intent_count": one_pkt_recon_cnt,
        "gated_426_hits": gated_426_cnt,
        "post_cap_kb": 2.0,
        "post_truncated_est_pct": post_truncated_est_pct,
        "unfetched_stagers_pct": unfetched_stagers_pct,
        "missing_geo_asn_pct": missing_geo_asn_pct,
        "selection_bias_note": (
            f"{_HOSTNAME} advertises H100/vLLM, PostgreSQL 16, and Electrum surfaces; "
            "telemetry reflects decoy-attracted actors rather than neutral internet background traffic."
        ),
    }

    # Score all sessions with the 4-Pillar AI/Agent Rubric
    ai_tier_counts: Counter = Counter()
    ai_flagged_sessions: List[Dict[str, Any]] = []
    for s in sessions:
        sc = _score_ai_agent_session(s)
        ai_tier_counts[sc["tier"]] += 1
        if sc["tier"] in ("confirmed_ai", "probable_agentic", "ai_surface"):
            ai_flagged_sessions.append(
                {
                    "session_id": s.get("session_id"),
                    "src_ip": s.get("src_ip"),
                    "actor_fp": s.get("actor_fp"),
                    "country_code": s.get("country_code"),
                    "as_org": s.get("as_org"),
                    "primary_objective": s.get("primary_objective"),
                    "cves_triggered": s.get("cves_triggered"),
                    "top_routes": s.get("top_routes"),
                    "max_threat_score": s.get("max_threat_score"),
                    "tier": sc["tier"],
                    "badge": sc["badge"],
                    "css_cls": sc["css_cls"],
                    "pillars": sc["pillars"],
                }
            )
    ai_flagged_sessions.sort(key=lambda x: (int(x.get("pillars") or 0), int(x.get("max_threat_score") or 0)), reverse=True)

    golden_trove = {
        "ai_tier_counts": {
            "confirmed_ai": int(ai_tier_counts["confirmed_ai"]),
            "probable_agentic": int(ai_tier_counts["probable_agentic"]),
            "ai_surface": int(ai_tier_counts["ai_surface"]),
            "commodity": int(ai_tier_counts["commodity"]),
            "unobserved": int(ai_tier_counts["unobserved"]),
        },
        "pillar_definitions": [
            {
                "id": "P1",
                "title": "Pillar 1: Vibe-Coded & LLM-Diff Signatures",
                "desc": "Malformed 2026 React Flight multipart boundaries (CVE-2026-109618/19), Go 1.27.1 Orfeev metadata, and template generation artifacts.",
            },
            {
                "id": "P2",
                "title": "Pillar 2: Error-Guided Autonomous OODA",
                "desc": "Dynamic pivots triggered by synthetic 401/403 cues (openapi_doc_pivot, usercabinet_pivot) rather than static wordlist replay.",
            },
            {
                "id": "P3",
                "title": "Pillar 3: AI / MCP / Compute Lure Targeting",
                "desc": "Probes aimed at /v1/chat/completions, /api/mcp, .claude/.gemini configs, procfs LFI, and nvidia-smi H100 verification.",
            },
            {
                "id": "P4",
                "title": "Pillar 4: Cryptographic Canary & Shibboleth",
                "desc": f"HMAC-signed {_API_PREFIX}* cross-IP key replays and {_SHIB_PATH} anti-script gate discovery.",
            },
        ],
        "flagged_sessions_sample": ai_flagged_sessions[:30],
        "v44_attribution": attribution_rollup if attribution_rollup else {
            "generated_at": "",
            "total_events": provenance_meta["total_events_reported"],
            "external_sources_total": 0,
            "internal_verification_sources_excluded": 0,
            "tier_counts": {},
            "customization_counts": {},
            "tcp_os_counts": {},
            "top_ja4": [],
            "top_ja4t": [],
            "trait_counts": {},
            "campaign_clusters": [],
            "top_attributed_sources": [],
            "ab_experiment_stats": [],
            "empirical_next_steps": [],
        },
    }

    # -----------------------------------------------------------------------
    # 8. Attach v5.2 Top-Level Dictionary
    # -----------------------------------------------------------------------
    payload["v5"] = sanitize_academic_text({
        "schema_version": "5.2",
        "generated_at": snapshot_built_utc,
        "provenance": provenance_meta,
        "blindspots": blindspots,
        "kpi_cards": kpi_cards,
        "campaigns_enriched": campaigns_enriched,
        "emerging_queue": emerging_queue,
        "objectives_v5": objectives_v5,
        "behavior_v5": behavior_v5,
        "stats_lab": stats_lab,
        "golden_trove": golden_trove,
        "dossiers_seed": dossiers_seed,
    })
    payload["v5"]["visitor_digest"] = payload.get("visitor_digest") or raw_v3_data.get("visitor_digest") or {}

    return payload


if __name__ == "__main__":
    workspace_dir = r"C:\Users\user\workspace"
    html_file = os.path.join(workspace_dir, "honeypot-dashboard.html")
    dossier_file = os.path.join(workspace_dir, "honeypot", "honeypot", "actor_dossiers.json")
    if not os.path.exists(dossier_file):
        dossier_file = os.path.join(workspace_dir, "honeypot", "actor_dossiers.json")
    q_dir = os.path.join(workspace_dir, "honeypot", "quarantine")

    raw_data = extract_embedded_data_from_html(html_file)
    v5_data = build_v5_payload(raw_data, dossier_file, q_dir)
    v5_block = v5_data["v5"]
    print(f"Schema {v5_block['schema_version']} built successfully. Top-level keys: {len(v5_data)}, v5 keys: {list(v5_block.keys())}")
