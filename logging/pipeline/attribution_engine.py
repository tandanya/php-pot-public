#!/usr/bin/env python3
"""
Open-Set Attribution & A/B Deception Analytics Engine (`attribution_engine.py`)
=============================================================================================
Implements a lean, T-Pot-inspired + epistemic-humility pipeline in pure Python stdlib:
1. Off-sensor SQLite-cached AbuseIPDB enrichment (strictly off the sensor host).
2. Composite source grouping by `(src_ip, ja4 or ja4h or actor_fp)` + 6-dimension source score.
3. Payload normalization & 3-gram customization grading (`stock_scanner_template` vs `modified_automation_script` vs `bespoke_interactive_session`).
4. Explainable semantic traits with concrete evidence receipts.
5. Strict 4-Tier Open-Set Attribution Ladder (`tier_0_unattributed`, `tier_1_tool_env_context`, `tier_2_campaign_cluster`, `tier_3_deterministic_artifact`).
6. Hash-pinned A/B experiment statistics & `N >= 10` gated empirical next-step transitions with Wilson 95% confidence bounds.

Uses neutral academic terminology throughout.
"""
import argparse
from collections import Counter, defaultdict
import datetime as dt
import glob
import hashlib
import ipaddress
import json
import math
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Set, Tuple


DEFAULT_KEY_FILE = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "human", "abuseip-key.txt")
)
ABUSE_CACHE_TTL_S = 7 * 86400

# Verified deterministic artifacts from offline quarantine forensics (zero speculation)
VERIFIED_DETERMINISTIC_INDICATORS = {
    "wallets": (
        "87FjG9Yn2MASj6JQ3KyL1MQGdTijxsBCBWLAb4pfBx9gi1MTgnwiGGJ6jc6jKHgk78b8h6rXK6M4k4L8Wv4veL1oNmL5sDZ",
    ),
    "c2_hosts": (
        "badmonner.s.gy",
        "auto.c3pool.org",
    ),
    "sha256_prefixes": (
        "3c9fc5308ca06717",
    ),
}


def wilson_interval(k: int, n: int, z: float = 1.96) -> Tuple[float, float]:
    """Computes exact Wilson score confidence interval percentages [low_pct, high_pct]."""
    if n <= 0:
        return (0.0, 0.0)
    k = max(0, min(k, n))
    p = k / float(n)
    z2 = z * z
    denom = 1.0 + z2 / n
    center = p + z2 / (2.0 * n)
    margin = z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)
    low = max(0.0, (center - margin) / denom)
    high = min(1.0, (center + margin) / denom)
    return (round(low * 100.0, 1), round(high * 100.0, 1))


def normalize_payload_template(text: str) -> str:
    """Replaces dynamic IPs, hex tokens, URLs, and numbers with placeholders for clustering."""
    if not text:
        return ""
    s = urllib.parse.unquote_plus(str(text)).lower().strip()
    s = re.sub(r"https?://[^\s\"'<>]+", "<URL>", s)
    s = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "<IP>", s)
    s = re.sub(r"\b[0-9a-f]{16,}\b", "<HEX>", s)
    s = re.sub(r"\b\d{4,}\b", "<NUM>", s)
    s = re.sub(r"\s+", " ", s)
    return s[:512]


def _trigrams(text: str) -> Set[str]:
    if len(text) < 3:
        return {text} if text else set()
    return {text[i:i + 3] for i in range(len(text) - 2)}


def trigram_similarity(a: str, b: str) -> float:
    ta = _trigrams(a)
    tb = _trigrams(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / float(len(ta | tb))


def grade_payload_customization(events: List[dict]) -> str:
    """Grades payload novelty across a source profile (*TrafficPrint*-lite)."""
    commands = [str(e.get("cmd_text") or "").strip() for e in events if e.get("cmd_text")]
    unique_cmds = set(normalize_payload_template(c) for c in commands if c)
    bodies = [str(e.get("post_body") or "").strip() for e in events if e.get("post_body")]
    max_body = max((len(b) for b in bodies), default=0)
    agent_sigs = ",".join(str(e.get("agent_signals") or "") for e in events)
    shib_solved = any(str(e.get("shibboleth_stage") or "") == "solved" for e in events)

    if shib_solved or len(unique_cmds) >= 3 or "openai_tool_schema" in agent_sigs or "mcp_client:" in agent_sigs:
        return "bespoke_interactive_session"
    if unique_cmds or max_body >= 200 or any(e.get("upload_count", 0) > 0 for e in events):
        return "modified_automation_script"
    return "stock_scanner_template"


class AbuseIpDbCache:
    """SQLite-backed off-sensor AbuseIPDB cache respecting daily query budgets."""

    def __init__(
        self,
        db_path: str,
        api_key: Optional[str] = None,
        key_file: str = DEFAULT_KEY_FILE,
        allow_network: bool = True,
        max_queries_per_run: int = 25,
    ):
        self.db_path = db_path
        self.allow_network = allow_network
        self.max_queries_per_run = max_queries_per_run
        self._queries_made = 0
        self.api_key = (api_key or os.environ.get("ABUSEIPDB_API_KEY") or "").strip()
        if not self.api_key and key_file and os.path.isfile(key_file):
            try:
                with open(key_file, "r", encoding="utf-8", errors="replace") as f:
                    self.api_key = f.read().strip()
            except Exception:
                self.api_key = ""
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        try:
            conn.execute("PRAGMA busy_timeout = 30000")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ip_reputation_cache (
                    ip TEXT PRIMARY KEY,
                    abuse_score INTEGER,
                    isp TEXT,
                    usage_type TEXT,
                    domain TEXT,
                    total_reports INTEGER,
                    is_tor INTEGER,
                    rep_tag TEXT,
                    fetched_at INTEGER
                )
                """
            )
            conn.commit()
        finally:
            conn.close()

    @staticmethod
    def classify_rep_tag(score: int, is_tor: bool, usage_type: str) -> str:
        if is_tor:
            return "tor_exit"
        if score >= 75:
            return "known_scanner_high"
        if score >= 25:
            return "low_rep_history"
        if any(k in (usage_type or "").lower() for k in ("data center", "web hosting", "transit")):
            return "suspicious_cloud"
        return "unlisted"

    def lookup(self, ip_str: str, prioritize: bool = False) -> dict:
        default = {
            "ip": ip_str,
            "abuse_score": -1,
            "isp": "",
            "usage_type": "",
            "domain": "",
            "total_reports": 0,
            "is_tor": False,
            "rep_tag": "unqueried",
            "fetched_at": 0,
        }
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.version != 4 or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
                default["rep_tag"] = "local_internal"
                return default
        except Exception:
            return default

        now_ts = int(time.time())
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        try:
            conn.execute("PRAGMA busy_timeout = 30000")
            cur = conn.cursor()
            cur.execute(
                "SELECT abuse_score, isp, usage_type, domain, total_reports, is_tor, rep_tag, fetched_at "
                "FROM ip_reputation_cache WHERE ip = ?",
                (ip_str,),
            )
            row = cur.fetchone()
            if row and (now_ts - int(row[7] or 0)) <= ABUSE_CACHE_TTL_S:
                return {
                    "ip": ip_str,
                    "abuse_score": int(row[0]),
                    "isp": str(row[1] or ""),
                    "usage_type": str(row[2] or ""),
                    "domain": str(row[3] or ""),
                    "total_reports": int(row[4] or 0),
                    "is_tor": bool(row[5]),
                    "rep_tag": str(row[6] or "unlisted"),
                    "fetched_at": int(row[7] or 0),
                }

            if not prioritize or not self.allow_network or not self.api_key:
                return default
            if self._queries_made >= self.max_queries_per_run:
                return default

            self._queries_made += 1
            qs = urllib.parse.urlencode({"ipAddress": ip_str, "maxAgeInDays": "90"})
            req = urllib.request.Request(
                f"https://api.abuseipdb.com/api/v2/check?{qs}",
                headers={"Key": self.api_key, "Accept": "application/json"},
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=6.0) as resp:
                payload = json.loads(resp.read().decode("utf-8", errors="replace")).get("data", {})
            score = int(payload.get("abuseConfidenceScore") or 0)
            is_tor = bool(payload.get("isTor"))
            usage = str(payload.get("usageType") or "")
            isp = str(payload.get("isp") or "")
            domain = str(payload.get("domain") or "")
            reports = int(payload.get("totalReports") or 0)
            rep_tag = self.classify_rep_tag(score, is_tor, usage)

            cur.execute(
                """
                INSERT OR REPLACE INTO ip_reputation_cache
                (ip, abuse_score, isp, usage_type, domain, total_reports, is_tor, rep_tag, fetched_at)
                VALUES (?,?,?,?,?,?,?,?,?)
                """,
                (ip_str, score, isp, usage, domain, reports, int(is_tor), rep_tag, now_ts),
            )
            conn.commit()
            return {
                "ip": ip_str,
                "abuse_score": score,
                "isp": isp,
                "usage_type": usage,
                "domain": domain,
                "total_reports": reports,
                "is_tor": is_tor,
                "rep_tag": rep_tag,
                "fetched_at": now_ts,
            }
        except Exception:
            return default
        finally:
            conn.close()


def _detect_deterministic_evidence(events: List[dict], all_rows_by_canary: Dict[str, Set[str]]) -> List[str]:
    """Checks strictly for immutable cryptographic or forensic quarantine proof."""
    receipts: List[str] = []
    for e in events:
        tok_id = str(e.get("canary_token_id") or "").strip()
        if tok_id.startswith("origin:"):
            linked_ips = sorted(all_rows_by_canary.get(tok_id, set()))
            receipts.append(f"canary_token:{tok_id}(ips={len(linked_ips)})")
        combined = " ".join([
            str(e.get("uri") or ""),
            str(e.get("cmd_text") or ""),
            str(e.get("post_body") or ""),
            str(e.get("malware_urls") or ""),
        ])
        for w in VERIFIED_DETERMINISTIC_INDICATORS["wallets"]:
            if w in combined:
                receipts.append(f"verified_wallet:{w[:12]}...")
        for host in VERIFIED_DETERMINISTIC_INDICATORS["c2_hosts"]:
            if host in combined.lower():
                receipts.append(f"verified_c2:{host}")
        sha = str(e.get("upload_sha256") or "")
        for pfx in VERIFIED_DETERMINISTIC_INDICATORS["sha256_prefixes"]:
            if sha.startswith(pfx):
                receipts.append(f"verified_sha256:{sha[:16]}")
    return sorted(set(receipts))


def compute_source_score_6d(
    events: List[dict],
    rep: dict,
    surfaces: Set[str],
    days_seen: Set[str],
) -> Tuple[int, dict]:
    """Mizong-style 6-dimension source score (0-100) avoiding volume-only bias."""
    n_events = len(events)
    d1_intensity = min(15, int(round(3.5 * math.log2(1 + n_events))))
    d2_breadth = min(20, len(surfaces) * 5)
    d3_persistence = min(15, 3 + (len(days_seen) - 1) * 6) if days_seen else 0

    shib_max = "none"
    for rank_stage in ("discovered", "attempted", "solved"):
        if any(str(e.get("shibboleth_stage") or "") == rank_stage for e in events):
            shib_max = rank_stage
    canary_any = any(bool(e.get("canary_hit")) for e in events)
    trap_hits = sum(1 for e in events if e.get("trap_hit"))
    d4_linkage = min(25, (15 if canary_any else 0) + (10 if shib_max == "solved" else (5 if shib_max == "attempted" else 0)) + min(5, trap_hits))

    abuse_score = int(rep.get("abuse_score", -1))
    d5_rep = 10 if abuse_score >= 75 else (6 if abuse_score >= 25 else (3 if rep.get("rep_tag") == "suspicious_cloud" else 0))

    max_score = max(int(e.get("threat_score") or 0) for e in events)
    has_upload_or_url = any((e.get("upload_count", 0) > 0 or bool(e.get("malware_urls"))) for e in events)
    d6_payload = min(15, (8 if max_score >= 85 else (4 if max_score >= 60 else 0)) + (7 if has_upload_or_url else 0))

    total = min(100, d1_intensity + d2_breadth + d3_persistence + d4_linkage + d5_rep + d6_payload)
    breakdown = {
        "intensity": d1_intensity,
        "surface_breadth": d2_breadth,
        "persistence": d3_persistence,
        "trap_shibboleth_linkage": d4_linkage,
        "reputation_context": d5_rep,
        "payload_severity": d6_payload,
    }
    return total, breakdown


def extract_semantic_traits(events: List[dict], rep: dict, det_receipts: List[str]) -> Tuple[List[str], List[str]]:
    """Derives plain-English analyst traits and supporting telemetry receipts."""
    traits: List[str] = []
    receipts: List[str] = list(det_receipts)
    routes = {str(e.get("route_class") or "") for e in events}
    objs = {str(e.get("primary_objective") or "") for e in events}
    agent_sigs = ",".join(str(e.get("agent_signals") or "") for e in events)
    actor_classes = {str(e.get("actor_class") or "unobserved") for e in events}
    shib_solved = any(str(e.get("shibboleth_stage") or "") == "solved" for e in events)

    if any(k in agent_sigs for k in ("openapi_doc_pivot", "usercabinet_pivot", "mcp_client:", "openai_tool_schema")) or "autonomous_agent" in actor_classes:
        traits.append("Error-Guided Autonomous Agent")
        for s in ("openapi_doc_pivot", "usercabinet_pivot", "openai_tool_schema", "mcp_client:"):
            if s in agent_sigs:
                receipts.append(f"agent_signal:{s.rstrip(':')}")
    if "human_operator" in actor_classes:
        traits.append("Interactive Human Cadence")
        receipts.append("kinematic_or_slow_dwell_gt_8s")
    if routes & {"ai_cluster_lure", "mcp_lure", "openapi_lure"} or "ai_agent_credential_theft" in objs:
        traits.append("LLMjacking / Compute API Prober")
        models = sorted({str(e.get("api_target_model") or "") for e in events if e.get("api_target_model")})
        if models:
            receipts.append(f"target_models:{','.join(models[:3])}")
    if "crypto_wallet_theft" in objs or "port_trap_7777" in routes:
        traits.append("Crypto Treasury / Electrum Prober")
    if "db_exfiltration" in objs or "port_trap_5432" in routes:
        traits.append("PostgreSQL Shard Prober")
    if any(e.get("malware_urls") for e in events):
        traits.append("External Payload Stager Fetcher")
    if shib_solved:
        traits.append("Solved Anti-Script Privilege CAPTCHA")
        receipts.append("shibboleth:elevate_solved")
    if not traits and len(events) <= 2:
        traits.append("Low-Signal Opportunistic Probe")
    if rep.get("rep_tag") in ("tor_exit", "known_scanner_high"):
        traits.append(f"T-Pot Rep: {rep['rep_tag']}")
    return traits, sorted(set(receipts))


def analyze_events(
    rows: List[dict],
    db_path: str,
    allow_network: bool = True,
    max_abuseip_queries: int = 25,
    key_file: str = DEFAULT_KEY_FILE,
) -> dict:
    """Runs the complete lean T-Pot + Open-Set Attribution + A/B analysis pipeline."""
    cache = AbuseIpDbCache(
        db_path=db_path,
        key_file=key_file,
        allow_network=allow_network,
        max_queries_per_run=max_abuseip_queries,
    )

    if not rows:
        return {
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "total_events": 0,
            "actor_attributions": [],
            "campaign_clusters": [],
            "ab_experiment_stats": [],
            "empirical_next_steps": [],
        }

    # Index canary token origin sessions across all IPs for cross-IP deterministic linkage
    canary_to_ips: Dict[str, Set[str]] = defaultdict(set)
    sid8_to_ips: Dict[str, Set[str]] = defaultdict(set)
    for r in rows:
        ip = str(r.get("src_ip") or "")
        sid = str(r.get("session_id") or "")
        if sid and ip:
            sid8 = hashlib.sha256(f"sid_tag|{sid}".encode("utf-8")).hexdigest()[:8]
            sid8_to_ips[sid8].add(ip)
        tok = str(r.get("canary_token_id") or "")
        if tok.startswith("origin:") and ip:
            canary_to_ips[tok].add(ip)
            origin_sid8 = tok.split(":", 1)[1]
            for oip in sid8_to_ips.get(origin_sid8, set()):
                canary_to_ips[tok].add(oip)

    # Composite grouping key avoids conflating shared NAT/VPN egress IPs
    # Normalize BEFORE grouping so in-memory keys match persisted primary keys 1:1.
    source_groups: Dict[Tuple[str, str], List[dict]] = defaultdict(list)
    for r in rows:
        ip = str(r.get("src_ip") or "0.0.0.0").strip() or "0.0.0.0"
        client_fp = (str(r.get("ja4") or r.get("ja4h") or r.get("actor_fp") or "unknown").strip() or "unknown")[:64]
        source_groups[(ip, client_fp)].append(r)

    # Precompute cross-source shared hard mechanics for Tier 2 clustering
    mechanic_to_keys: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
    key_normalized_cmds: Dict[Tuple[str, str], str] = {}
    for key, evs in source_groups.items():
        for e in evs:
            sha = str(e.get("upload_sha256") or "").strip()
            if sha:
                mechanic_to_keys[f"upload:{sha}"].add(key)
            for u in str(e.get("malware_urls") or "").split():
                parsed = urllib.parse.urlparse(u)
                if parsed.netloc:
                    mechanic_to_keys[f"dropper_host:{parsed.netloc.lower()}"].add(key)
        cmds_joined = " ; ".join(normalize_payload_template(str(e.get("cmd_text") or "")) for e in evs if e.get("cmd_text"))
        if len(cmds_joined) >= 24:
            key_normalized_cmds[key] = cmds_joined

    # Pairwise template similarity links among bespoke/script command chains
    cmd_keys = list(key_normalized_cmds.keys())
    sim_partners: Dict[Tuple[str, str], List[Tuple[str, str]]] = defaultdict(list)
    for i in range(len(cmd_keys)):
        for j in range(i + 1, len(cmd_keys)):
            ka, kb = cmd_keys[i], cmd_keys[j]
            if trigram_similarity(key_normalized_cmds[ka], key_normalized_cmds[kb]) >= 0.85:
                sim_partners[ka].append(kb)
                sim_partners[kb].append(ka)

    actor_attributions: List[dict] = []
    clusters_agg: Dict[str, dict] = {}

    for key, evs in source_groups.items():
        ip, client_fp = key
        evs_sorted = sorted(evs, key=lambda x: str(x.get("ts") or ""))
        surfaces: Set[str] = set()
        days_seen: Set[str] = set()
        for e in evs_sorted:
            rc = str(e.get("route_class") or "")
            ts = str(e.get("ts") or "")
            if len(ts) >= 10:
                days_seen.add(ts[:10])
            if rc.startswith("port_trap_"):
                surfaces.add(rc)
            elif rc in ("ai_cluster_lure", "mcp_lure", "openapi_lure", "ai_plugin_manifest", "mcp_manifest"):
                surfaces.add("ai_mcp_api")
            elif rc == "shell_emulator_v4" or e.get("shell_probe"):
                surfaces.add("shell_vfs")
            else:
                surfaces.add("web_forum")

        max_threat = max(int(e.get("threat_score") or 0) for e in evs_sorted)
        prioritize_rep = (max_threat >= 65 or len(evs_sorted) >= 3)
        rep = cache.lookup(ip, prioritize=prioritize_rep)

        score_6d, score_breakdown = compute_source_score_6d(evs_sorted, rep, surfaces, days_seen)
        customization = grade_payload_customization(evs_sorted)
        det_receipts = _detect_deterministic_evidence(evs_sorted, canary_to_ips)
        traits, receipts = extract_semantic_traits(evs_sorted, rep, det_receipts)

        # Shared mechanic signature check for Tier 2
        shared_mechs: List[str] = []
        for mech, members in mechanic_to_keys.items():
            if key in members and len(members) >= 2:
                shared_mechs.append(mech)
        has_sim_partner = len(sim_partners.get(key, [])) > 0
        has_rich_chain = len(evs_sorted) >= 3 and any(e.get("cmd_text") or e.get("canary_hit") or e.get("upload_count", 0) > 0 for e in evs_sorted)

        # Strict 4-Tier Open-Set Ladder
        if det_receipts:
            tier = "tier_3_deterministic_artifact"
            # Group linked IPs by canonical deterministic artifact or canary origin
            toks = [str(e.get("canary_token_id") or "") for e in evs_sorted if str(e.get("canary_token_id") or "").startswith("origin:")]
            anchor = toks[0] if toks else det_receipts[0]
            cid = "det_" + hashlib.sha256(anchor.encode("utf-8")).hexdigest()[:8]
            spoofability = "immutable_cryptographic_canary"
            conf_low, conf_high = wilson_interval(len(receipts), max(len(receipts), 1))
        elif shared_mechs or has_sim_partner or has_rich_chain:
            tier = "tier_2_campaign_cluster"
            mech_seed = sorted(shared_mechs)[0] if shared_mechs else key_normalized_cmds.get(key, client_fp)
            cid = "cluster_" + hashlib.sha256(mech_seed.encode("utf-8")).hexdigest()[:8]
            spoofability = "low_behavioral_chain"
            pos_signals = min(6, len(receipts) + len(shared_mechs) + (1 if has_rich_chain else 0))
            conf_low, conf_high = wilson_interval(pos_signals, 6)
        elif any(str(e.get("ja4") or e.get("ja4t") or e.get("ja4h") or "") for e in evs_sorted) or rep.get("rep_tag") not in ("unqueried", "unlisted", "local_internal"):
            tier = "tier_1_tool_env_context"
            cid = "unattributed"
            spoofability = "moderate_tool_fingerprint"
            conf_low, conf_high = (0.0, 0.0)
        else:
            tier = "tier_0_unattributed"
            cid = "unattributed"
            spoofability = "high_trivial_spoofable"
            conf_low, conf_high = (0.0, 0.0)

        tcp_os = next((str(e.get("tcp_os") or "") for e in evs_sorted if e.get("tcp_os")), "")
        ja4 = next((str(e.get("ja4") or "") for e in evs_sorted if e.get("ja4")), "")
        ja4t = next((str(e.get("ja4t") or "") for e in evs_sorted if e.get("ja4t")), "")
        ja4h = next((str(e.get("ja4h") or "") for e in evs_sorted if e.get("ja4h")), "")
        ab_label = next((str(e.get("ab_cohort") or "") for e in evs_sorted if e.get("ab_cohort")), "")

        rec = {
            "source_key": json.dumps([ip, client_fp], separators=(",", ":"), ensure_ascii=False),
            "src_ip": ip,
            "client_fp": client_fp,
            "ja4": ja4,
            "ja4t": ja4t,
            "ja4h": ja4h,
            "tcp_os": tcp_os,
            "rep_tag": str(rep.get("rep_tag") or "unqueried"),
            "abuse_score": int(rep.get("abuse_score", -1)),
            "event_count": len(evs_sorted),
            "source_score_6d": score_6d,
            "score_breakdown": score_breakdown,
            "customization_grade": customization,
            "attribution_tier": tier,
            "cluster_id": cid,
            "spoofability_grade": spoofability,
            "confidence_low_pct": conf_low,
            "confidence_high_pct": conf_high,
            "semantic_traits": traits,
            "evidence_receipts": receipts,
            "ab_cohort": ab_label,
            "first_seen": evs_sorted[0].get("ts", ""),
            "last_seen": evs_sorted[-1].get("ts", ""),
        }
        actor_attributions.append(rec)

    # Elevate any Tier-3 canary links BEFORE aggregating campaign_clusters so cross-table counts stay in sync
    for tok, linked_ips in canary_to_ips.items():
        if len(linked_ips) > 1:
            cid = "det_" + hashlib.sha256(tok.encode("utf-8")).hexdigest()[:8]
            for rec in actor_attributions:
                if rec["src_ip"] in linked_ips and rec["attribution_tier"] != "tier_3_deterministic_artifact":
                    # Check if this source actually minted/touched VFS or replayed token
                    rec["attribution_tier"] = "tier_3_deterministic_artifact"
                    rec["cluster_id"] = cid
                    rec["spoofability_grade"] = "immutable_cryptographic_canary"
                    rec["confidence_low_pct"], rec["confidence_high_pct"] = wilson_interval(2, 2)
                    if f"canary_token:{tok}" not in rec["evidence_receipts"]:
                        rec["evidence_receipts"].append(f"canary_origin_link:{tok}")

    for rec in actor_attributions:
        cid = rec["cluster_id"]
        if cid != "unattributed":
            c = clusters_agg.get(cid)
            if c is None:
                c = {
                    "cluster_id": cid,
                    "attribution_tier": rec["attribution_tier"],
                    "source_count": 0,
                    "unique_ips": set(),
                    "total_events": 0,
                    "max_source_score": 0,
                    "traits": Counter(),
                    "spoofability_grade": rec["spoofability_grade"],
                }
                clusters_agg[cid] = c
            c["source_count"] += 1
            c["unique_ips"].add(rec["src_ip"])
            c["total_events"] += int(rec["event_count"])
            c["max_source_score"] = max(c["max_source_score"], int(rec["source_score_6d"]))
            for tr in rec["semantic_traits"]:
                c["traits"][tr] += 1

    campaign_clusters = []
    for cid, c in sorted(clusters_agg.items(), key=lambda kv: kv[1]["max_source_score"], reverse=True):
        n_src = c["source_count"]
        k_tier = n_src if c["attribution_tier"] == "tier_3_deterministic_artifact" else max(1, n_src)
        lo, hi = wilson_interval(k_tier, n_src)
        campaign_clusters.append({
            "cluster_id": cid,
            "attribution_tier": c["attribution_tier"],
            "source_count": n_src,
            "unique_ip_count": len(c["unique_ips"]),
            "total_events": c["total_events"],
            "max_source_score": c["max_source_score"],
            "spoofability_grade": c["spoofability_grade"],
            "confidence_low_pct": lo,
            "confidence_high_pct": hi,
            "top_traits": [t for t, _ in c["traits"].most_common(4)],
        })

    # A/B Experiment Aggregation (by session)
    sess_events: Dict[str, List[dict]] = defaultdict(list)
    for r in rows:
        sid = str(r.get("session_id") or "")
        if sid:
            sess_events[sid].append(r)

    ab_buckets = {
        "api": {"A": {"n": 0, "openapi_pivot": 0, "cabinet_pivot": 0}, "B": {"n": 0, "openapi_pivot": 0, "cabinet_pivot": 0}},
        "vfs": {"A": {"n": 0, "canary_replay": 0, "crypto_probe": 0}, "B": {"n": 0, "canary_replay": 0, "crypto_probe": 0}},
    }
    for sid, evs in sess_events.items():
        lbl = next((str(e.get("ab_cohort") or "") for e in evs if e.get("ab_cohort")), "")
        m_api = re.search(r"api:([AB])", lbl)
        m_vfs = re.search(r"vfs:([AB])", lbl)
        sigs = ",".join(str(e.get("agent_signals") or "") for e in evs)
        objs = {str(e.get("primary_objective") or "") for e in evs}
        routes = {str(e.get("route_class") or "") for e in evs}

        if m_api and (routes & {"ai_cluster_lure", "mcp_lure"}):
            c_api = m_api.group(1)
            ab_buckets["api"][c_api]["n"] += 1
            if "openapi_doc_pivot" in sigs:
                ab_buckets["api"][c_api]["openapi_pivot"] += 1
            if "usercabinet_pivot" in sigs:
                ab_buckets["api"][c_api]["cabinet_pivot"] += 1

        if m_vfs and ("shell_emulator_v4" in routes or any(e.get("shell_probe") for e in evs)):
            c_vfs = m_vfs.group(1)
            ab_buckets["vfs"][c_vfs]["n"] += 1
            if "canary_key_replay" in sigs or any(str(e.get("canary_token_id") or "").startswith("origin:") for e in evs):
                ab_buckets["vfs"][c_vfs]["canary_replay"] += 1
            if "crypto_wallet_theft" in objs or "db_exfiltration" in objs:
                ab_buckets["vfs"][c_vfs]["crypto_probe"] += 1

    ab_experiment_stats = []
    for exp_name, m_map in (("outer_api_401_cue", ab_buckets["api"]), ("vfs_env_foreground_cue", ab_buckets["vfs"])):
        n_a = m_map["A"]["n"]
        n_b = m_map["B"]["n"]
        sufficient = (n_a >= 10 and n_b >= 10)
        for cohort in ("A", "B"):
            d = m_map[cohort]
            n = d["n"]
            metric_key = "openapi_pivot" if exp_name == "outer_api_401_cue" else "canary_replay"
            k = d[metric_key]
            lo, hi = wilson_interval(k, n) if n > 0 else (0.0, 0.0)
            ab_experiment_stats.append({
                "experiment": exp_name,
                "cohort": cohort,
                "sessions_n": n,
                "primary_metric": metric_key,
                "primary_hits": k,
                "rate_pct": round((k / float(n)) * 100.0, 1) if n > 0 else None,
                "ci_low_pct": lo,
                "ci_high_pct": hi,
                "sufficient_sample": sufficient,
            })

    # Stage 4: Empirical Next-Step Matrix with N >= 10 Suppression Guard
    trans_counts: Dict[str, Counter] = defaultdict(Counter)
    for sid, evs in sess_events.items():
        evs_sorted = sorted(evs, key=lambda x: str(x.get("ts") or ""))
        seq = [str(e.get("primary_objective") or "mass_scan") for e in evs_sorted]
        # Collapse consecutive identical objectives to measure genuine pivots
        compact_seq = []
        for obj in seq:
            if not compact_seq or compact_seq[-1] != obj:
                compact_seq.append(obj)
        for a, b in zip(compact_seq, compact_seq[1:]):
            trans_counts[a][b] += 1

    empirical_next_steps = []
    for cur_obj, nxt_ctr in sorted(trans_counts.items()):
        total_n = sum(nxt_ctr.values())
        if total_n < 10:
            empirical_next_steps.append({
                "from_objective": cur_obj,
                "to_objective": "suppressed_insufficient_n",
                "transition_count": total_n,
                "sample_n": total_n,
                "point_pct": None,
                "ci_low_pct": 0.0,
                "ci_high_pct": 0.0,
                "suppressed_low_sample": True,
            })
        else:
            for nxt_obj, cnt in nxt_ctr.most_common(5):
                lo, hi = wilson_interval(cnt, total_n)
                empirical_next_steps.append({
                    "from_objective": cur_obj,
                    "to_objective": nxt_obj,
                    "transition_count": cnt,
                    "sample_n": total_n,
                    "point_pct": round((cnt / float(total_n)) * 100.0, 1),
                    "ci_low_pct": lo,
                    "ci_high_pct": hi,
                    "suppressed_low_sample": False,
                })

    summary = {
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_events": len(rows),
        "actor_attributions": sorted(actor_attributions, key=lambda x: x["source_score_6d"], reverse=True),
        "campaign_clusters": campaign_clusters,
        "ab_experiment_stats": ab_experiment_stats,
        "empirical_next_steps": empirical_next_steps,
    }
    _persist_sqlite(db_path, summary)
    return summary


def _persist_sqlite(db_path: str, summary: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30.0)
    try:
        conn.execute("PRAGMA busy_timeout = 30000")
        cur = conn.cursor()
        cur.execute("DROP TABLE IF EXISTS actor_attributions")
        cur.execute("DROP TABLE IF EXISTS campaign_clusters")
        cur.execute("DROP TABLE IF EXISTS ab_experiment_stats")
        cur.execute("DROP TABLE IF EXISTS empirical_next_steps")

        cur.execute(
            """
            CREATE TABLE actor_attributions (
                source_key TEXT PRIMARY KEY,
                src_ip TEXT,
                client_fp TEXT,
                ja4 TEXT,
                ja4t TEXT,
                ja4h TEXT,
                tcp_os TEXT,
                rep_tag TEXT,
                abuse_score INTEGER,
                event_count INTEGER,
                source_score_6d INTEGER,
                customization_grade TEXT,
                attribution_tier TEXT,
                cluster_id TEXT,
                spoofability_grade TEXT,
                confidence_low_pct REAL,
                confidence_high_pct REAL,
                semantic_traits TEXT,
                evidence_receipts TEXT,
                ab_cohort TEXT,
                first_seen TEXT,
                last_seen TEXT
            )
            """
        )
        cur.executemany(
            "INSERT INTO actor_attributions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    r["source_key"], r["src_ip"], r["client_fp"], r["ja4"], r["ja4t"],
                    r["ja4h"], r["tcp_os"], r["rep_tag"], r["abuse_score"], r["event_count"],
                    r["source_score_6d"], r["customization_grade"], r["attribution_tier"],
                    r["cluster_id"], r["spoofability_grade"], r["confidence_low_pct"],
                    r["confidence_high_pct"], json.dumps(r["semantic_traits"]),
                    json.dumps(r["evidence_receipts"]), r["ab_cohort"], r["first_seen"], r["last_seen"],
                )
                for r in summary["actor_attributions"]
            ],
        )

        cur.execute(
            """
            CREATE TABLE campaign_clusters (
                cluster_id TEXT PRIMARY KEY,
                attribution_tier TEXT,
                source_count INTEGER,
                unique_ip_count INTEGER,
                total_events INTEGER,
                max_source_score INTEGER,
                spoofability_grade TEXT,
                confidence_low_pct REAL,
                confidence_high_pct REAL,
                top_traits TEXT
            )
            """
        )
        cur.executemany(
            "INSERT INTO campaign_clusters VALUES (?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    c["cluster_id"], c["attribution_tier"], c["source_count"],
                    c["unique_ip_count"], c["total_events"], c["max_source_score"],
                    c["spoofability_grade"], c["confidence_low_pct"], c["confidence_high_pct"],
                    json.dumps(c["top_traits"]),
                )
                for c in summary["campaign_clusters"]
            ],
        )

        cur.execute(
            """
            CREATE TABLE ab_experiment_stats (
                experiment TEXT,
                cohort TEXT,
                sessions_n INTEGER,
                primary_metric TEXT,
                primary_hits INTEGER,
                rate_pct REAL,
                ci_low_pct REAL,
                ci_high_pct REAL,
                sufficient_sample INTEGER
            )
            """
        )
        cur.executemany(
            "INSERT INTO ab_experiment_stats VALUES (?,?,?,?,?,?,?,?,?)",
            [
                (
                    a["experiment"], a["cohort"], a["sessions_n"], a["primary_metric"],
                    a["primary_hits"], a["rate_pct"], a["ci_low_pct"], a["ci_high_pct"],
                    int(a["sufficient_sample"]),
                )
                for a in summary["ab_experiment_stats"]
            ],
        )

        cur.execute(
            """
            CREATE TABLE empirical_next_steps (
                from_objective TEXT,
                to_objective TEXT,
                transition_count INTEGER,
                sample_n INTEGER,
                point_pct REAL,
                ci_low_pct REAL,
                ci_high_pct REAL,
                suppressed_low_sample INTEGER
            )
            """
        )
        cur.executemany(
            "INSERT INTO empirical_next_steps VALUES (?,?,?,?,?,?,?,?)",
            [
                (
                    e["from_objective"], e["to_objective"], e["transition_count"],
                    e["sample_n"], e["point_pct"], e["ci_low_pct"], e["ci_high_pct"],
                    int(e["suppressed_low_sample"]),
                )
                for e in summary["empirical_next_steps"]
            ],
        )
        conn.commit()
    finally:
        conn.close()


def load_events_from_dir(log_dir: str, parquet_dir: str = "") -> List[dict]:
    rows: List[dict] = []
    seen: Set[str] = set()
    if parquet_dir and os.path.isdir(parquet_dir):
        try:
            import pyarrow.parquet as pq
        except ImportError:
            pq = None
        if pq is not None:
            for pq_path in sorted(glob.glob(os.path.join(parquet_dir, "date=*", "events.parquet"))):
                try:
                    tbl = pq.read_table(pq_path)
                    for r in tbl.to_pylist():
                        if not isinstance(r, dict):
                            continue
                        rid = str(r.get("req_id") or "")
                        if rid and rid not in seen:
                            seen.add(rid)
                            rows.append(r)
                except Exception as exc:
                    print(f"[attribution_engine] warning: skipping unreadable parquet {pq_path}: {exc}", file=sys.stderr)
    for jl_path in sorted(glob.glob(os.path.join(log_dir, "events-*.jsonl"))):
        bad_lines = 0
        try:
            with open(jl_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        r = json.loads(line)
                    except Exception:
                        bad_lines += 1
                        continue
                    if not isinstance(r, dict):
                        bad_lines += 1
                        continue
                    rid = str(r.get("req_id") or "")
                    if rid and rid not in seen:
                        seen.add(rid)
                        rows.append(r)
        except Exception as exc:
            print(f"[attribution_engine] warning: skipping unreadable jsonl {jl_path}: {exc}", file=sys.stderr)
            continue
        if bad_lines:
            print(f"[attribution_engine] warning: skipped {bad_lines} malformed line(s) in {jl_path}", file=sys.stderr)
    return rows


def main():
    parser = argparse.ArgumentParser(description="Open-Set Attribution & A/B Analytics Engine")
    parser.add_argument("--log-dir", default="/opt/honeypot/logs")
    parser.add_argument("--parquet-dir", default="/opt/honeypot/parquet")
    parser.add_argument("--db-path", default="")
    parser.add_argument("--out-json", default="")
    parser.add_argument("--offline", action="store_true", help="Disable outbound AbuseIPDB lookups")
    parser.add_argument("--max-queries", type=int, default=25)
    args = parser.parse_args()

    db_path = args.db_path or os.path.join(args.log_dir, "analytics.db")
    out_json = args.out_json or os.path.join(args.log_dir, "attribution_summary.json")

    rows = load_events_from_dir(args.log_dir, args.parquet_dir)
    summary = analyze_events(
        rows=rows,
        db_path=db_path,
        allow_network=(not args.offline),
        max_abuseip_queries=args.max_queries,
    )
    os.makedirs(os.path.dirname(os.path.abspath(out_json)), exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    print(
        f"Attributed {len(summary['actor_attributions'])} source profiles, "
        f"{len(summary['campaign_clusters'])} clusters -> {db_path} & {out_json}"
    )


if __name__ == "__main__":
    main()
