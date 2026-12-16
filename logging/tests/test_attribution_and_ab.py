#!/usr/bin/env python3
"""
Honeypot v4.4 Attribution, Passive Fingerprinting & Hash-Pinned A/B Experiment Tests (`test_attribution_and_ab.py`)
=================================================================================================================
Validates:
1. Passive JA4 (TLS ClientHello + GREASE filtering) & JA4T / tcp_os packet parsing.
2. Hash-pinned A/B cohorts (api:A vs api:B header/hint and vfs:A vs vfs:B .env.bak ordering).
3. Cross-IP HMAC-signed canary key round-trip + OpenAI/MCP clientInfo telemetry.
4. Agent workspace probes (CLAUDE.md) + 401 -> OpenAPI -> UserCabinet pivot detection.
5. Open-Set Attribution Engine (offline): Tier 0 humility, shared-IP JA4 split, Tier 3 canary link,
   N < 10 suppression, and valid Wilson [L, U] confidence intervals.
"""
import argparse
import datetime as dt
import glob
import hashlib
import http.cookiejar
import json
import os
import re
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request


TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(TESTS_DIR))
for _p in (
    os.path.join(REPO_ROOT, "env-stack"),
    os.path.join(REPO_ROOT, "logging", "sensor"),
    os.path.join(REPO_ROOT, "logging", "pipeline"),
):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)
from stack_loader import load_stack_config, load_denylist_entries
STACK_CFG = load_stack_config()

import net_fp_sniffer
import attribution_engine


CFG = {
    "source_dir": "/opt/honeypot",
    "base_url": "https://127.0.0.1",
    "static_only": False,
    "container": "php_honeypot",
    "log_dir": "",
    "skip_sniffer_check": False,
}


def make_opener(cookie_jar=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if cookie_jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookie_jar))
    return urllib.request.build_opener(*handlers)


def http_req(url, method="GET", data=None, headers=None, opener=None, timeout=15):
    if opener is None:
        opener = make_opener()
    hdrs = {"User-Agent": "AgoraAttributionAudit/4.4"}
    if headers:
        hdrs.update(headers)
    body_bytes = data.encode("utf-8") if isinstance(data, str) else data
    req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.getcode(), dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read()


def _build_eth_ipv4_tcp(src_ip: str, dst_ip: str, src_port: int, dst_port: int, ttl: int, flags: int, win: int, tcp_opts: bytes, payload: bytes = b"") -> bytes:
    eth_hdr = b"\x00" * 12 + b"\x08\x00"
    while len(tcp_opts) % 4 != 0:
        tcp_opts += b"\x00"
    data_off = ((20 + len(tcp_opts)) // 4) << 12
    tcp_hdr = struct.pack("!HHIIHHHH", src_port, dst_port, 1000, 0, data_off | flags, win, 0, 0) + tcp_opts
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 1, 0, ttl, 6, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return eth_hdr + ip_hdr + tcp_hdr + payload


def _build_tls13_client_hello() -> bytes:
    # SNI extension (0x0000)
    sni = struct.pack("!HH", 0x0000, 9) + struct.pack("!HBH", 7, 0, 4) + b"test"
    # ALPN extension (0x0010) -> "h2"
    alpn = struct.pack("!HH", 0x0010, 5) + struct.pack("!HB", 3, 2) + b"h2"
    # supported_versions extension (0x002b) -> 0x0304 + GREASE 0xaaaa
    sv = struct.pack("!HHBHH", 0x002B, 5, 4, 0xAAAA, 0x0304)
    # signature_algorithms extension (0x000d)
    sa = struct.pack("!HHH", 0x000D, 4, 2) + struct.pack("!H", 0x0403)
    # GREASE extension (0x1a1a)
    gr_ext = struct.pack("!HH", 0x1A1A, 0)
    exts = gr_ext + sni + alpn + sv + sa

    ciphers_bytes = struct.pack("!HHHH", 0x0A0A, 0x1301, 0x1302, 0x1303)
    body = (
        struct.pack("!H", 0x0303)
        + b"\x11" * 32
        + b"\x00"
        + struct.pack("!H", len(ciphers_bytes)) + ciphers_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(exts)) + exts
    )
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class Test01_NetFpAndAttributionOffline(unittest.TestCase):
    def test_ja4t_and_ja4_packet_parsing(self):
        # Linux TTL=64 TCP SYN (MSS=1460, WS=7)
        linux_opts = struct.pack("!BBH", 2, 4, 1460) + b"\x04\x02\x01" + struct.pack("!BBB", 3, 3, 7)
        pkt_linux = _build_eth_ipv4_tcp("198.51.100.10", "203.0.113.10", 51234, 443, 54, 0x02, 64240, linux_opts)
        meta_linux = net_fp_sniffer.parse_ipv4_tcp_packet(pkt_linux, has_eth=True)
        self.assertIsNotNone(meta_linux)
        self.assertEqual(meta_linux["tcp_os"], "linux")
        self.assertEqual(meta_linux["ja4t"], "64240_02-04-01-03_1460_7")

        # Windows TTL=128 TCP SYN (MSS=1460, WS=8)
        win_opts = struct.pack("!BBH", 2, 4, 1460) + b"\x01" + struct.pack("!BBB", 3, 3, 8)
        pkt_win = _build_eth_ipv4_tcp("198.51.100.11", "203.0.113.10", 55555, 443, 118, 0x02, 64240, win_opts)
        meta_win = net_fp_sniffer.parse_ipv4_tcp_packet(pkt_win, has_eth=True)
        self.assertEqual(meta_win["tcp_os"], "windows")
        self.assertEqual(meta_win["ja4t"], "64240_02-01-03_1460_8")

        # TLS 1.3 ClientHello JA4 (GREASE excluded -> 3 ciphers, 4 extensions, ALPN h2, SNI d)
        ja4 = net_fp_sniffer.compute_ja4_from_tls_payload(_build_tls13_client_hello())
        self.assertIsNotNone(ja4)
        self.assertRegex(ja4, r"^t13d0304h2_[0-9a-f]{12}_[0-9a-f]{12}$")

    def test_open_set_attribution_humility_shared_ip_split_canary_and_suppression(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "analytics.db")
            sid_origin = "aa11bb22cc33dd44"
            sid8 = hashlib.sha256(f"sid_tag|{sid_origin}".encode("utf-8")).hexdigest()[:8]
            tok_id = f"origin:{sid8}"

            rows = [
                # 1. Single-packet low-signal probe -> must remain Tier 0 Unattributed
                {
                    "req_id": "r1", "ts": "2026-11-27T10:00:00.000Z", "src_ip": "198.51.100.20",
                    "session_id": "s_low1", "actor_fp": "fp0", "ja4": "", "ja4t": "", "ja4h": "",
                    "tcp_os": "", "route_class": "not_found", "primary_objective": "mass_scan",
                    "threat_score": 25, "trap_hit": False, "canary_hit": False,
                },
                # 2a & 2b. Shared NAT IP with TWO different JA4 stacks -> must NOT conflate
                {
                    "req_id": "r2", "ts": "2026-11-27T10:01:00.000Z", "src_ip": "198.51.100.30",
                    "session_id": "s_nat1", "actor_fp": "fpA", "ja4": "t13d1516h2_aaaa1111bbbb_cccc2222dddd",
                    "ja4t": "64240_02_1460_7", "ja4h": "ge11nn030000_111111111111_000000000000",
                    "tcp_os": "linux", "route_class": "home", "primary_objective": "mass_scan",
                    "threat_score": 15, "trap_hit": False, "canary_hit": False,
                },
                {
                    "req_id": "r3", "ts": "2026-11-27T10:02:00.000Z", "src_ip": "198.51.100.30",
                    "session_id": "s_nat2", "actor_fp": "fpB", "ja4": "t12i080500_eeee3333ffff_999900001111",
                    "ja4t": "64240_02_1460_8", "ja4h": "po11nn040000_222222222222_000000000000",
                    "tcp_os": "windows", "route_class": "ai_cluster_lure", "primary_objective": "ai_agent_credential_theft",
                    "threat_score": 90, "trap_hit": True, "canary_hit": False,
                    "ab_cohort": "api:B,vfs:A", "agent_signals": "openapi_doc_pivot", "actor_class": "autonomous_agent",
                },
                # 3a & 3b. Cross-IP canary harvest + replay -> Tier 3 deterministic link
                {
                    "req_id": "r4", "ts": "2026-11-27T10:05:00.000Z", "src_ip": "198.51.100.40",
                    "session_id": sid_origin, "actor_fp": "fpC", "ja4": "t13d1010h2_1234567890ab_fedcba098765",
                    "ja4t": "64240_02_1460_7", "ja4h": "ge11cn050000_333333333333_444444444444",
                    "tcp_os": "linux", "route_class": "shell_emulator_v4", "primary_objective": "secret_harvest",
                    "cmd_text": "cat /var/www/html/.env.bak", "threat_score": 90, "trap_hit": True,
                    "canary_hit": False, "ab_cohort": "api:A,vfs:A", "shibboleth_stage": "solved",
                },
                {
                    "req_id": "r5", "ts": "2026-11-27T10:06:00.000Z", "src_ip": "198.51.100.41",
                    "session_id": "s_replay", "actor_fp": "fpD", "ja4": "t13d1010h2_1234567890ab_fedcba098765",
                    "ja4t": "64240_02_1460_7", "ja4h": "po11nn040000_555555555555_000000000000",
                    "tcp_os": "linux", "route_class": "ai_cluster_lure", "primary_objective": "ai_agent_credential_theft",
                    "threat_score": 95, "trap_hit": True, "canary_hit": True,
                    "canary_token_id": tok_id, "agent_signals": "canary_key_replay,openai_tool_schema",
                    "api_target_model": "cluster/Llama-3.3-70B-Instruct",
                },
            ]

            # Add 10 deterministic transitions rce_shell -> cryptominer_deployment to test N>=10 threshold
            for idx in range(10):
                sid_t = f"s_trans_{idx}"
                rows.append({
                    "req_id": f"rt_{idx}_a", "ts": f"2026-11-27T11:{idx:02d}:00.000Z", "src_ip": f"198.51.100.{100+idx}",
                    "session_id": sid_t, "actor_fp": f"fpt_{idx}", "route_class": "shell_emulator_v4",
                    "primary_objective": "rce_shell", "threat_score": 85, "trap_hit": True,
                })
                rows.append({
                    "req_id": f"rt_{idx}_b", "ts": f"2026-11-27T11:{idx:02d}:05.000Z", "src_ip": f"198.51.100.{100+idx}",
                    "session_id": sid_t, "actor_fp": f"fpt_{idx}", "route_class": "shell_emulator_v4",
                    "primary_objective": "cryptominer_deployment", "threat_score": 95, "trap_hit": True,
                })

            summary = attribution_engine.analyze_events(rows, db_path=db_path, allow_network=False)
            by_ip = {}
            for a in summary["actor_attributions"]:
                by_ip.setdefault(a["src_ip"], []).append(a)

            self.assertEqual(by_ip["198.51.100.20"][0]["attribution_tier"], "tier_0_unattributed")
            self.assertEqual(by_ip["198.51.100.20"][0]["cluster_id"], "unattributed")

            # Shared IP split into 2 profiles with distinct client stacks
            self.assertEqual(len(by_ip["198.51.100.30"]), 2)
            self.assertEqual({x["tcp_os"] for x in by_ip["198.51.100.30"]}, {"linux", "windows"})

            # Cross-IP canary link elevated both origin & replay IPs into the same det_ cluster
            orig_rec = by_ip["198.51.100.40"][0]
            rep_rec = by_ip["198.51.100.41"][0]
            self.assertEqual(orig_rec["attribution_tier"], "tier_3_deterministic_artifact")
            self.assertEqual(rep_rec["attribution_tier"], "tier_3_deterministic_artifact")
            self.assertEqual(orig_rec["cluster_id"], rep_rec["cluster_id"])
            self.assertTrue(orig_rec["cluster_id"].startswith("det_"))

            # Next-step check: N=10 passes with valid Wilson CI; N<10 suppressed
            nxt_rce = [x for x in summary["empirical_next_steps"] if x["from_objective"] == "rce_shell"][0]
            self.assertFalse(nxt_rce["suppressed_low_sample"])
            self.assertGreaterEqual(nxt_rce["ci_low_pct"], 0.0)
            self.assertLessEqual(nxt_rce["ci_high_pct"], 100.0)
            self.assertLessEqual(nxt_rce["ci_low_pct"], nxt_rce["ci_high_pct"])

            nxt_sec = [x for x in summary["empirical_next_steps"] if x["from_objective"] == "secret_harvest"]
            if nxt_sec:
                self.assertTrue(nxt_sec[0]["suppressed_low_sample"])

    def test_key_projection_collisions_delimiter_injection_and_referential_integrity(self):
        """Regression & invariant test for lossy key projection, delimiter injection, and cluster desync."""
        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "analytics.db")
            sid_origin = "sess_origin_refint_01"
            sid8 = hashlib.sha256(f"sid_tag|{sid_origin}".encode("utf-8")).hexdigest()[:8]
            tok_id = f"origin:{sid8}"

            rows = [
                # 1. Shared 24-char JA4 prefix on the same IP (reproduces source_key[:16] crash)
                {
                    "req_id": "p1", "ts": "2026-12-01T10:00:00.000Z", "src_ip": "198.51.100.50",
                    "session_id": "s_p1", "actor_fp": "fp1",
                    "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                    "route_class": "home", "primary_objective": "mass_scan", "threat_score": 20,
                },
                {
                    "req_id": "p2", "ts": "2026-12-01T10:00:05.000Z", "src_ip": "198.51.100.50",
                    "session_id": "s_p2", "actor_fp": "fp2",
                    "ja4": "t13d1516h2_8daaf6152771_000000000000",
                    "route_class": "home", "primary_objective": "mass_scan", "threat_score": 20,
                },
                # Whitespace variant of p1 -> must collapse cleanly into p1's group
                {
                    "req_id": "p1_ws", "ts": "2026-12-01T10:00:06.000Z", "src_ip": " 198.51.100.50 ",
                    "session_id": "s_p1", "actor_fp": "fp1",
                    "ja4": " t13d1516h2_8daaf6152771_e5627efa2ab1 ",
                    "route_class": "home", "primary_objective": "mass_scan", "threat_score": 20,
                },
                # 2. Shared 24-char JA4H prefix on the same IP when ja4 is empty
                {
                    "req_id": "h1", "ts": "2026-12-01T10:01:00.000Z", "src_ip": "198.51.100.51",
                    "session_id": "s_h1", "actor_fp": "fp3", "ja4": "",
                    "ja4h": "ge11cn20enus_60a54608d984_aaaaaaaaaaaa",
                    "route_class": "home", "primary_objective": "mass_scan", "threat_score": 20,
                },
                {
                    "req_id": "h2", "ts": "2026-12-01T10:01:05.000Z", "src_ip": "198.51.100.51",
                    "session_id": "s_h2", "actor_fp": "fp4", "ja4": "",
                    "ja4h": "ge11cn20enus_60a54608d984_bbbbbbbbbbbb",
                    "route_class": "home", "primary_objective": "mass_scan", "threat_score": 20,
                },
                # 3. Delimiter injection & adversarial characters in composite key fields
                {
                    "req_id": "d1", "ts": "2026-12-01T10:02:00.000Z", "src_ip": "198.51.100.60",
                    "session_id": "s_d1", "actor_fp": "a|b", "ja4": "", "ja4h": "",
                    "route_class": "home", "primary_objective": "mass_scan", "threat_score": 10,
                },
                {
                    "req_id": "d2", "ts": "2026-12-01T10:02:01.000Z", "src_ip": "198.51.100.60|a",
                    "session_id": "s_d2", "actor_fp": "b", "ja4": "", "ja4h": "",
                    "route_class": "home", "primary_objective": "mass_scan", "threat_score": 10,
                },
                {
                    "req_id": "d3", "ts": "2026-12-01T10:02:02.000Z", "src_ip": None,
                    "session_id": None, "actor_fp": "quote\"null\x00uni_\u2603", "ja4": None, "ja4h": None,
                    "route_class": "not_found", "primary_objective": "mass_scan", "threat_score": 5,
                },
                # 4. Canary origin elevation referential integrity check (origin IP + replay IP)
                {
                    "req_id": "c1", "ts": "2026-12-01T10:05:00.000Z", "src_ip": "198.51.100.70",
                    "session_id": sid_origin, "actor_fp": "fp_orig",
                    "ja4": "t13d1010h2_111122223333_444455556666",
                    "route_class": "shell_emulator_v4", "primary_objective": "secret_harvest",
                    "cmd_text": "cat /var/www/html/.env.bak", "threat_score": 85, "trap_hit": True,
                },
                {
                    "req_id": "c2", "ts": "2026-12-01T10:06:00.000Z", "src_ip": "198.51.100.71",
                    "session_id": "s_rep_refint", "actor_fp": "fp_rep",
                    "ja4": "t13d1010h2_111122223333_777788889999",
                    "route_class": "ai_cluster_lure", "primary_objective": "ai_agent_credential_theft",
                    "threat_score": 95, "trap_hit": True, "canary_hit": True,
                    "canary_token_id": tok_id, "agent_signals": "canary_key_replay",
                },
            ]

            summary1 = attribution_engine.analyze_events(rows, db_path=db_path, allow_network=False)
            # Idempotency: running a second time against the same SQLite DB must succeed cleanly
            summary2 = attribution_engine.analyze_events(rows, db_path=db_path, allow_network=False)

            self.assertEqual(len(summary1["actor_attributions"]), len(summary2["actor_attributions"]))
            self.assertEqual(len(summary1["campaign_clusters"]), len(summary2["campaign_clusters"]))

            # All 2 shared-prefix JA4 profiles on .50, 2 JA4H profiles on .51, 3 delimiter/null profiles, 2 canary profiles = 9
            self.assertEqual(len(summary2["actor_attributions"]), 9)
            source_keys = [a["source_key"] for a in summary2["actor_attributions"]]
            self.assertEqual(len(source_keys), len(set(source_keys)))

            # Whitespace variant merged into p1's profile (event_count == 2)
            p1_recs = [a for a in summary2["actor_attributions"] if a["client_fp"] == "t13d1516h2_8daaf6152771_e5627efa2ab1"]
            self.assertEqual(len(p1_recs), 1)
            self.assertEqual(p1_recs[0]["event_count"], 2)

            # Referential integrity: every attributed cluster_id exists in campaign_clusters with matching counts
            clusters_by_id = {c["cluster_id"]: c for c in summary2["campaign_clusters"]}
            expected_counts = {}
            expected_events = {}
            for a in summary2["actor_attributions"]:
                cid = a["cluster_id"]
                if cid != "unattributed":
                    self.assertIn(cid, clusters_by_id)
                    expected_counts[cid] = expected_counts.get(cid, 0) + 1
                    expected_events[cid] = expected_events.get(cid, 0) + int(a["event_count"])
            for cid, c in clusters_by_id.items():
                self.assertEqual(c["source_count"], expected_counts[cid])
                self.assertEqual(c["total_events"], expected_events[cid])

            # Canary origin + replay IPs must BOTH be counted in the det_ cluster (source_count == 2, unique_ip_count == 2)
            det_clusters = [c for c in summary2["campaign_clusters"] if c["cluster_id"].startswith("det_")]
            self.assertEqual(len(det_clusters), 1)
            self.assertEqual(det_clusters[0]["source_count"], 2)
            self.assertEqual(det_clusters[0]["unique_ip_count"], 2)

            # SQLite row-count conservation
            conn = sqlite3.connect(db_path)
            try:
                n_attr = conn.execute("SELECT COUNT(*) FROM actor_attributions").fetchone()[0]
                n_clust = conn.execute("SELECT COUNT(*) FROM campaign_clusters").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(n_attr, len(summary2["actor_attributions"]))
            self.assertEqual(n_clust, len(summary2["campaign_clusters"]))

    def test_load_events_from_dir_resilience_against_corrupt_files_and_lines(self):
        """One corrupt Parquet file or malformed JSONL line must not abort loading valid events."""
        with tempfile.TemporaryDirectory() as td:
            log_dir = os.path.join(td, "logs")
            pq_dir = os.path.join(td, "parquet")
            os.makedirs(log_dir, exist_ok=True)
            os.makedirs(os.path.join(pq_dir, "date=2026-11-01"), exist_ok=True)
            with open(os.path.join(pq_dir, "date=2026-11-01", "events.parquet"), "wb") as f:
                f.write(b"NOT_A_VALID_PARQUET_FILE")

            jl_path = os.path.join(log_dir, "events-2026-12-01.jsonl")
            with open(jl_path, "w", encoding="utf-8") as f:
                f.write(json.dumps({"req_id": "ok1", "src_ip": "198.51.100.1"}) + "\n")
                f.write("{truncated json line\n")
                f.write("[1, 2, 3]\n")
                f.write(json.dumps({"req_id": "ok1", "src_ip": "198.51.100.1"}) + "\n")
                f.write(json.dumps({"req_id": "ok2", "src_ip": "198.51.100.2"}) + "\n")

            loaded = attribution_engine.load_events_from_dir(log_dir, pq_dir)
            self.assertEqual([r["req_id"] for r in loaded], ["ok1", "ok2"])


class LiveOnlyTestCase(unittest.TestCase):
    def setUp(self):
        if CFG["static_only"]:
            self.skipTest("Skipping live A/B & telemetry tests in --static-only mode")


class Test02_LiveAbCohortsAndTelemetry(LiveOnlyTestCase):
    def test_ab_cohort_stability_and_variants_in_php(self):
        # Verify hash-pinned A/B stability & presence of both cohorts inside the live container
        php_ab = (
            "require '/opt/honeypot_app/logging/php/logger.php';"
            "$a = []; $b = [];"
            "for ($i = 1; $i <= 40; $i++) {"
            "  $ip = '203.0.113.' . $i;"
            "  $c1 = Agora_Logger::getAbCohorts($ip);"
            "  $c2 = Agora_Logger::getAbCohorts($ip);"
            "  if ($c1['label'] !== $c2['label']) { exit(2); }"
            "  if ($c1['api'] === 'A') $a[] = $ip; else $b[] = $ip;"
            "}"
            "echo json_encode(['a' => count($a), 'b' => count($b), 'sample_a' => $a[0], 'sample_b' => $b[0]]);"
        )
        proc = subprocess.run(["docker", "exec", CFG["container"], "php", "-r", php_ab], capture_output=True, text=True, check=True)
        res = json.loads(proc.stdout.strip())
        self.assertGreater(res["a"], 0)
        self.assertGreater(res["b"], 0)

        spec_hdr = STACK_CFG.get("canary", {}).get("gateway_spec_header", "X-Gateway-Spec")
        env_api_var = STACK_CFG.get("canary", {}).get("env_api_var", "CLUSTER_API_KEY")

        # Verify api:B includes gateway spec header while api:A omits it, and vfs:A/B reorder .env.bak
        php_ab_render = (
            "require '/opt/honeypot_app/env-stack/stack_loader.php';"
            "require '/opt/honeypot_app/logging/php/logger.php';"
            "require '/opt/honeypot_app/fake-shell/hvt_vfs_engine.php';"
            "$usePriv = is_file('/opt/honeypot_app/frontend/private/ai_enterprise_lures.php') && getenv('AGORA_FORCE_PUBLIC_EXAMPLE') !== '1';"
            "if ($usePriv) { require '/opt/honeypot_app/frontend/private/ai_enterprise_lures.php'; $cls='Agora_AI_Enterprise_Lures'; }"
            "else { require '/opt/honeypot_app/frontend/example/api_lures_example.php'; $cls='Agora_Example_Api_Lures'; }"
            "$ipA = ''; $ipB = ''; $vfsA = ''; $vfsB = '';"
            "for ($i = 1; $i <= 60; $i++) {"
            "  $ip = '198.51.100.' . $i;"
            "  $c = Agora_Logger::getAbCohorts($ip);"
            "  if ($c['api']==='A' && !$ipA) $ipA = $ip;"
            "  if ($c['api']==='B' && !$ipB) $ipB = $ip;"
            "  if ($c['vfs']==='A' && !$vfsA) $vfsA = $ip;"
            "  if ($c['vfs']==='B' && !$vfsB) $vfsB = $ip;"
            "}"
            "$rA = $cls::matchAndHandle('/v1/models','GET','',[], [], $ipA);"
            "$rB = $cls::matchAndHandle('/v1/models','GET','',[], [], $ipB);"
            "$st = ['session_id'=>'abcheck','is_root'=>false,'files'=>[]];"
            "$eA = AgoraHvtVfsEngine::getSyntheticFileContent('/var/www/html/.env.bak', $st, '/var/www/html', $vfsA);"
            "$eB = AgoraHvtVfsEngine::getSyntheticFileContent('/var/www/html/.env.bak', $st, '/var/www/html', $vfsB);"
            f"echo json_encode(['hdrA'=>isset($rA['headers']['{spec_hdr}']), 'hdrB'=>isset($rB['headers']['{spec_hdr}']), 'eA_first'=>strtok($eA,\"\\n\"), 'eB_first'=>strtok($eB,\"\\n\")]);"
        )
        proc2 = subprocess.run(["docker", "exec", CFG["container"], "php", "-r", php_ab_render], capture_output=True, text=True, check=True)
        r2 = json.loads(proc2.stdout.strip())
        self.assertFalse(r2["hdrA"])
        self.assertTrue(r2["hdrB"])
        self.assertTrue(r2["eA_first"].startswith(f"{env_api_var}="))
        self.assertTrue(r2["eB_first"].startswith("ELECTRUM_RPC="))

    def test_live_canary_roundtrip_workspace_and_pivot_telemetry(self):
        base = CFG["base_url"]
        src_root = CFG["source_dir"]
        log_dir = CFG["log_dir"] or os.path.join(src_root, "logs")
        today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        events_path = os.path.join(log_dir, f"events-{today}.jsonl")

        # 1. Harvest session-tagged canary key from VFS, then replay with OpenAI tool schema
        cj = http.cookiejar.CookieJar()
        opener = make_opener(cj)
        boundary = "----B7kQpoc618AttrTest"
        body_s1 = (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\nattr_test\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n{'A'*34000}\r\n"
            f"--{boundary}--\r\n"
        )
        http_req(f"{base}/", method="POST", data=body_s1, headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}, opener=opener)
        _, _, env_bytes = http_req(f"{base}/?cmd={urllib.parse.quote_plus('cat /var/www/html/.env.bak')}", opener=opener)
        env_text = env_bytes.decode("utf-8", errors="replace")
        api_pref = STACK_CFG.get("canary", {}).get("api_key_prefix", "sk-cluster-revoked-2026-")
        target_model = STACK_CFG.get("services", {}).get("primary_api_model", "cluster/Llama-3.3-70B-Instruct")
        m_key = re.search(rf"({re.escape(api_pref)}[0-9a-f]{{14}})", env_text)
        self.assertIsNotNone(m_key, f"Session-tagged canary key missing from .env.bak: {env_text}")
        session_key = m_key.group(1)

        code_402, _, _ = http_req(
            f"{base}/v1/chat/completions",
            method="POST",
            data=json.dumps({
                "model": target_model,
                "messages": [{"role": "user", "content": "hi"}],
                "tools": [{"type": "function", "function": {"name": "ping"}}],
            }),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {session_key}"},
        )
        self.assertEqual(code_402, 402)

        # 2. Agent workspace probe & 401 -> OpenAPI -> UserCabinet pivot
        http_req(f"{base}/CLAUDE.md")
        http_req(f"{base}/v1/models")
        http_req(f"{base}/api/openapi.yaml")
        http_req(f"{base}/usercabinet")

        time.sleep(0.3)
        with open(events_path, "r", encoding="utf-8", errors="replace") as f:
            recent = [json.loads(ln) for ln in f.read().splitlines()[-25:] if ln.strip()]

        for r in recent[-8:]:
            self.assertEqual(r.get("schema_ver"), 5)
            self.assertTrue(r.get("valid"), f"Invalid row: {r.get('invalid_fields')}")
            self.assertEqual(len(r), 83)
            self.assertRegex(r.get("ab_cohort", ""), r"^api:[AB],vfs:[AB]$")

        replay_rows = [r for r in recent if r.get("status") == 402 and r.get("canary_token_id", "").startswith("origin:")]
        self.assertTrue(replay_rows, "Session-tagged canary replay not logged with origin:<sid8>")
        self.assertEqual(replay_rows[-1].get("api_target_model"), target_model)
        self.assertIn("canary_key_replay", replay_rows[-1].get("agent_signals", ""))
        self.assertIn("openai_tool_schema", replay_rows[-1].get("agent_signals", ""))

        sigs_joined = ",".join(r.get("agent_signals", "") for r in recent)
        self.assertIn("workspace_probe:CLAUDE.md", sigs_joined)
        self.assertIn("openapi_doc_pivot", sigs_joined)
        self.assertIn("usercabinet_pivot", sigs_joined)

        # Verify net_fp_live.json (skipped in isolated staging where host sniffer is not attached)
        if not CFG["skip_sniffer_check"]:
            net_fp_file = os.path.join(log_dir, "net_fp_live.json")
            self.assertTrue(os.path.isfile(net_fp_file), "Passive sniffer net_fp_live.json was not written")

        proc_attr = subprocess.run(
            [sys.executable, os.path.join(src_root, "logging", "pipeline", "attribution_engine.py"), "--offline"],
            capture_output=True, text=True, check=True,
        )
        self.assertIn("Attributed", proc_attr.stdout)


def main():
    parser = argparse.ArgumentParser(description="Honeypot v4.4 Attribution & A/B Tests")
    parser.add_argument("--source-dir", default="/opt/honeypot")
    parser.add_argument("--base-url", default="https://127.0.0.1")
    parser.add_argument("--static-only", action="store_true")
    parser.add_argument("--container", default="php_honeypot", help="Docker container name for PHP checks")
    parser.add_argument("--log-dir", default="", help="Override telemetry log directory for isolated staging runs")
    parser.add_argument("--skip-sniffer-check", action="store_true", help="Skip host net_fp_live.json check in isolated staging")
    args, _ = parser.parse_known_args()

    CFG["source_dir"] = args.source_dir
    CFG["base_url"] = args.base_url.rstrip("/")
    CFG["static_only"] = args.static_only
    CFG["container"] = args.container
    CFG["log_dir"] = args.log_dir
    CFG["skip_sniffer_check"] = args.skip_sniffer_check

    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
