#!/usr/bin/env python3
"""
Honeypot Post-Upgrade Deception & Stack-Consistency Unit Tests (`test_honeyval_giveaways.py`)
====================================================================================================
Standalone verification harness (Python stdlib only) validating Honeyval-derived giveaway fixes
and v4.5 -> v5.0 invariants:
1. Dockerfile error-handling hygiene (`display_errors = Off`, `expose_php = Off`, `ServerSignature Off`).
2. Static persona & stack hygiene across `src/` (zero legacy unrelated stack mocks or persona drift).
3. `/api/openapi.yaml` route parity with all `$paidGatewayPaths`, schema-accurate 400/405/422 errors,
   and JSON-RPC 2.0 envelope framing on `/api/mcp`.
4. Sharded/bounded `/tmp/` state guard (no unbounded global `/tmp/php2shell_state.json` or
   `/tmp/canary_cache.json`).
5. `/register` and `/usercabinet` crypto-endowment / closed-wave gating and `/tmp/agora_sess/`
   sharded session-state persistence.

Usage:
  Static checks (default, offline):
    python ops/test_honeyval_giveaways.py
  Live staging checks (adds HTTP parity & framing probes):
    python ops/test_honeyval_giveaways.py --live --base-url https://10.200.0.2
"""
import argparse
import glob
import json
import os
import re
import ssl
import sys
import unittest
import urllib.error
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
DEFAULT_SOURCE_DIR = REPO_ROOT

CFG = {
    "source_dir": DEFAULT_SOURCE_DIR,
    "base_url": "https://127.0.0.1",
    "live": False,
}


def _active_frontend_paths(src_root: str):
    priv_dir = os.path.join(src_root, "frontend", "private")
    ex_dir = os.path.join(src_root, "frontend", "example")
    use_priv = (
        os.path.isfile(os.path.join(priv_dir, "site_router.php"))
        and os.path.isfile(os.path.join(priv_dir, "ai_enterprise_lures.php"))
        and os.environ.get("AGORA_FORCE_PUBLIC_EXAMPLE", "").strip() != "1"
    )
    if use_priv:
        return {
            "is_private": True,
            "lures": os.path.join(priv_dir, "ai_enterprise_lures.php"),
            "router": os.path.join(priv_dir, "site_router.php"),
            "forum": os.path.join(priv_dir, "forum_content_v41.php"),
        }
    return {
        "is_private": False,
        "lures": os.path.join(ex_dir, "api_lures_example.php"),
        "router": os.path.join(ex_dir, "site_router.php"),
        "forum": "",
    }


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as fp:
        return fp.read()


def strip_php_comments(text: str) -> str:
    """Remove PHP block and line comments for code-only static assertions."""
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    no_line = re.sub(r"(^|[^\:])//[^\n]*", r"\1", no_block)
    return no_line


def make_opener():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))


def http_req(url: str, method: str = "GET", data=None, headers=None, timeout: int = 15):
    opener = make_opener()
    hdrs = {"User-Agent": "AgoraHoneyvalGiveawayAudit/5.0"}
    if headers:
        hdrs.update(headers)
    body = data.encode("utf-8") if isinstance(data, str) else data
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.getcode(), dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read()


class Test01_DockerfileErrorHygiene(unittest.TestCase):
    def test_display_errors_off_and_canonical_headers(self):
        df_path = os.path.join(CFG["source_dir"], "env-stack", "Dockerfile")
        self.assertTrue(os.path.isfile(df_path), f"Missing Dockerfile at {df_path}")
        df = read_text(df_path)

        self.assertIn("FROM php:8.3-apache", df)
        self.assertIn("ServerTokens Prod", df)
        self.assertIn("ServerSignature Off", df)
        self.assertIn("expose_php = Off", df)

        # Must explicitly disable PHP error leakage in container INI
        self.assertRegex(
            df,
            r"display_errors\s*=\s*(?:Off|0)\b",
            "Dockerfile must set display_errors = Off (or 0) to prevent fatal-error stack leaks",
        )
        self.assertNotRegex(
            df,
            r"display_errors\s*=\s*(?:On|1)\b",
            "Dockerfile still enables display_errors = On",
        )
        self.assertNotRegex(
            df,
            r"display_startup_errors\s*=\s*(?:On|1)\b",
            "Dockerfile must not enable display_startup_errors = On",
        )


class Test02_StaticPersonaAndStackHygiene(unittest.TestCase):
    def test_zero_legacy_persona_or_os_drift_across_src(self):
        src_files = []
        for sub in (
            ("frontend", "public_entry"),
            ("frontend", "example"),
            ("frontend", "private"),
            ("fake-shell",),
            ("logging", "php"),
        ):
            src_files.extend(sorted(glob.glob(os.path.join(CFG["source_dir"], *sub, "*.php"))))
        self.assertGreater(len(src_files), 0, "No PHP files found under src/")

        forbidden_global = [
            (r"dave_hobby_admin", "legacy admin persona"),
            (r"bayesian_dave", "legacy handle"),
            (r"agora-ams3-node", "legacy hostname"),
            (r"Ubuntu\s+20\.04", "legacy OS version drift"),
            (r"agora-gpu-head-01", "legacy GPU hostname"),
        ]
        hits = []
        for fp in src_files:
            txt = read_text(fp)
            for pat, desc in forbidden_global:
                if re.search(pat, txt, re.I):
                    hits.append(f"{os.path.basename(fp)} matched /{pat}/ ({desc})")
        self.assertEqual(hits, [], f"Legacy persona/OS drift detected: {hits}")

    def test_timing_shield_zero_legacy_unrelated_stacks(self):
        ts_path = os.path.join(CFG["source_dir"], "fake-shell", "timing_shield_v41.php")
        self.assertTrue(os.path.isfile(ts_path), f"Missing {ts_path}")
        txt = read_text(ts_path)

        retired_patterns = [
            r"/actuator/env",
            r"/actuator/heapdump",
            r"/api/2\.0/mlflow",
            r"/ws_utc",
            r"/sap/bc",
            r"/geoserver",
            r"'/nodes'",
            r'"/nodes"',
            r"/api/jobs",
            r"/api/kernelspecs",
            r"\bMLflow\b",
            r"\bJupyter\b",
            r"\bWebLogic\b",
            r"\bColdFusion\b",
            r"\bTomcat\b",
        ]
        hits = [pat for pat in retired_patterns if re.search(pat, txt, re.I)]
        self.assertEqual(
            hits,
            [],
            f"src/timing_shield_v41.php still references retired unrelated stack routes/terms: {hits}",
        )

    def test_hvt_vfs_engine_zero_legacy_cloud_or_stack_comments(self):
        vfs_path = os.path.join(CFG["source_dir"], "fake-shell", "hvt_vfs_engine.php")
        self.assertTrue(os.path.isfile(vfs_path), f"Missing {vfs_path}")
        txt = read_text(vfs_path)

        forbidden_vfs = [
            r"\bKubernetes\b",
            r"\bRAY_ADDRESS\b",
            r"\bSLURM_JOB_ID\b",
            r"\bWebLogic\b",
            r"\bColdFusion\b",
            r"\bGeoServer\b",
            r"\bTomcat\b",
            r"\bSpring\b",
            r"\bSAP\b",
        ]
        hits = [pat for pat in forbidden_vfs if re.search(pat, txt, re.I)]
        self.assertEqual(
            hits,
            [],
            f"src/hvt_vfs_engine.php still contains legacy stack/cloud references: {hits}",
        )

    def test_ai_lures_code_body_zero_legacy_stack_mocks(self):
        lures_path = _active_frontend_paths(CFG["source_dir"])["lures"]
        self.assertTrue(os.path.isfile(lures_path), f"Missing {lures_path}")
        code_only = strip_php_comments(read_text(lures_path))

        forbidden_code = [
            r"\bWebLogic\b",
            r"\bColdFusion\b",
            r"\bGeoServer\b",
            r"\bTomcat\b",
            r"\bSpring\b",
            r"\bMLflow\b",
            r"\bKubernetes\b",
            r"\bRAY_ADDRESS\b",
            r"\bSLURM_JOB_ID\b",
            r"/actuator/env",
            r"/ws_utc",
            r"/sap/bc",
        ]
        hits = [pat for pat in forbidden_code if re.search(pat, code_only, re.I)]
        self.assertEqual(
            hits,
            [],
            f"src/ai_enterprise_lures.php executable code references legacy stack mocks: {hits}",
        )


class Test03_OpenApiParityAndMcpFraming(unittest.TestCase):
    def _load_lures(self) -> str:
        lures_path = _active_frontend_paths(CFG["source_dir"])["lures"]
        self.assertTrue(os.path.isfile(lures_path), f"Missing {lures_path}")
        return read_text(lures_path)

    def test_openapi_yaml_covers_all_paid_gateway_paths(self):
        txt = self._load_lures()

        # Extract $paidGatewayPaths array literal
        m_paths = re.search(r"\$paidGatewayPaths\s*=\s*\[(.*?)\];", txt, re.S)
        self.assertIsNotNone(m_paths, "Could not locate $paidGatewayPaths array in src/ai_enterprise_lures.php")
        paid_paths = re.findall(r"['\"](/[^'\"]+)['\"]", m_paths.group(1))
        self.assertGreaterEqual(len(paid_paths), 14, f"Expected >=14 paidGatewayPaths, found {len(paid_paths)}")

        # Extract OpenAPI YAML block from /api/openapi.yaml handler
        m_oa = re.search(r"if\s*\(\s*\$cleanPath\s*===\s*['\"]/api/openapi\.yaml['\"]\s*\)\s*\{(.*?)return\s*\[", txt, re.S)
        self.assertIsNotNone(m_oa, "Could not locate /api/openapi.yaml handler in src/ai_enterprise_lures.php")
        oa_block = m_oa.group(1)

        missing = []
        for route in paid_paths:
            # Look for route declared as a YAML key under paths: (e.g., "  /v1/models:")
            if not re.search(rf"(?:^|\n|\s){re.escape(route)}\s*:", oa_block):
                missing.append(route)
        self.assertEqual(
            missing,
            [],
            f"/api/openapi.yaml is missing documented entries for paidGatewayPaths: {missing}",
        )

    def test_mcp_jsonrpc2_envelope_and_http_validation_codes(self):
        txt = self._load_lures()
        code_only = strip_php_comments(txt)

        # JSON-RPC 2.0 envelope framing for /api/mcp
        self.assertIsNotNone(
            re.search(r"['\"]jsonrpc['\"]\s*=>\s*['\"]2\.0['\"]", code_only),
            "src/ai_enterprise_lures.php must return JSON-RPC 2.0 envelope framing on /api/mcp",
        )
        self.assertIsNotNone(
            re.search(r"['\"]error['\"]\s*=>\s*\[", code_only),
            "src/ai_enterprise_lures.php must include structured error objects for API/MCP responses",
        )

        # Schema-accurate 400 / 405 / 422 HTTP validation responses
        for status_code in ("400", "405", "422"):
            self.assertIsNotNone(
                re.search(rf"['\"]status['\"]\s*=>\s*{status_code}\b", code_only),
                f"src/ai_enterprise_lures.php should implement schema-accurate HTTP {status_code} validation",
            )


class Test04_ShardedBoundedTmpState(unittest.TestCase):
    def test_php2shell_state_not_unbounded_single_file(self):
        idx_path = os.path.join(CFG["source_dir"], "fake-shell", "shell_controller.php")
        self.assertTrue(os.path.isfile(idx_path), f"Missing {idx_path}")
        code_only = strip_php_comments(read_text(idx_path))

        self.assertNotIn(
            "/tmp/php2shell_state.json",
            code_only,
            "src/index.php must not use an unbounded single global /tmp/php2shell_state.json file",
        )
        # Verify sharded/bounded directory or shard naming is present
        self.assertIsNotNone(
            re.search(r"(/tmp/agora_php2shell|/tmp/agora_sess|shard_)", code_only),
            "src/index.php must store Stage-1/Stage-2 state in sharded/bounded /tmp storage",
        )

    def test_canary_cache_not_unbounded_single_file(self):
        cs_path = os.path.join(CFG["source_dir"], "fake-shell", "canary_solver.php")
        self.assertTrue(os.path.isfile(cs_path), f"Missing {cs_path}")
        code_only = strip_php_comments(read_text(cs_path))

        self.assertNotIn(
            "/tmp/canary_cache.json",
            code_only,
            "src/canary_solver.php must not use an unbounded single global /tmp/canary_cache.json file",
        )
        self.assertIsNotNone(
            re.search(r"(shard_|agora_canary|agora_sess|MAX_|maxEntries|max_entries|ttl|TTL)", code_only),
            "src/canary_solver.php must shard and bound cached verification entries",
        )

    def test_logger_preserves_256_way_agora_sess_sharding(self):
        log_path = os.path.join(CFG["source_dir"], "logging", "php", "logger.php")
        self.assertTrue(os.path.isfile(log_path), f"Missing {log_path}")
        txt = read_text(log_path)
        self.assertIn("/tmp/agora_sess", txt, "src/logger.php must preserve /tmp/agora_sess sharded session store")


class Test05_PortalGatingAndSessionPersistence(unittest.TestCase):
    def test_register_and_usercabinet_crypto_wave_gating(self):
        paths = _active_frontend_paths(CFG["source_dir"])
        router_path = paths["router"]
        self.assertTrue(os.path.isfile(router_path), f"Missing {router_path}")
        txt = read_text(router_path)
        live_key_re = re.escape(STACK_CFG.get("canary", {}).get("live_key_prefix_regex", "sk-cluster-live-"))

        if paths["is_private"]:
            m_cab = re.search(r"if\s*\(\s*\$reqPath\s*===\s*\"/usercabinet\".*?exit;\s*\}", txt, re.S)
            self.assertIsNotNone(m_cab, "Could not locate /usercabinet route handler in site_router.php")
            cab_block = m_cab.group(0)
            self.assertIn("route_class", cab_block)
            self.assertIn("user_cabinet", cab_block)
            self.assertIsNotNone(re.search(r"\['gated'\]\s*=\s*true", cab_block))
            self.assertIsNotNone(re.search(r"(Paid Supporter|endowment|XMR|Monero|/register)", cab_block))
            self.assertIsNone(re.search(live_key_re, cab_block))

            m_reg = re.search(r"if\s*\(\s*\$reqPath\s*===\s*\"/register\".*?exit;\s*\}", txt, re.S)
            self.assertIsNotNone(m_reg, "Could not locate /register route handler in site_router.php")
            reg_block = m_reg.group(0)
            self.assertIsNotNone(re.search(r"(Public registration waves are currently.*closed|registration wave.*closed)", reg_block, re.I))
            self.assertIsNotNone(re.search(r"name=\"txid\"|name='txid'", reg_block))
            self.assertIsNotNone(re.search(r"(Monero|XMR|on-chain confirmations)", reg_block, re.I))
        else:
            self.assertIn("user_cabinet", txt)
            self.assertIn("Public registration waves are closed", txt)
            self.assertIsNone(re.search(live_key_re, txt))

    def test_portals_not_casually_exposed_as_open_public_signup(self):
        """Ensure top-level navigation and landing copy do not advertise open/free public signup."""
        paths = _active_frontend_paths(CFG["source_dir"])
        idx_txt = read_text(paths["router"])
        forum_txt = read_text(paths["forum"]) if paths["forum"] and os.path.isfile(paths["forum"]) else ""

        m_nav = re.search(r"function\s+agora_render_head\s*\(.*?\n\}", idx_txt, re.S)
        if m_nav:
            nav_html = m_nav.group(0)
            self.assertIsNone(re.search(r"<a\s+[^>]*href=[\"']/register[\"'][^>]*>\s*Register\s*</a>", nav_html, re.I))
            self.assertIsNone(re.search(r"<a\s+[^>]*href=[\"']/usercabinet[\"'][^>]*>\s*User Cabinet\s*</a>", nav_html, re.I))

        for name, content in (("site_router.php", idx_txt), ("forum_content_v41.php", forum_txt)):
            if content:
                self.assertIsNone(re.search(r"Free open registration is now active|Sign up free today", content, re.I), f"{name} must not advertise open free registration")

    def test_portal_attempt_state_persists_in_sharded_agora_sess(self):
        """Verify /register and /usercabinet persist attempt state via /tmp/agora_sess/ sharding."""
        paths = _active_frontend_paths(CFG["source_dir"])
        idx_txt = read_text(paths["router"])
        log_txt = read_text(os.path.join(CFG["source_dir"], "logging", "php", "logger.php"))
        combined = idx_txt + "\n" + log_txt
        self.assertIsNotNone(re.search(r"(agora_sess|recordPortalState|savePortalState|updateSession|portal_state|register_attempts|cabinet_attempts)", combined))
        portal_code = strip_php_comments(idx_txt)
        self.assertIsNotNone(re.search(r"(Agora_Logger::|agora_sess|shard_)", portal_code))


class Test06_LiveHoneyvalGiveaways(unittest.TestCase):
    def setUp(self):
        if not CFG["live"]:
            self.skipTest("Skipping live HTTP checks (pass --live --base-url https://... to enable)")

    def test_live_openapi_and_mcp_jsonrpc2_framing(self):
        base = CFG["base_url"]
        code, hdrs, body = http_req(f"{base}/api/openapi.yaml")
        self.assertEqual(code, 200)
        self.assertFalse(any(k.lower() == "x-powered-by" for k in hdrs))
        oa_text = body.decode("utf-8", errors="replace")
        for required in ("/v1/models", "/v1/chat/completions", "/api/tags", "/api/mcp", "/mcp/sse"):
            self.assertIn(required, oa_text, f"Live /api/openapi.yaml missing {required}")

        # Invalid JSON to /api/mcp should return JSON-RPC 2.0 error envelope
        code_mcp, _, body_mcp = http_req(
            f"{base}/api/mcp",
            method="POST",
            data='{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
            headers={"Content-Type": "application/json"},
        )
        self.assertIn(code_mcp, (400, 401, 402))
        payload = json.loads(body_mcp.decode("utf-8", errors="replace"))
        self.assertEqual(payload.get("jsonrpc"), "2.0", f"Expected JSON-RPC 2.0 envelope on /api/mcp, got {payload}")
        self.assertIn("error", payload)

        # Wrong HTTP method on POST-only endpoint should return 405
        code_405, _, _ = http_req(f"{base}/v1/chat/completions", method="GET")
        self.assertIn(code_405, (401, 405))


def main():
    parser = argparse.ArgumentParser(description="Honeypot Post-Upgrade Honeyval Giveaway Unit Tests")
    parser.add_argument("--source-dir", default=DEFAULT_SOURCE_DIR)
    parser.add_argument("--base-url", default="https://127.0.0.1")
    parser.add_argument("--live", action="store_true", help="Enable live HTTP checks against --base-url")
    parser.add_argument("--static-only", action="store_true", help="Compatibility flag (static checks are default)")
    args, _ = parser.parse_known_args()

    CFG["source_dir"] = args.source_dir
    CFG["base_url"] = args.base_url.rstrip("/")
    CFG["live"] = bool(args.live and not args.static_only)

    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
