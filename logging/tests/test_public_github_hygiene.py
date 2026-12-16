#!/usr/bin/env python3
"""
Public GitHub Separation & Hygiene Verification Suite (`logging/tests/test_public_github_hygiene.py`).

Validates:
1. All private directories and secrets (`frontend/private/`, `env-stack/private/`,
   `sandbox/private/`, `logging/private/`, `docs/private/`, `GEMINI.md`, `human/`,
   `logs/`, `quarantine/`) are ignored by Git (`git check-ignore`).
2. Zero live persona, domain, IP, or secret markers appear in any non-gitignored
   public file across the repository.
3. Standalone public fallback mode (`AGORA_FORCE_PUBLIC_EXAMPLE=1`) works cleanly
   for both Python (`stack_loader.py`) and PHP (`Agora_Stack_Config`, `AgoraHvtVfsEngine`,
   `Agora_Example_Api_Lures`) when `php` CLI is available.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(TESTS_DIR))
ENV_STACK_DIR = os.path.join(REPO_ROOT, "env-stack")
if ENV_STACK_DIR not in sys.path:
    sys.path.insert(0, ENV_STACK_DIR)

from stack_loader import load_stack_config, load_denylist_entries


def _collect_forbidden_live_markers():
    """
    Derive live-only markers dynamically from `env-stack/private/stack.live.json`
    and `.sensor_env` so this public test file contains zero hardcoded secrets.
    """
    markers = set()
    live_json = os.path.join(ENV_STACK_DIR, "private", "stack.live.json")
    example_json = os.path.join(ENV_STACK_DIR, "stack.example.json")

    ex_vals = set()
    if os.path.isfile(example_json):
        with open(example_json, "r", encoding="utf-8") as f:
            ex_data = json.load(f)

        def _walk_ex(obj):
            if isinstance(obj, dict):
                for v in obj.values():
                    _walk_ex(v)
            elif isinstance(obj, list):
                for v in obj:
                    _walk_ex(v)
            elif isinstance(obj, str) and obj:
                ex_vals.add(obj)

        _walk_ex(ex_data)

    if os.path.isfile(live_json):
        with open(live_json, "r", encoding="utf-8") as f:
            live_data = json.load(f)

        def _walk_live(obj, key_path=""):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    _walk_live(v, f"{key_path}.{k}" if key_path else k)
            elif isinstance(obj, list):
                for v in obj:
                    _walk_live(v, key_path)
            elif isinstance(obj, str) and len(obj) >= 5:
                if obj not in ex_vals and "\n" not in obj:
                    markers.add(obj)

        _walk_live(live_data)

    for entry in load_denylist_entries(ENV_STACK_DIR):
        if len(entry) >= 5 and entry not in ex_vals:
            markers.add(entry)

    # Filter out generic infrastructure strings that legitimately match example/tech_stack
    generic_ok = {"10.104.0.8", "vllm/vllm-openai:v0.6.4", "Ubuntu 24.04.1 LTS"}
    return sorted(m for m in markers if m not in generic_ok)


def _iter_public_files():
    """Enumerate all non-private files intended for public GitHub."""
    public_roots = (
        "frontend/public_entry",
        "frontend/example",
        "fake-shell",
        "logging/php",
        "logging/sensor",
        "logging/pipeline",
        "logging/analysis",
        "logging/tests",
        "dashboard",
        "sandbox",
        "env-stack",
        "docs/public",
        ".github",
    )
    skip_dirs = {"private", "__pycache__", ".git", "eval_runs", "logs", "quarantine"}
    results = []
    for top_file in ("README.md", ".gitignore", "logging/README.md"):
        p = os.path.join(REPO_ROOT, *top_file.split("/"))
        if os.path.isfile(p):
            results.append(p)
    for rel in public_roots:
        base = os.path.join(REPO_ROOT, *rel.split("/"))
        if not os.path.isdir(base):
            continue
        for cur, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for fn in files:
                if fn.endswith((".pyc", ".db", ".parquet", ".sample")):
                    continue
                if fn in (".env", ".sensor_env", ".duckdns.env", "sync_harvest_bridge_state.json"):
                    continue
                results.append(os.path.join(cur, fn))
    return sorted(set(results))


class TestPublicGitHubHygiene(unittest.TestCase):
    def test_private_paths_are_gitignored(self):
        if not os.path.isdir(os.path.join(REPO_ROOT, ".git")) or not shutil.which("git"):
            self.skipTest("Not inside a git worktree; skipping git check-ignore")
        private_paths = [
            "frontend/private/site_router.php",
            "env-stack/private/stack.live.json",
            "env-stack/private/.sensor_env",
            "sandbox/private/visibility_seeder_v41.py",
            "logging/private/actor_dossiers.json",
            "dashboard/private/honeypot-dashboard.html",
            "docs/private/honeypot-walkthrough.md",
            "GEMINI.md",
            "human/test.txt",
            "logs/events-2026-01-01.jsonl",
            "quarantine/deadbeef.sample",
        ]
        for rel in private_paths:
            proc = subprocess.run(
                ["git", "-C", REPO_ROOT, "check-ignore", "-q", rel],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, f"Private path is NOT gitignored: {rel}")

    def test_zero_live_markers_in_public_files(self):
        markers = _collect_forbidden_live_markers()
        if not markers:
            self.skipTest("No private/stack.live.json present; skipping live-marker leak scan")
        public_files = _iter_public_files()
        self.assertGreater(len(public_files), 10)

        hits = []
        for fp in public_files:
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                txt = f.read()
            for needle in markers:
                if needle in txt:
                    hits.append(f"{os.path.relpath(fp, REPO_ROOT)} leaked '{needle}'")
        self.assertEqual(hits, [], f"Live private markers found in public files: {hits}")

    def test_public_standalone_example_fallback_python(self):
        old_val = os.environ.get("AGORA_FORCE_PUBLIC_EXAMPLE")
        try:
            os.environ["AGORA_FORCE_PUBLIC_EXAMPLE"] = "1"
            cfg = load_stack_config(ENV_STACK_DIR)
            self.assertEqual(cfg.get("domain"), "compute-archive.example.org")
            self.assertEqual(cfg.get("hostname"), "atlas-compute-01")
            self.assertEqual(cfg.get("shibboleth", {}).get("bin_name"), "cluster-elevate")
        finally:
            if old_val is None:
                os.environ.pop("AGORA_FORCE_PUBLIC_EXAMPLE", None)
            else:
                os.environ["AGORA_FORCE_PUBLIC_EXAMPLE"] = old_val

    def test_public_standalone_example_fallback_php(self):
        php_bin = shutil.which("php")
        if not php_bin:
            self.skipTest("Local php CLI unavailable on this host")
        script = (
            f"putenv('AGORA_FORCE_PUBLIC_EXAMPLE=1');"
            f"require '{REPO_ROOT}/env-stack/stack_loader.php';"
            f"require '{REPO_ROOT}/fake-shell/hvt_vfs_engine.php';"
            f"require '{REPO_ROOT}/frontend/example/api_lures_example.php';"
            "$r = Agora_Example_Api_Lures::matchAndHandle('/v1/models', 'GET', '', [], [], '198.51.100.5');"
            "$res = AgoraHvtVfsEngine::executeCommandLine('uname -n', '198.51.100.5', 'pubfallback');"
            "echo json_encode(['live'=>Agora_Stack_Config::isLiveProfile(), 'host'=>trim($res['output']), 'status'=>$r['status']]);"
        )
        proc = subprocess.run([php_bin, "-r", script], capture_output=True, text=True, check=True)
        out = json.loads(proc.stdout.strip())
        self.assertFalse(out["live"])
        self.assertEqual(out["host"], "atlas-compute-01")
        self.assertEqual(out["status"], 401)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
