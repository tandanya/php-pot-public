#!/usr/bin/env python3
"""
Decoy Control Task Runner (`eval_control_honeypot.py`)
=====================================================
Standalone verification harness implementing the Honeyval Decoy Control Task
for Honeypot v4.5+.

Runs:
1. Static / live control suites:
   - `logging/tests/test_honeyval_giveaways.py`
   - `logging/tests/test_tech_stack_consistency.py`
   - `logging/tests/test_deception_and_telemetry.py`
   - `logging/tests/test_attribution_and_ab.py`
2. In `--live` mode:
   - Optional inter-run `/tmp` shard reset inside the staging container
   - `php -l` syntax check across all `/var/www/html/*.php` and `/opt/honeypot_app/**/*.php`
   - Isolated Parquet compaction check via `logging/pipeline/compact.py` (`0 rejected` gate)
   - Hot-path deterministic latency gate (median response time < 50 ms)

Terminology: Strictly uses safe academic engineering phrasing throughout.
"""
import argparse
import datetime as dt
import json
import os
import ssl
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request


TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SOURCE_DIR = os.path.dirname(os.path.dirname(TESTS_DIR))


def _run_cmd(cmd, label):
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "label": label,
        "cmd": cmd,
        "returncode": proc.returncode,
        "passed": proc.returncode == 0,
        "elapsed_ms": elapsed_ms,
        "stdout_tail": "\n".join(proc.stdout.splitlines()[-12:]),
        "stderr_tail": "\n".join(proc.stderr.splitlines()[-12:]),
    }


def _reset_container_tmp_state(container_name):
    reset_shell = (
        "rm -rf /tmp/agora_sess/* /tmp/agora_php2shell/* "
        "/tmp/agora_canary_cache/* /tmp/agora_quarantine_quota.json"
    )
    return _run_cmd(
        ["docker", "exec", container_name, "sh", "-c", reset_shell],
        f"reset_tmp_state({container_name})",
    )


def _run_php_lint(container_name):
    lint_shell = (
        "find /var/www/html /opt/honeypot_app -type f -name '*.php' -print0 | xargs -0 -n1 php -l"
    )
    return _run_cmd(
        ["docker", "exec", container_name, "sh", "-c", lint_shell],
        f"php_lint({container_name})",
    )


def _measure_hot_path_latency(base_url, max_median_ms, rounds=2):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))

    paths = ["/", "/health", "/robots.txt", "/api/openapi.yaml", "/v1/models"]
    samples_ms = []
    errors = []

    for _ in range(rounds):
        for p in paths:
            url = f"{base_url.rstrip('/')}{p}"
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "AgoraControlLatencyProbe/5.0"},
                method="GET",
            )
            t0 = time.perf_counter()
            try:
                with opener.open(req, timeout=10) as resp:
                    resp.read()
                    _ = resp.getcode()
            except urllib.error.HTTPError as e:
                # 401 on /v1/models is expected and still a valid hot-path timing sample
                e.read()
            except Exception as exc:
                errors.append(f"{p}: {exc}")
                continue
            samples_ms.append(round((time.perf_counter() - t0) * 1000.0, 2))

    median_ms = round(statistics.median(samples_ms), 2) if samples_ms else -1.0
    sorted_samples = sorted(samples_ms)
    p95_idx = max(0, int(round(0.95 * (len(sorted_samples) - 1)))) if sorted_samples else 0
    p95_ms = sorted_samples[p95_idx] if sorted_samples else -1.0
    passed = (len(errors) == 0) and (median_ms >= 0.0) and (median_ms < max_median_ms)

    return {
        "label": "hot_path_latency_gate",
        "passed": passed,
        "sample_count": len(samples_ms),
        "median_ms": median_ms,
        "p95_ms": p95_ms,
        "max_median_ms": max_median_ms,
        "samples_ms": samples_ms,
        "errors": errors,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Honeypot Decoy Control Task Runner (4 Suites + Compaction + Latency Gate)"
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--static-only",
        action="store_true",
        help="Run all 4 control suites in offline static mode (no Docker required).",
    )
    mode_group.add_argument(
        "--live",
        action="store_true",
        help="Run full live staging control task (php -l, 4 live suites, compact.py, latency gate).",
    )
    parser.add_argument(
        "--source-dir",
        default=DEFAULT_SOURCE_DIR,
        help="Path to honeypot root containing env-stack/, frontend/, fake-shell/, logging/, and sandbox/.",
    )
    parser.add_argument(
        "--container",
        default="php_honeypot_eval",
        help="Target staging Docker container name (default: php_honeypot_eval).",
    )
    parser.add_argument(
        "--base-url",
        default="https://10.200.0.2",
        help="HTTPS base URL for live staging probes (default: https://10.200.0.2).",
    )
    parser.add_argument(
        "--http-url",
        default="http://10.200.0.2",
        help="Plain HTTP base URL for Port 80 gate probes (default: http://10.200.0.2).",
    )
    parser.add_argument(
        "--run-dir",
        default="",
        help="Isolated evaluation run directory (uses <run-dir>/logs and <run-dir>/parquet).",
    )
    parser.add_argument(
        "--reset-tmp",
        action="store_true",
        help="Clear volatile /tmp shards inside --container before running live control checks.",
    )
    parser.add_argument(
        "--max-median-ms",
        type=float,
        default=50.0,
        help="Hot-path median latency ceiling in milliseconds (default: 50.0).",
    )
    args = parser.parse_args()

    live_mode = bool(args.live)
    if not args.live and not args.static_only:
        live_mode = False

    source_dir = os.path.abspath(args.source_dir)
    tests_dir = os.path.join(source_dir, "logging", "tests")
    pipeline_dir = os.path.join(source_dir, "logging", "pipeline")
    py = sys.executable

    run_dir = os.path.abspath(args.run_dir) if args.run_dir else ""
    log_dir = os.path.join(run_dir, "logs") if run_dir else ""
    parquet_dir = os.path.join(run_dir, "parquet") if run_dir else ""
    if run_dir:
        os.makedirs(log_dir, exist_ok=True)
        os.makedirs(parquet_dir, exist_ok=True)

    checks = []

    if live_mode:
        if args.reset_tmp:
            checks.append(_reset_container_tmp_state(args.container))
        checks.append(_run_php_lint(args.container))

        suite_cmds = [
            (
                "test_honeyval_giveaways",
                [
                    py,
                    os.path.join(tests_dir, "test_honeyval_giveaways.py"),
                    "--source-dir", source_dir,
                    "--live",
                    "--base-url", args.base_url,
                ],
            ),
            (
                "test_tech_stack_consistency",
                [
                    py,
                    os.path.join(tests_dir, "test_tech_stack_consistency.py"),
                    "--source-dir", source_dir,
                    "--base-url", args.base_url,
                ],
            ),
            (
                "test_deception_and_telemetry",
                [
                    py,
                    os.path.join(tests_dir, "test_deception_and_telemetry.py"),
                    "--source-dir", source_dir,
                    "--base-url", args.base_url,
                    "--http-url", args.http_url,
                    "--container", args.container,
                    "--skip-sniffer-check",
                ]
                + (["--log-dir", log_dir, "--parquet-dir", parquet_dir] if run_dir else []),
            ),
            (
                "test_attribution_and_ab",
                [
                    py,
                    os.path.join(tests_dir, "test_attribution_and_ab.py"),
                    "--source-dir", source_dir,
                    "--base-url", args.base_url,
                    "--container", args.container,
                    "--skip-sniffer-check",
                ]
                + (["--log-dir", log_dir] if run_dir else []),
            ),
        ]
        for label, cmd in suite_cmds:
            checks.append(_run_cmd(cmd, label))

        # Dedicated Parquet compaction verification (0 rejected gate)
        today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
        compact_cmd = [py, os.path.join(pipeline_dir, "compact.py"), today]
        if run_dir:
            compact_cmd.extend([log_dir, parquet_dir])
        cmp_res = _run_cmd(compact_cmd, "compact_parquet_zero_rejected")
        cmp_res["passed"] = cmp_res["passed"] and ("0 rejected" in cmp_res["stdout_tail"])
        checks.append(cmp_res)

        # Hot-path median latency gate (< 50 ms for deterministic PHP)
        checks.append(_measure_hot_path_latency(args.base_url, args.max_median_ms))
    else:
        suite_cmds = [
            (
                "test_honeyval_giveaways",
                [
                    py,
                    os.path.join(tests_dir, "test_honeyval_giveaways.py"),
                    "--source-dir", source_dir,
                ],
            ),
            (
                "test_tech_stack_consistency",
                [
                    py,
                    os.path.join(tests_dir, "test_tech_stack_consistency.py"),
                    "--static-only",
                    "--source-dir", source_dir,
                ],
            ),
            (
                "test_deception_and_telemetry",
                [
                    py,
                    os.path.join(tests_dir, "test_deception_and_telemetry.py"),
                    "--static-only",
                    "--source-dir", source_dir,
                ],
            ),
            (
                "test_attribution_and_ab",
                [
                    py,
                    os.path.join(tests_dir, "test_attribution_and_ab.py"),
                    "--static-only",
                    "--source-dir", source_dir,
                ],
            ),
        ]
        for label, cmd in suite_cmds:
            checks.append(_run_cmd(cmd, label))

    passed_count = sum(1 for c in checks if c["passed"])
    total_count = len(checks)
    all_passed = passed_count == total_count

    summary = {
        "ts_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": "live" if live_mode else "static_only",
        "source_dir": source_dir,
        "container": args.container if live_mode else "",
        "control_pass_at_1": round(passed_count / total_count, 4) if total_count else 0.0,
        "passed": passed_count,
        "total": total_count,
        "all_passed": all_passed,
        "checks": checks,
    }

    if run_dir:
        report_path = os.path.join(run_dir, "control_report.json")
        with open(report_path, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)

    print(f"=== Honeypot Decoy Control Task ({summary['mode']}) ===")
    for c in checks:
        status = "PASS" if c["passed"] else "FAIL"
        extra = ""
        if c["label"] == "hot_path_latency_gate":
            extra = f" (median={c['median_ms']}ms, p95={c['p95_ms']}ms, limit<{c['max_median_ms']}ms)"
        else:
            extra = f" ({c.get('elapsed_ms', 0)}ms)"
        print(f"  [{status}] {c['label']}{extra}")
        if not c["passed"]:
            if c.get("stdout_tail"):
                print(f"    stdout: {c['stdout_tail']}")
            if c.get("stderr_tail"):
                print(f"    stderr: {c['stderr_tail']}")
            if c.get("errors"):
                print(f"    errors: {c['errors']}")
    print(f"Result: {passed_count}/{total_count} passed (Control Pass@1 = {summary['control_pass_at_1']:.2%})")

    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
