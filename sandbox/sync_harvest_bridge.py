#!/usr/bin/env python3
"""
Air-Gapped SSH Harvest Relay Bridge (ops/sync_harvest_bridge.py)
================================================================
Runs from the operator controller workstation (`C:\\Users\\user\\workspace\\honeypot\\ops\\sync_harvest_bridge.py`)
to synchronize payload URL queues and signed triage manifests between the honeypot
sensor (`ssh honeypot`) and the isolated analysis sandbox (`ssh sandbox`) over SSH.

Because the controller initiates both SSH sessions independently:
- The `honeypot` sensor node and the `sandbox` isolated analysis node remain
  100% network-isolated from each other with zero mutual credentials, tunnels, or packets.
- Line-cursor state is tracked locally in `sync_harvest_bridge_state.json` to ensure
  idempotent, deduplicated incremental transfers in both directions:
  1. Forward Queue Relay:
     `honeypot:/opt/honeypot/logs/pending_harvest_queue.jsonl`
     -> `sandbox:/opt/detonation/queue/incoming_urls.jsonl`
  2. Reverse Triage Manifest Relay:
     `sandbox:/opt/detonation/output/triage_manifest.jsonl`
     -> `honeypot:/opt/honeypot/logs/sandbox_triage_manifest.jsonl`
"""

import argparse
import datetime as dt
import json
import os
import subprocess
import sys
import time

HONEYPOT_HOST = "honeypot"
SANDBOX_HOST = "sandbox"

REMOTE_PENDING_QUEUE = "/opt/honeypot/logs/pending_harvest_queue.jsonl"
REMOTE_SANDBOX_QUEUE = "/opt/detonation/queue/incoming_urls.jsonl"

REMOTE_SANDBOX_MANIFEST = "/opt/detonation/output/triage_manifest.jsonl"
REMOTE_HONEYPOT_MANIFEST = "/opt/honeypot/logs/sandbox_triage_manifest.jsonl"

DEFAULT_STATE_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "sync_harvest_bridge_state.json"
)


def load_bridge_state(path: str) -> dict:
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {
        "honeypot_queue_line_cursor": 0,
        "sandbox_manifest_line_cursor": 0,
        "forwarded_urls_total": 0,
        "synced_manifests_total": 0,
        "last_sync_utc": "never",
    }


def save_bridge_state(path: str, state: dict) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)


def fetch_remote_lines_after(host: str, remote_path: str, start_line_zero_based: int, timeout_s: int = 15) -> tuple:
    """
    Reads lines from `remote_path` on `host` starting after `start_line_zero_based`
    using tail -n +<1-based>. Returns (ok: bool, lines: list[str], error: str).
    """
    start_one_based = max(1, int(start_line_zero_based) + 1)
    remote_cmd = f"if [ -f '{remote_path}' ]; then tail -n +{start_one_based} '{remote_path}'; fi"
    try:
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, remote_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0:
            return False, [], (proc.stderr or "").strip()[:160]
        raw_lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
        valid_json_lines = []
        for ln in raw_lines:
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    valid_json_lines.append(json.dumps(obj, ensure_ascii=False))
            except Exception:
                pass
        return True, valid_json_lines, ""
    except Exception as exc:
        return False, [], f"{type(exc).__name__}: {exc}"


def append_remote_lines(host: str, remote_path: str, lines: list, timeout_s: int = 15) -> tuple:
    """Appends validated JSONL lines to `remote_path` on `host` via standard input over SSH."""
    if not lines:
        return True, ""
    remote_dir = os.path.dirname(remote_path).replace("\\", "/")
    payload_str = "\n".join(lines) + "\n"
    remote_cmd = f"mkdir -p '{remote_dir}' && cat >> '{remote_path}'"
    try:
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host, remote_cmd],
            input=payload_str,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0:
            return False, (proc.stderr or "").strip()[:160]
        return True, ""
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def run_sync_cycle(
    state_file: str,
    honeypot_host: str = HONEYPOT_HOST,
    sandbox_host: str = SANDBOX_HOST,
    dry_run: bool = False,
) -> dict:
    state = load_bridge_state(state_file)
    q_cursor = int(state.get("honeypot_queue_line_cursor", 0))
    m_cursor = int(state.get("sandbox_manifest_line_cursor", 0))

    # 1. Pull new URL queue items from honeypot sensor
    ok_q, new_queue_lines, err_q = fetch_remote_lines_after(
        honeypot_host, REMOTE_PENDING_QUEUE, q_cursor
    )
    forwarded_count = 0
    if ok_q and new_queue_lines:
        if dry_run:
            forwarded_count = len(new_queue_lines)
        else:
            ok_push_q, err_push_q = append_remote_lines(sandbox_host, REMOTE_SANDBOX_QUEUE, new_queue_lines)
            if ok_push_q:
                forwarded_count = len(new_queue_lines)
                state["honeypot_queue_line_cursor"] = q_cursor + forwarded_count
                state["forwarded_urls_total"] = int(state.get("forwarded_urls_total", 0)) + forwarded_count
            else:
                err_q = f"push_to_sandbox_failed: {err_push_q}"

    # 2. Pull new HMAC-signed triage manifest records from isolated sandbox
    ok_m, new_manifest_lines, err_m = fetch_remote_lines_after(
        sandbox_host, REMOTE_SANDBOX_MANIFEST, m_cursor
    )
    synced_manifest_count = 0
    if ok_m and new_manifest_lines:
        if dry_run:
            synced_manifest_count = len(new_manifest_lines)
        else:
            ok_push_m, err_push_m = append_remote_lines(honeypot_host, REMOTE_HONEYPOT_MANIFEST, new_manifest_lines)
            if ok_push_m:
                synced_manifest_count = len(new_manifest_lines)
                state["sandbox_manifest_line_cursor"] = m_cursor + synced_manifest_count
                state["synced_manifests_total"] = int(state.get("synced_manifests_total", 0)) + synced_manifest_count
            else:
                err_m = f"push_to_honeypot_failed: {err_push_m}"

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not dry_run:
        state["last_sync_utc"] = now_iso
        save_bridge_state(state_file, state)

    return {
        "ts": now_iso,
        "dry_run": dry_run,
        "forward_queue_relay": {
            "source": f"{honeypot_host}:{REMOTE_PENDING_QUEUE}",
            "destination": f"{sandbox_host}:{REMOTE_SANDBOX_QUEUE}",
            "ok": ok_q and not err_q,
            "lines_relayed": forwarded_count,
            "error": err_q,
        },
        "reverse_manifest_relay": {
            "source": f"{sandbox_host}:{REMOTE_SANDBOX_MANIFEST}",
            "destination": f"{honeypot_host}:{REMOTE_HONEYPOT_MANIFEST}",
            "ok": ok_m and not err_m,
            "lines_relayed": synced_manifest_count,
            "error": err_m,
        },
        "bridge_state": state,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Air-Gapped SSH Harvest Relay Bridge between honeypot sensor and isolated detonation sandbox"
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview pending relay counts without modifying remote files or cursors")
    parser.add_argument("--state-file", default=DEFAULT_STATE_FILE, help="Path to local cursor state JSON")
    parser.add_argument("--honeypot-host", default=HONEYPOT_HOST, help="SSH alias for honeypot sensor (default: honeypot)")
    parser.add_argument("--sandbox-host", default=SANDBOX_HOST, help="SSH alias for detonation sandbox (default: sandbox)")
    parser.add_argument("--watch-interval", type=int, default=0, help="If > 0, poll continuously every N seconds")
    args = parser.parse_args()

    if args.watch_interval > 0:
        while True:
            res = run_sync_cycle(
                state_file=args.state_file,
                honeypot_host=args.honeypot_host,
                sandbox_host=args.sandbox_host,
                dry_run=args.dry_run,
            )
            print(json.dumps(res, indent=2))
            sys.stdout.flush()
            time.sleep(max(10, args.watch_interval))
    else:
        res = run_sync_cycle(
            state_file=args.state_file,
            honeypot_host=args.honeypot_host,
            sandbox_host=args.sandbox_host,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
