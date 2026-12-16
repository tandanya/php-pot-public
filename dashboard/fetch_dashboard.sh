#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
WORKSPACE_ROOT="$(cd "${REPO_ROOT}/.." && pwd)"
mkdir -p "${REPO_ROOT}/logs" "${REPO_ROOT}/quarantine"

echo "[*] Refreshing attribution rollup, visitor digests, and Dashboard v5.2 on remote host..."
ssh honeypot "python3 /opt/honeypot/logging/pipeline/export_attribution_rollup.py /opt/honeypot/logs /opt/honeypot/parquet /opt/honeypot/logs/attribution_rollup.json && python3 /opt/honeypot/dashboard/build_dashboard.py"

echo "[*] Syncing new quarantine artifacts..."
rsync -az --ignore-existing honeypot:/opt/honeypot/logs/quarantine/ "${REPO_ROOT}/quarantine/" || true

echo "[*] Downloading visitor_digests.json & honeypot-dashboard.html..."
scp honeypot:/opt/honeypot/logs/visitor_digests.json "${REPO_ROOT}/logs/visitor_digests.json"
scp honeypot:/opt/honeypot/logs/honeypot-dashboard.html "${WORKSPACE_ROOT}/honeypot-dashboard.html"
cp -f "${WORKSPACE_ROOT}/honeypot-dashboard.html" "${REPO_ROOT}/logs/honeypot-dashboard.html"

echo "[+] Done! Dashboard v5.2 saved to ${WORKSPACE_ROOT}/honeypot-dashboard.html"
