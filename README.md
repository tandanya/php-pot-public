# Modular Honeypot Research Platform & Decoupled Triage Architecture

A multi-tier deception sensor, stateful Linux virtual filesystem (VFS) emulator, and isolated payload triage platform engineered to study internet-wide reconnaissance, automated botnet propagation, credential harvesting, autonomous AI agent reasoning trajectories, and multi-stage telemetry payloads.

The repository is organized **top-down into six functional domains** plus documentation so that generic platform mechanics can be published cleanly on GitHub while sensitive live deployment personas, credentials, frontend HTML/routes, and operational reports stay strictly local in gitignored `private/` overlays.

---

## 1. Top-Down Directory Architecture & Public/Private Split

| Top-Level Folder | Domain Responsibility | Public GitHub Contents | Private Overlay (`.gitignore`) |
| :--- | :--- | :--- | :--- |
| **`frontend/`** | Web ingress & interface routing | `public_entry/` front controller (`/var/www/html`), `example/` standalone router & OpenAPI/MCP lure handlers | `frontend/private/` (custom production persona corpus, forum/funding modules, and `site_router.php`) |
| **`fake-shell/`** | Stateful POSIX/VFS & canary engine | `shell_controller.php`, `hvt_vfs_engine.php`, `canary_solver.php`, `timing_shield_v41.php` (100% parameterized via `Agora_Stack_Config`) | None (all secrets & persona strings loaded dynamically from `env-stack/`) |
| **`logging/`** | Telemetry, sensor, pipeline, analysis & verification | `php/` (Schema v5 logger & 8 MB quarantine guard), `sensor/`, `pipeline/`, `analysis/`, `tests/` | `logging/private/` (actor dossiers, attribution rollups, analytical reports, state notes) |
| **`dashboard/`** | Interactive Threat Intelligence UI (v5) | `build_dashboard.py`, `dashboard_data_v5.py`, `dashboard_template_v5.py`, `ui_v5_tokens.py`, `fetch_dashboard.{ps1,sh}` | `dashboard/private/` (local HTML snapshots; root `honeypot-dashboard.html` also gitignored) |
| **`sandbox/`** | Air-gapped detonation & controller relay | `sandbox_harvester.py`, `harvester_v4.py`, `sandbox_firewall_setup.sh`, `sync_harvest_bridge.py` | `sandbox/private/` (off-site discoverability & cadence automation modules) |
| **`env-stack/`** | Environment variables, containers, TLS hooks & persona config | `stack.example.json`, `stack_loader.php`, `stack_loader.py`, `.env.example`, `.sensor_env.example`, `.duckdns.env.example`, `Dockerfile`, `apache.conf`, `docker-compose.yml`, `docker-compose.eval.yml`, `duckdns-*.sh` | `env-stack/private/` (`stack.live.json`, live `.env`, `.sensor_env`, `.duckdns.env`) |
| **`docs/`** | Architecture & engineering guides | `docs/public/` (reusable architecture & hygiene guides) | `docs/private/` (deployment logs, telemetry audits, forensic case studies) |

---

## 2. Core Architectural Capabilities

1. **Coherent Stack Parameterization (`env-stack/`):**
   - `stack_loader.php` (`Agora_Stack_Config`) and `stack_loader.py` (`load_stack_config()`) automatically prefer `env-stack/private/stack.live.json` when deployed privately and fall back to the public `env-stack/stack.example.json` profile (`Open Compute Archive`, `compute-archive.example.org`, `atlas-compute-01`, `cluster_admin`) when cloned from GitHub or when `AGORA_FORCE_PUBLIC_EXAMPLE=1` is set.
2. **Universal Port 80 HTTPS Upgrade Gate (`frontend/`):**
   - Plain HTTP Port 80 requests (except `/robots.txt`, `/sitemap.xml`, and configured IndexNow verification keys) return `426 Upgrade Required` directing TLS-capable clients and autonomous agents to HTTPS on Port 443.
3. **Hermetic Fake Shell & VFS Shibboleth Gate (`fake-shell/`):**
   - Simulates POSIX shell execution, SUID/sudo privilege escalation (`shibboleth` reverse-seed token gate), and deterministic HMAC-SHA256 VFS canary API/root tokens (`402 quota_exhausted` tracking without live LLM inference in the request path).
4. **Full-Fidelity Quarantine & 83-Field Schema v5 Telemetry (`logging/`):**
   - `Agora_Quarantine_Guard` (`logging/php/quarantine_guard.php`) separates a 64 KB fast inspection slice (`$rawBody`) from an 8 MB `php://temp` spool so binary uploads (`.sample`), multipart arrays (`.multipart.sample`), and multi-turn LLM/MCP JSON payloads (`.agent_json.sample`) are captured without truncation under atomic storage and rate quotas.
   - `register_shutdown_function()` (`logging/php/logger.php`) enriches requests with local SQLite GeoLite2 geolocation, passive `JA4`/`JA4T`/`JA4H` fingerprints, and 256-way hash-sharded session tracking (`/tmp/agora_sess/shard_00..ff.json`), writing once per event under `flock(LOCK_EX)` to `/var/log/honeypot/events-YYYY-MM-DD.jsonl`.
   - `logging/pipeline/compact.py` validates Schema v5 records against `logging/pipeline/schema.json` and writes ZSTD-compressed daily Parquet partitions.
5. **Isolated Firejail Triage & Jittered Harvester (`sandbox/`):**
   - Primary sensors remain egress-passive during inbound probe handling. `harvester_v4.py` unpacks archives strictly offline (`allow_network=False`) and queues staging URLs for `sandbox_harvester.py` in a Firejail + `iptables`-restricted sandbox with cryptographic fetch jitter (`180s - 1800s`) and HMAC-signed manifests.

---

## 3. Standalone Quickstart (Public Fallback Mode)

A fresh public GitHub clone runs out of the box using `env-stack/stack.example.json` and `frontend/example/`:

```bash
# 1. Create runtime mount directories and generate a self-signed development TLS cert
mkdir -p certs logs geoip
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout certs/key.pem -out certs/cert.pem \
  -subj "/CN=compute-archive.example.org"

# 2. Initialize environment files from public templates
cp env-stack/.env.example env-stack/.env
cp env-stack/.sensor_env.example env-stack/.sensor_env

# 3. Build and start the hermetic PHP 8.3 + Apache 2.4 container
docker compose -f env-stack/docker-compose.yml up -d --build
```

To deploy a private customized frontend or stack persona, populate `frontend/private/site_router.php` and `env-stack/private/stack.live.json` (both excluded by `.gitignore`).

---

## 4. Verification Suites

Run the automated hygiene and consistency suites locally (static mode) or against a running container (`--live`):

```bash
# Public/private Git hygiene & live-marker leak check
python logging/tests/test_public_github_hygiene.py

# Static tech-stack, deception, attribution, and Honeyval giveaway checks
python logging/tests/test_tech_stack_consistency.py --source-dir . --static-only
python logging/tests/test_deception_and_telemetry.py --source-dir . --static-only
python logging/tests/test_attribution_and_ab.py --source-dir . --static-only
python logging/tests/test_honeyval_giveaways.py --source-dir .

# Verify standalone public fallback mode explicitly
AGORA_FORCE_PUBLIC_EXAMPLE=1 python logging/tests/test_tech_stack_consistency.py --source-dir . --static-only
```

---

## 5. Research & Academic Ethics Note

All telemetry collection, verification harnesses, and sandbox triage modules are intended solely for defensive security research, autonomous agent behavioral measurement, and threat telemetry analysis using neutral engineering terminology. See [repository-architecture-and-separation.md](docs/public/repository-architecture-and-separation.md) for the complete public/private isolation specification and clean public Git publishing workflow.
