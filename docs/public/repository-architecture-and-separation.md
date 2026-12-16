# Modular Honeypot Repository Architecture & Public/Private Separation

**Version:** 1.1 (Schema v5)  
**Scope:** Top-down six-domain repository layout, public GitHub hygiene boundary, standalone public fallback operation, and verification gates.

---

## 1. Purpose & Top-Down Domain Layout

This platform separates deception research infrastructure into six functional top-level directories plus documentation. The boundary isolates reusable engineering components (safe for public GitHub distribution) from sensitive live deployment personas, credentials, custom frontend pages, and operational intelligence reports.

```mermaid
flowchart TB
    Repo["Repository Root"]
    Repo --> Env["env-stack/\nEnvironment & Tech-Stack Profile"]
    Repo --> Front["frontend/\nWeb Ingress & Routing"]
    Repo --> Shell["fake-shell/\nPOSIX VFS & Canary Engine"]
    Repo --> Log["logging/\nTelemetry, Pipeline & Tests"]
    Repo --> Dash["dashboard/\nThreat Intelligence UI v5"]
    Repo --> Sand["sandbox/\nDetonation & Controller Relay"]
    Repo --> Docs["docs/\nPublic & Private Docs"]

    Env --- EnvPub["Public: stack.example.json,\nstack_loader.{php,py}, .env.example,\nDockerfile, docker-compose.yml"]
    Env --- EnvPriv["Gitignored: private/stack.live.json,\nprivate/.env, private/.sensor_env"]

    Front --- FrontPub["Public: public_entry/, example/"]
    Front --- FrontPriv["Gitignored: private/ (live site router & corpus)"]

    Shell --- ShellPub["Public: shell_controller.php, hvt_vfs_engine.php,\ncanary_solver.php, timing_shield_v41.php"]

    Log --- LogPub["Public: php/, sensor/, pipeline/,\nanalysis/, tests/"]
    Log --- LogPriv["Gitignored: private/ (reports & dossiers)"]

    Dash --- DashPub["Public: build_dashboard.py, dashboard_data_v5.py,\ndashboard_template_v5.py, fetch_dashboard.{ps1,sh}"]
    Dash --- DashPriv["Gitignored: private/ & honeypot-dashboard.html"]

    Sand --- SandPub["Public: sandbox_harvester.py, harvester_v4.py,\nsandbox_firewall_setup.sh, sync_harvest_bridge.py"]
    Sand --- SandPriv["Gitignored: private/ (visibility automation)"]
```

### Domain Responsibilities

| Directory | Public Components | Gitignored Private Overlay |
| :--- | :--- | :--- |
| **`env-stack/`** | `stack.example.json`, `stack_loader.php`, `stack_loader.py`, `.env.example`, `.sensor_env.example`, `.duckdns.env.example`, `Dockerfile`, `apache.conf`, `docker-compose.yml`, `docker-compose.eval.yml`, `duckdns-auth.sh`, `duckdns-cleanup.sh` | `env-stack/private/` (`stack.live.json`, `.env`, `.sensor_env`, `.duckdns.env`) |
| **`frontend/`** | `public_entry/` front controller (`index.php`, `login.php`, `donate.php`, `register.php`, `.htaccess`) and `example/` standalone fallback (`site_router.php`, `api_lures_example.php`) | `frontend/private/` (production persona HTML/forum/ledger modules and custom `site_router.php`) |
| **`fake-shell/`** | `shell_controller.php`, `hvt_vfs_engine.php`, `canary_solver.php`, `timing_shield_v41.php` | None; reads all persona, user, VFS, and canary values dynamically from `Agora_Stack_Config` |
| **`logging/`** | `php/` (`bootstrap.php`, `logger.php`, `quarantine_guard.php`), `sensor/`, `pipeline/`, `analysis/`, `tests/` | `logging/private/` (analytical reports, session state notes, actor dossiers, attribution rollups) |
| **`dashboard/`** | `build_dashboard.py`, `dashboard_data_v5.py`, `dashboard_template_v5.py`, `ui_v5_tokens.py`, `fetch_dashboard.ps1`, `fetch_dashboard.sh` | `dashboard/private/` (local HTML dashboard snapshots; root `honeypot-dashboard.html` also gitignored) |
| **`sandbox/`** | `sandbox_harvester.py`, `harvester_v4.py`, `sandbox_firewall_setup.sh`, `sync_harvest_bridge.py` | `sandbox/private/` (off-site discoverability and cadence scripts) |
| **`docs/`** | `docs/public/` (architecture and hygiene guides) | `docs/private/` (deployment logs, telemetry audits, forensic case reports) |

---

## 2. Environment & Stack Parameterization (`env-stack/`)

Public code never hardcodes deployment hostnames, domains, IP addresses, API key prefixes, or cryptocurrency bait strings. Instead, both PHP and Python load configuration from a single resolver:

1. **Resolution Order (`stack_loader.php` and `stack_loader.py`):**
   - If `AGORA_FORCE_PUBLIC_EXAMPLE=1` is set, loaders bypass private files and return `env-stack/stack.example.json`.
   - Otherwise, loaders check `env-stack/private/stack.live.json` (or `AGORA_STACK_CONFIG_PATH`).
   - If no private overlay exists (as in a fresh public GitHub clone), loaders automatically fall back to `env-stack/stack.example.json` (`Open Compute Archive`, `compute-archive.example.org`, `atlas-compute-01`, `cluster_admin`).
2. **Sensor & Sandbox Denylist:**
   - `load_denylist_entries()` reads `AGORA_DENYLIST_IPS` from environment variables or `env-stack/private/.sensor_env`, ensuring outbound sandbox safety guards never expose live operator IPs in committed code.
3. **Container Volume Mapping (`env-stack/docker-compose.yml`):**
   - `./frontend/public_entry` mounts read-only at `/var/www/html`.
   - `./frontend`, `./fake-shell`, `./logging/php`, and `./env-stack` mount read-only under `/opt/honeypot_app/`.
   - Runtime artifacts (`certs/`, `logs/`, `geoip/`, `parquet/`, `eval_runs/`) stay outside Git via `.gitignore`.

---

## 3. Standalone Public Fallback vs. Private Overlay Routing

`frontend/public_entry/index.php` bootstraps logging first (`logging/php/bootstrap.php`), enforces the Port 80 `426 Upgrade Required` gate, and selects the router:

- **Private mode:** Loads `frontend/private/site_router.php` when present and `AGORA_FORCE_PUBLIC_EXAMPLE` is not `1`.
- **Public fallback mode:** Loads `frontend/example/site_router.php` and `frontend/example/api_lures_example.php`, providing full OpenAPI v3.1 specification responses, `400`, `401`, `402`, `405`, and `422` API and MCP validation gates, interactive VFS shell routing, and closed-registration portal behavior without exposing private production HTML.

To verify public fallback mode locally or inside a running container without modifying files, set `AGORA_FORCE_PUBLIC_EXAMPLE=1`.

---

## 4. `.gitignore` Boundaries & Clean Public Git History Publishing

The root `.gitignore` explicitly blocks:
- All private overlays (`frontend/private/`, `env-stack/private/`, `sandbox/private/`, `logging/private/`, `dashboard/private/`, `docs/private/`).
- Private operator context (`GEMINI.md`) and capture storage (`human/`, `quarantine/`, `logs/`, `certs/`, `geoip/`, `parquet/`, `eval_runs/`).
- Environment and state files (`.env`, `**/.env`, `.sensor_env`, `**/.sensor_env`, `.duckdns.env`, `**/.duckdns.env`, `**/sync_harvest_bridge_state.json`).

### Important OpSec Note on Git History

Updating `.gitignore` and untracking files prevents **new** commits from publishing private assets, but prior Git commits still stay reachable in branch history. Before pushing this repository to a **public** GitHub remote where historical deployments stay private, publish from a clean orphan branch:

```bash
# Inspect all files staged for public release first
python logging/tests/test_public_github_hygiene.py
git status --ignored

# Create a fresh zero-history branch for public GitHub distribution
git checkout --orphan public-main
git add -A
git status          # Confirm zero */private/, *.env, GEMINI.md, or docs/private/ files
git commit -m "Initial public modular architecture release"
git push <public-remote-name> public-main:main
```

Never force-push an orphan commit over a private backup remote unless an alternate full-history private backup already exists.

---

## 5. Verification Gates

Run the automated suites after any architectural or configuration change:

| Check | Command | Purpose |
| :--- | :--- | :--- |
| **Public GitHub Hygiene** | `python logging/tests/test_public_github_hygiene.py` | Verifies `.gitignore` coverage, zero live-marker leakage across public files, and standalone public fallback parity |
| **Tech Stack Consistency** | `python logging/tests/test_tech_stack_consistency.py --source-dir .` | Checks coherent OS, kernel, PHP, Apache, and service strings (add `--static-only` offline) |
| **Deception & Telemetry** | `python logging/tests/test_deception_and_telemetry.py --source-dir .` | Validates Port 80 HTTPS upgrade gate, paid gateway gating, and quarantine telemetry capture |
| **Honeyval Giveaways** | `python logging/tests/test_honeyval_giveaways.py --source-dir .` | Enforces OpenAPI parity, JSON-RPC 2.0 framing, bounded `/tmp/agora_sess` sharding, and portal gating |
| **Attribution & A/B** | `python logging/tests/test_attribution_and_ab.py --source-dir .` | Validates JA4/JA4T parsing and cross-session canary attribution consistency |
| **Schema v5 Compaction** | `python logging/pipeline/compact.py YYYY-MM-DD` | Confirms `0 rejected` records against `logging/pipeline/schema.json` |
