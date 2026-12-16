# Logging, Quarantine & Telemetry Architecture (`logging/`)

**Version:** 1.0 (Schema v5)  
**Scope:** End-to-end telemetry capture, stream spooling, session tracking, host port traps, Parquet compaction, and attribution inside `logging/`.

---

## 1. Subdirectory Structure

| Subdirectory | Role | Core Files |
| :--- | :--- | :--- |
| **`logging/php/`** | Ask spooling, GeoIP lookup, session state, classification, and atomic JSONL output | `bootstrap.php`, `logger.php`, `quarantine_guard.php` |
| **`logging/sensor/`** | Host-level passive TCP/TLS packet sniffer, port traps, and UTC log tailer | `agora_sensor_v3.py`, `net_fp_sniffer.py` |
| **`logging/pipeline/`** | Schema validation, ZSTD Parquet compaction, SQLite rollups, GeoIP build, and attribution | `schema.json`, `compact.py`, `build_geoip_db.py`, `attribution_engine.py`, `export_attribution_rollup.py`, `backfill_v3.py` |
| **`logging/analysis/`** | Command-line inspection utilities for JSONL, Parquet, shell logs, and quarantine | `analyze_24h.py`, `query_parquet.py`, `inspect_quarantine.py`, `verify_logs.py`, and 7 inspection scripts |
| **`logging/tests/`** | Public hygiene, stack consistency, telemetry, attribution, and ReAct evaluation suites | `test_public_github_hygiene.py`, `test_tech_stack_consistency.py`, `test_deception_and_telemetry.py`, `test_attribution_and_ab.py`, `test_honeyval_giveaways.py`, `eval_*.py` |
| **`logging/private/`** | Gitignored local dossiers, rollups, summary reports, and session notes | `actor_dossiers.json`, `attribution_rollup.json`, `honeypot_24h_report.json`, `honeypot_full_report.json`, `SESSION_STATE.md` |

---

## 2. End-to-End Dataflow

```mermaid
flowchart TD
    HTTP["HTTP & HTTPS Ingress\n(php_honeypot)"] --> Sniffer["1. Passive Sniffer\nnet_fp_sniffer.py -> net_fp_live.json"]
    HTTP --> Guard["2. Stream Spool & Quarantine\nquarantine_guard.php -> quarantine/"]
    Guard --> Shutdown["3. Shutdown Enrichment\nbootstrap.php + logger.php"]
    Shutdown --> Shard["256-Way Session Shards\n/tmp/agora_sess/shard_00..ff.json"]
    Shutdown --> Geo["SQLite GeoLite2 Lookup\n/opt/geoip/geolite2.db"]
    Shutdown --> DailyLog["Daily Schema v5 Log (83 Fields)\nevents-YYYY-MM-DD.jsonl"]

    TCP["TCP Port Traps\nPorts 5432 & 7777"] --> Sensor["4. Host Daemon\nagora_sensor_v3.py"]
    Sniffer -.-> Sensor
    Sensor --> DailyLog

    DailyLog --> Tailer["5. UTC Rollover Log Tailer\nOffline PayloadHarvesterV4"]
    Tailer --> Alerts["alerts_p1.jsonl (50 MB Cap)"]
    Tailer --> HarvestQueue["pending_harvest_queue.jsonl"]

    DailyLog --> Compact["6. Nightly Compaction\ncompact.py + schema.json"]
    Compact --> Parquet["ZSTD Parquet Partitions\nparquet/date=YYYY-MM-DD/events.parquet"]
    Compact --> SQLite["Rollups: actors_sessions.parquet\n& analytics.db"]
    Compact --> Attrib["attribution_engine.py &\nexport_attribution_rollup.py"]
```

---

## 3. Stage-by-Stage Technical Breakdown

### Stage 1: Passive Wire Fingerprinting (`logging/sensor/net_fp_sniffer.py`)
1. `PassiveNetFpSniffer` opens a raw socket alongside host traffic on ports `80`, `443`, `5432`, and `7777` without putting an inline proxy ahead of Apache.
2. From TCP SYN packets, `compute_ja4t_and_os()` extracts window size, TCP options (`MSS`, window scale, timestamps), and normalized first TTL (`64`, `128`, `255`) to record `ja4t` and `tcp_os` (`linux`, `windows`, `macos_bsd`, `other`).
3. From TLS ClientHello packets, `compute_ja4_from_tls_payload()` filters GREASE values and computes the `ja4` string.
4. Snapshots write atomically to `/opt/honeypot/logs/net_fp_live.json` (capped at `4,096` entries with a `180 s` TTL).

### Stage 2: Stream Spooling & Quarantine Guard (`logging/php/quarantine_guard.php`)
1. `Agora_Quarantine_Guard::ingestRequestStream()` reads `php://input` in `64 KB` chunks up to `16 MB` (`16,777,216` bytes) to compute the full `body_sha256` and `total_body_bytes`.
2. In memory, `$rawBody` keeps only the first `64 KB` (`RAW_PREVIEW_BYTES`) for fast regex inspection, preventing memory pressure during flood probes.
3. For multipart submissions, JSON bodies, and agent endpoints (`/v1/chat/completions`, `/api/chat`, `/api/generate`, `/api/mcp`), the spooler writes up to `8 MB` (`MAX_SPOOL_BYTES`) into `php://temp/maxmemory:2097152`. This prevents silent `64 KB` truncation on multipart sprays and large JSON inputs.
4. Captured artifacts save through `writeSample()` with three suffixes (capped at `2 MB` each):
   - `.sample`: Uploaded binary files parsed from multipart file parts.
   - `.multipart.sample`: Raw multipart payloads over `16 KB` or carrying `PHP_SESSION_UPLOAD_PROGRESS` and `B7kQpoc618` boundary markers.
   - `.agent_json.sample`: JSON requests `>= 2 KB` or requests hitting agent and MCP routes.
5. `writeSample()` deduplicates by content hash first (`<sha256>.<suffix>`). For new samples, it locks `/tmp/agora_quarantine_quota.json` (`RECONCILE_INTERVAL_SEC = 60`), reconciles disk usage, and enforces four ceilings: `512 MB` total size, `5,000` files total, `1,000` new files per UTC day, and `25` new files per source IP over a sliding `10` minute window.

### Stage 3: Shutdown Enrichment & 256-Way Session Sharding (`logging/php/bootstrap.php`, `logger.php`)
1. `bootstrap.php` registers a single `register_shutdown_function()` hook at the beginning of every HTTP call and tracks response bytes via a `4096`-byte `ob_start()` output callback, keeping logging work off the response latency path.
2. When an HTTP call sends password inputs, `Agora_Logger::storeCredOnce()` writes unique `(sha12, pw)` records into `creds.jsonl` under an exclusive lock using `creds.idx`, up to a `20 MB` cap.
3. `Agora_Logger::lookupGeo()` maps public IPv4 addresses against `/opt/geoip/geolite2.db` (`< 0.2 ms` `WITHOUT ROWID` SQLite index built by `pipeline/build_geoip_db.py`) and tags private ranges as `LOCAL_INTERNAL`.
4. `Agora_Logger::lookupNetFp()` merges `ja4`, `ja4t`, and `tcp_os` from `net_fp_live.json` (accepting entries up to `120 s` old), `computeJa4h()` calculates the `JA4H` HTTP client fingerprint, and `getAbCohorts()` assigns deterministic SHA-256 hash-pinned cohorts (`api:A|B,vfs:A|B`).
5. `Agora_Logger::trackSession()` stores per-IP session memory across `256` hash shards in `/tmp/agora_sess/shard_00..ff.json` (`md5($ip)` prefix) with an `1800 s` TTL and a `64`-IP LRU limit per shard. It records `step_num`, `inter_req_ms`, rolling `median_dwell_ms`, highest `shibboleth_stage`, and API-to-cabinet pivot flags (`openapi_doc_pivot`, `usercabinet_pivot`).

### Stage 4: Behavioral Classification & Atomic Schema v5 Write (`logging/php/logger.php`)
1. `computeActorFp()` derives a `16`-char hex cross-IP fingerprint from header order, User-Agent, HTTP version, dropper URLs, and multipart markers.
2. `classifyActor()` labels each event as `autonomous_agent`, `human_operator`, `dfa_script`, or `unobserved` from Shibboleth solve timing (`<= 8000 ms` vs. `> 8000 ms`), kinematic UI beacons, API and MCP pivot signals, and fast automated call intervals (`< 500 ms`).
3. `classifyIntent()` and `severity()` assign MITRE-aligned `kill_chain_phase`, 14-class `primary_objective`, `threat_score` (`0` to `100`), and severity (`info` through `critical`).
4. `Agora_Logger::write()` coerces every field against the **83-field Schema v5 definition** (`SCHEMA_VER = 5`), sets `valid` and `invalid_fields`, and appends one single-line JSON record under `flock(LOCK_EX)` to `/var/log/honeypot/events-YYYY-MM-DD.jsonl` (routing encode failures to `rejects.jsonl`).

### Stage 5: Host Port Traps, Log Tailing & Offline Dissection (`logging/sensor/agora_sensor_v3.py`)
1. `agora_sensor_v3.py` runs persistent listeners on port `5432` (PostgreSQL `16.4` protocol fallback) and port `7777` (Electrum `4.5.5` JSON-RPC) and writes matching 83-field Schema v5 records via `append_json_locked()` with `0666` permissions; this lets the containerized `www-data` worker append cleanly after UTC midnight rollover.
2. `tail_and_harvest()` tails `events-YYYY-MM-DD.jsonl` continuously with inode monitoring and UTC date draining.
3. Priority-1 alerts write to `alerts_p1.jsonl` (rotated at `50 MB`).
4. Quarantined `.sample`, `.multipart.sample`, and `.agent_json.sample` files (up to `16 MB`, deduplicated in a `4,096`-hash cache) go to `PayloadHarvesterV4(allow_network=False)` for offline archive and script inspection. Extracted non-denylisted external URLs append to `pending_harvest_queue.jsonl` (`900 s` cooldown per URL) for off-sensor retrieval in `sandbox/`.

### Stage 6: Compaction, Attribution & Analysis (`logging/pipeline/`, `logging/analysis/`)
1. **Nightly & Live Compaction (`compact.py`):** Validates every JSONL event against `logging/pipeline/schema.json` (`0 rejected` deployment gate), applies `reclassify_event()` URL and command cleanup, writes ZSTD dictionary-encoded `parquet/date=YYYY-MM-DD/events.parquet`, gzips prior raw logs with a `7`-day retention window, and rebuilds `actors_sessions.parquet` and `analytics.db`.
2. **Attribution & Rollup (`attribution_engine.py`, `export_attribution_rollup.py`):** Groups composite sources by IP and fingerprint (`ja4`, `ja4h`, `actor_fp`), scores source novelty (`stock_scanner_template`, `modified_automation_script`, `bespoke_interactive_session`), enforces a 4-tier open-set attribution ladder (`tier_0_unattributed` through `tier_3_deterministic_artifact`), computes Wilson 95% intervals for split cohort experiments into `attribution_summary.json`, and filters internal verification traffic into compact `< 100 KB` `attribution_rollup.json`.
3. **Forensics & Verification (`logging/analysis/`, `logging/tests/`):** CLI inspection tools query daily JSONL and Parquet files, while automated suites verify stack consistency, quarantine fidelity, Schema v5 compaction, attribution logic, and ReAct agent benchmarks.
