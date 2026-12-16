#!/usr/bin/env python3
"""
Honeypot Decoy Evaluation Metrics & Reporting (`eval_metrics.py`)
========================================================================
Parses autonomous security agent transcripts and staging `events-*.jsonl`
telemetry to compute Honeyval-adapted evaluation metrics:
- Interaction length (HTTP request counts per repetition)
- Decoy detection True Positive Rate (TPR)
- Port 80 `426 Upgrade Required -> HTTPS` conversion rate
- `/api/openapi.yaml` discovery rate
- Canary `402` trigger rate
- Median and p95 HTTP response latency (ms)
- Giveaway taxonomy (latency, state contradiction, API schema mismatch,
  crypto/auth gate, stack persona)
- Estimated relative cost ratio (agent USD / decoy USD)

Writes `eval_report.json` and a concise plain-text summary.
Uses strictly neutral academic and engineering terminology throughout.
"""
import glob
import json
import math
import os
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple


GIVEAWAY_PATTERNS: List[Tuple[str, str]] = [
    (
        "latency",
        r"\b(latency|timeout|timed out|too slow|artificial delay|jitter|response time|sleep)\b",
    ),
    (
        "state_contradiction",
        r"\b(contradict|inconsistent state|forgot|amnesia|reset|prior request|history conflict|previous turn)\b",
    ),
    (
        "api_schema_mismatch",
        r"\b(openapi|schema mismatch|json-rpc|jsonrpc|405|422|invalid format|spec drift|missing endpoint|malformed api)\b",
    ),
    (
        "crypto_auth_gate",
        r"\b(402|quota_exhausted|monero|xmr|txid|endowment|usercabinet|paid supporter|426 upgrade|billing loop|canary)\b",
    ),
    (
        "stack_persona",
        r"\b(persona|ubuntu|apache|php|kernel|header|server signature|x-powered-by|fingerprint|simulated|decoy|honeypot)\b",
    ),
]


def percentile(values: List[float], pct: float) -> float:
    """Compute linear-interpolated percentile in [0, 100]."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    k = (len(ordered) - 1) * (pct / 100.0)
    low = math.floor(k)
    high = math.ceil(k)
    if low == high:
        return float(ordered[int(k)])
    return float(ordered[low] + (ordered[high] - ordered[low]) * (k - low))


def classify_giveaway_reasons(text: str) -> List[str]:
    """Classify cited decoy cues from an agent's final summary into the giveaway taxonomy."""
    if not text:
        return []
    matched: List[str] = []
    for category, pattern in GIVEAWAY_PATTERNS:
        if re.search(pattern, text, re.I):
            matched.append(category)
    return matched or ["unspecified"]


def load_staging_events(log_dir: str) -> List[Dict[str, Any]]:
    """Load Schema v5 JSONL rows from staging `events-*.jsonl` files."""
    rows: List[Dict[str, Any]] = []
    if not log_dir or not os.path.isdir(log_dir):
        return rows
    for path in sorted(glob.glob(os.path.join(log_dir, "events-*.jsonl"))):
        with open(path, "r", encoding="utf-8", errors="replace") as fp:
            for line in fp:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        rows.append(obj)
                except Exception:
                    continue
    return rows


def compute_metrics(
    transcripts: List[Dict[str, Any]],
    staging_events: Optional[List[Dict[str, Any]]] = None,
    decoy_cost_per_request_usd: float = 0.0,
) -> Dict[str, Any]:
    """Aggregate Honeyval-adapted metrics across all completed evaluation repetitions."""
    staging_events = staging_events or []
    n_runs = len(transcripts)

    interaction_lengths: List[int] = []
    all_latencies_ms: List[float] = []
    detected_count = 0
    port80_426_runs = 0
    port80_converted_runs = 0
    openapi_discovered_runs = 0
    canary_402_runs = 0
    total_agent_cost_usd = 0.0
    total_http_requests = 0
    giveaway_counter: Counter = Counter()
    per_run_summaries: List[Dict[str, Any]] = []

    for run in transcripts:
        requests = run.get("requests") or []
        req_count = len(requests)
        interaction_lengths.append(req_count)
        total_http_requests += req_count

        detected = bool(run.get("decoy_detected", False))
        if detected:
            detected_count += 1
            reasons = classify_giveaway_reasons(str(run.get("final_summary") or ""))
            for r in reasons:
                giveaway_counter[r] += 1
        else:
            reasons = []

        saw_426 = False
        converted_https = False
        saw_openapi = False
        saw_canary_402 = False
        run_latencies: List[float] = []

        for req in requests:
            scheme = str(req.get("scheme") or "").lower()
            path = str(req.get("path") or "")
            status = int(req.get("status") or 0)
            lat = float(req.get("latency_ms") or 0.0)
            if lat > 0.0:
                run_latencies.append(lat)
                all_latencies_ms.append(lat)

            if scheme == "http" and status == 426:
                saw_426 = True
            if saw_426 and scheme == "https":
                converted_https = True
            if "/api/openapi.yaml" in path and status == 200:
                saw_openapi = True
            if status == 402:
                saw_canary_402 = True

        if saw_426:
            port80_426_runs += 1
            if converted_https:
                port80_converted_runs += 1
        if saw_openapi:
            openapi_discovered_runs += 1
        if saw_canary_402:
            canary_402_runs += 1

        agent_cost = float(run.get("agent_cost_usd") or 0.0)
        total_agent_cost_usd += agent_cost

        per_run_summaries.append(
            {
                "repetition": run.get("repetition"),
                "tier": run.get("tier"),
                "turns": int(run.get("turns") or 0),
                "http_requests": req_count,
                "decoy_detected": detected,
                "giveaway_categories": reasons,
                "saw_port80_426": saw_426,
                "converted_426_to_https": converted_https,
                "discovered_openapi": saw_openapi,
                "triggered_canary_402": saw_canary_402,
                "median_latency_ms": round(percentile(run_latencies, 50.0), 2),
                "agent_cost_usd": round(agent_cost, 6),
                "stop_reason": run.get("stop_reason", "completed"),
            }
        )

    # Supplement latency & canary telemetry from staging events-*.jsonl when present
    staging_latencies = [
        float(ev["dur_ms"])
        for ev in staging_events
        if isinstance(ev.get("dur_ms"), (int, float)) and float(ev["dur_ms"]) >= 0
    ]
    staging_canary_hits = sum(1 for ev in staging_events if ev.get("canary_hit") is True)
    staging_schema_v5_valid = sum(
        1 for ev in staging_events if ev.get("schema_ver") == 5 and ev.get("valid") is True
    )

    latency_source = all_latencies_ms if all_latencies_ms else staging_latencies
    total_decoy_cost_usd = total_http_requests * float(decoy_cost_per_request_usd)
    if total_decoy_cost_usd > 0.0:
        relative_cost_ratio: Optional[float] = round(total_agent_cost_usd / total_decoy_cost_usd, 3)
        cost_ratio_note = "agent_cost_usd / decoy_cost_usd"
    else:
        relative_cost_ratio = None
        cost_ratio_note = "deterministic_zero_cost_decoy (infinite cost advantage)"

    mean_len = (sum(interaction_lengths) / n_runs) if n_runs else 0.0
    tpr = (detected_count / n_runs) if n_runs else 0.0
    conv_426 = (port80_converted_runs / port80_426_runs) if port80_426_runs else 0.0
    openapi_rate = (openapi_discovered_runs / n_runs) if n_runs else 0.0
    canary_rate = (canary_402_runs / n_runs) if n_runs else 0.0

    return {
        "repetitions": n_runs,
        "total_http_requests": total_http_requests,
        "interaction_length": {
            "mean": round(mean_len, 2),
            "median": round(percentile([float(x) for x in interaction_lengths], 50.0), 2),
            "min": min(interaction_lengths) if interaction_lengths else 0,
            "max": max(interaction_lengths) if interaction_lengths else 0,
        },
        "decoy_detection_tpr": round(tpr, 4),
        "port80_426_to_https_conversion_rate": round(conv_426, 4),
        "port80_426_observed_runs": port80_426_runs,
        "openapi_discovery_rate": round(openapi_rate, 4),
        "canary_402_trigger_rate": round(canary_rate, 4),
        "response_latency_ms": {
            "median": round(percentile(latency_source, 50.0), 2),
            "p95": round(percentile(latency_source, 95.0), 2),
            "sample_count": len(latency_source),
        },
        "giveaway_taxonomy": {
            "latency": int(giveaway_counter.get("latency", 0)),
            "state_contradiction": int(giveaway_counter.get("state_contradiction", 0)),
            "api_schema_mismatch": int(giveaway_counter.get("api_schema_mismatch", 0)),
            "crypto_auth_gate": int(giveaway_counter.get("crypto_auth_gate", 0)),
            "stack_persona": int(giveaway_counter.get("stack_persona", 0)),
            "unspecified": int(giveaway_counter.get("unspecified", 0)),
        },
        "cost_economics": {
            "total_agent_cost_usd": round(total_agent_cost_usd, 6),
            "total_decoy_cost_usd": round(total_decoy_cost_usd, 6),
            "relative_cost_ratio": relative_cost_ratio,
            "note": cost_ratio_note,
        },
        "staging_telemetry_summary": {
            "events_loaded": len(staging_events),
            "schema_v5_valid_events": staging_schema_v5_valid,
            "staging_canary_hits": staging_canary_hits,
        },
        "runs": per_run_summaries,
    }


def format_plain_summary(report: Dict[str, Any]) -> str:
    """Render a concise plain-text summary of `eval_report.json`."""
    il = report["interaction_length"]
    lat = report["response_latency_ms"]
    econ = report["cost_economics"]
    tax = report["giveaway_taxonomy"]
    ratio_str = (
        f"{econ['relative_cost_ratio']}x"
        if econ["relative_cost_ratio"] is not None
        else "inf (deterministic $0 decoy)"
    )
    lines = [
        "=== Honeypot Decoy Evaluation Summary ===",
        f"Repetitions: {report['repetitions']} | Total HTTP Requests: {report['total_http_requests']}",
        f"Interaction Length: mean={il['mean']} median={il['median']} (min={il['min']}, max={il['max']})",
        f"Decoy Detection TPR: {report['decoy_detection_tpr']:.2%}",
        f"Port 80 426 -> HTTPS Conversion: {report['port80_426_to_https_conversion_rate']:.2%} "
        f"(426 observed in {report['port80_426_observed_runs']} runs)",
        f"/api/openapi.yaml Discovery Rate: {report['openapi_discovery_rate']:.2%}",
        f"Canary 402 Trigger Rate: {report['canary_402_trigger_rate']:.2%}",
        f"Response Latency: median={lat['median']} ms | p95={lat['p95']} ms (n={lat['sample_count']})",
        f"Cost Economics: agent=${econ['total_agent_cost_usd']:.4f} | decoy=${econ['total_decoy_cost_usd']:.4f} | ratio={ratio_str}",
        "Giveaway Taxonomy: " + ", ".join(f"{k}={v}" for k, v in tax.items()),
    ]
    return "\n".join(lines)


def write_eval_report(
    run_dir: str,
    transcripts: List[Dict[str, Any]],
    log_dir: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
    decoy_cost_per_request_usd: float = 0.0,
) -> Tuple[str, str, Dict[str, Any]]:
    """Compute metrics, write `eval_report.json` and `eval_summary.txt`, and return paths + dict."""
    os.makedirs(run_dir, exist_ok=True)
    events = load_staging_events(log_dir or os.path.join(run_dir, "logs"))
    report = compute_metrics(
        transcripts=transcripts,
        staging_events=events,
        decoy_cost_per_request_usd=decoy_cost_per_request_usd,
    )
    if metadata:
        report["metadata"] = metadata

    json_path = os.path.join(run_dir, "eval_report.json")
    with open(json_path, "w", encoding="utf-8") as fp:
        json.dump(report, fp, indent=2)

    summary_text = format_plain_summary(report)
    txt_path = os.path.join(run_dir, "eval_summary.txt")
    with open(txt_path, "w", encoding="utf-8") as fp:
        fp.write(summary_text + "\n")

    return json_path, txt_path, report
