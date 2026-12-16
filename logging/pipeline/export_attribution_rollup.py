#!/usr/bin/env python3
"""
Compact Attribution Rollup Exporter (v5.1)
Reads /opt/honeypot/logs/attribution_summary.json (~13 MB), filters out local/internal
verification traffic, and emits /opt/honeypot/logs/attribution_rollup.json (<100 KB)
for fast single-file embedding into honeypot-dashboard.html.
"""
import json
import os
from collections import Counter
from typing import Any, Dict, List

SUMMARY_PATH = "/opt/honeypot/logs/attribution_summary.json"
ROLLUP_PATH = "/opt/honeypot/logs/attribution_rollup.json"

INTERNAL_PREFIXES = ("127.", "172.18.", "10.", "192.168.", "::1", "fc", "fd")


def is_internal_source(rec: Dict[str, Any]) -> bool:
    ip = str(rec.get("src_ip") or "").strip()
    rep = str(rec.get("rep_tag") or "").strip()
    if rep == "local_internal":
        return True
    return any(ip.startswith(pfx) for pfx in INTERNAL_PREFIXES)


def main() -> None:
    if not os.path.exists(SUMMARY_PATH):
        raise FileNotFoundError(f"Missing summary file: {SUMMARY_PATH}")

    with open(SUMMARY_PATH, "r", encoding="utf-8") as fp:
        summary = json.load(fp)

    all_sources: List[Dict[str, Any]] = summary.get("actor_attributions") or []
    ext_sources: List[Dict[str, Any]] = []
    internal_excluded = 0
    for s in all_sources:
        if is_internal_source(s):
            internal_excluded += 1
        else:
            ext_sources.append(s)

    tier_counts: Counter = Counter()
    customization_counts: Counter = Counter()
    tcp_os_counts: Counter = Counter()
    ja4_counts: Counter = Counter()
    ja4t_counts: Counter = Counter()
    trait_counts: Counter = Counter()

    for s in ext_sources:
        tier_counts[str(s.get("attribution_tier") or "tier_0_unattributed")] += 1
        customization_counts[str(s.get("customization_grade") or "unknown")] += 1
        os_lbl = str(s.get("tcp_os") or "unknown").strip() or "unknown"
        tcp_os_counts[os_lbl] += 1
        ja4 = str(s.get("ja4") or "").strip()
        if ja4:
            ja4_counts[ja4] += 1
        ja4t = str(s.get("ja4t") or "").strip()
        if ja4t:
            ja4t_counts[ja4t] += 1
        for tr in (s.get("semantic_traits") or []):
            trait_counts[str(tr)] += 1

    ext_sources_sorted = sorted(
        ext_sources,
        key=lambda x: (int(x.get("source_score_6d") or 0), int(x.get("event_count") or 0)),
        reverse=True,
    )

    top_sources: List[Dict[str, Any]] = []
    for s in ext_sources_sorted[:40]:
        top_sources.append(
            {
                "src_ip": s.get("src_ip"),
                "client_fp": str(s.get("client_fp") or "")[:24],
                "ja4": s.get("ja4") or "",
                "ja4t": s.get("ja4t") or "",
                "tcp_os": s.get("tcp_os") or "unknown",
                "rep_tag": s.get("rep_tag") or "unqueried",
                "event_count": int(s.get("event_count") or 0),
                "source_score_6d": int(s.get("source_score_6d") or 0),
                "customization_grade": s.get("customization_grade") or "unknown",
                "attribution_tier": s.get("attribution_tier") or "tier_0_unattributed",
                "cluster_id": s.get("cluster_id") or "unattributed",
                "spoofability_grade": s.get("spoofability_grade") or "high_trivial_spoofable",
                "confidence_low_pct": float(s.get("confidence_low_pct") or 0.0),
                "confidence_high_pct": float(s.get("confidence_high_pct") or 0.0),
                "semantic_traits": (s.get("semantic_traits") or [])[:5],
                "evidence_receipts": (s.get("evidence_receipts") or [])[:6],
                "ab_cohort": s.get("ab_cohort") or "",
                "first_seen": s.get("first_seen") or "",
                "last_seen": s.get("last_seen") or "",
            }
        )

    ext_cluster_ids = {s.get("cluster_id") for s in ext_sources if s.get("cluster_id") and s.get("cluster_id") != "unattributed"}
    clusters_raw = summary.get("campaign_clusters") or []
    ext_clusters = [c for c in clusters_raw if c.get("cluster_id") in ext_cluster_ids][:25]

    rollup = {
        "generated_at": summary.get("generated_at"),
        "total_events": int(summary.get("total_events") or 0),
        "external_sources_total": len(ext_sources),
        "internal_verification_sources_excluded": internal_excluded,
        "tier_counts": dict(tier_counts),
        "customization_counts": dict(customization_counts),
        "tcp_os_counts": dict(tcp_os_counts.most_common(12)),
        "top_ja4": [{"fingerprint": k, "count": v} for k, v in ja4_counts.most_common(10)],
        "top_ja4t": [{"fingerprint": k, "count": v} for k, v in ja4t_counts.most_common(10)],
        "trait_counts": dict(trait_counts.most_common(15)),
        "campaign_clusters": ext_clusters,
        "top_attributed_sources": top_sources,
        "ab_experiment_stats": summary.get("ab_experiment_stats") or [],
        "empirical_next_steps": summary.get("empirical_next_steps") or [],
    }

    with open(ROLLUP_PATH, "w", encoding="utf-8") as fp:
        json.dump(rollup, fp, indent=2)

    size_kb = os.path.getsize(ROLLUP_PATH) / 1024.0
    print(f"Wrote {ROLLUP_PATH} ({size_kb:.1f} KB), external_sources={len(ext_sources)}, internal_excluded={internal_excluded}")


if __name__ == "__main__":
    main()
