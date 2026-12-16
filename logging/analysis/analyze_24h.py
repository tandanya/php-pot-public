#!/usr/bin/env python3
import os
import sys
import glob
import json
import gzip
from datetime import datetime, timezone, timedelta
from collections import Counter, defaultdict

def main():
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=24)

    events_by_id = {}
    
    log_files = glob.glob("/opt/honeypot/logs/events-*.jsonl*") + glob.glob("/opt/honeypot/logs/honeypot.jsonl")

    for file_path in log_files:
        opener = gzip.open if file_path.endswith(".gz") else open
        try:
            with opener(file_path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except Exception:
                        continue
                    
                    ts_str = ev.get("timestamp") or ev.get("ts")
                    if not ts_str:
                        continue
                    try:
                        ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    except Exception:
                        continue
                    
                    if ts < cutoff or ts > now + timedelta(minutes=15):
                        continue
                    
                    ip = ev.get("ip") or ev.get("src_ip") or "unknown"
                    uri = ev.get("uri") or ev.get("path") or ""
                    method = ev.get("method") or ev.get("http_method") or ""
                    status = ev.get("status") or ev.get("http_status") or 0
                    key = (ts_str, ip, method, uri, status)
                    events_by_id[key] = ev
        except Exception as e:
            print(f"Error reading {file_path}: {e}")

    events = list(events_by_id.values())
    total_events = len(events)

    ips = Counter()
    user_agents = Counter()
    methods = Counter()
    statuses = Counter()
    route_classes = Counter()
    trap_routes = Counter()
    cve_tags = Counter()
    shell_probes = []
    canary_events = []
    malware_urls = set()
    port_traps = Counter()

    for ev in events:
        ip = ev.get("ip") or ev.get("src_ip") or "unknown"
        ips[ip] += 1
        
        ua = ev.get("user_agent") or ev.get("ua") or "none"
        user_agents[ua] += 1
        
        method = ev.get("method") or ev.get("http_method") or "UNKNOWN"
        methods[method] += 1
        
        status = ev.get("status") or ev.get("http_status")
        if status:
            statuses[status] += 1
            
        rc = ev.get("route_class") or "unclassified"
        route_classes[rc] += 1

        if rc.startswith("port_trap"):
            port_traps[rc] += 1
        
        if ev.get("trap_hit") or rc.startswith("trap") or rc.startswith("port_trap"):
            trap_routes[rc] += 1
            
        if ev.get("canary_hit"):
            canary_events.append(ev)
            
        if ev.get("shell_probe") or ev.get("cmd_text"):
            shell_probes.append({
                "ts": ev.get("timestamp") or ev.get("ts"),
                "ip": ip,
                "cmd": ev.get("cmd_text") or ev.get("uri"),
                "ua": ua
            })
            
        cves = ev.get("cve_tags")
        if cves:
            if isinstance(cves, str):
                cves = [c.strip() for c in cves.split(",") if c.strip()]
            for c in cves:
                cve_tags[c] += 1
                
        raw_urls = ev.get("malware_urls")
        if raw_urls:
            if isinstance(raw_urls, str):
                for u in raw_urls.split():
                    malware_urls.add(u)
            elif isinstance(raw_urls, list):
                for u in raw_urls:
                    malware_urls.add(u)

    # Creds
    creds_24h = []
    if os.path.exists("/opt/honeypot/logs/creds.jsonl"):
        with open("/opt/honeypot/logs/creds.jsonl", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    c = json.loads(line)
                    ts_str = c.get("timestamp") or c.get("ts")
                    if ts_str:
                        ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                        if ts >= cutoff:
                            creds_24h.append(c)
                    else:
                        creds_24h.append(c)
                except Exception:
                    pass

    # Alerts
    alerts_24h = []
    if os.path.exists("/opt/honeypot/logs/alerts_p1.jsonl"):
        with open("/opt/honeypot/logs/alerts_p1.jsonl", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    a = json.loads(line)
                    ts_str = a.get("timestamp") or a.get("ts")
                    if ts_str:
                        ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                        if ts >= cutoff:
                            alerts_24h.append(a)
                    else:
                        alerts_24h.append(a)
                except Exception:
                    pass

    # Quarantined files in 24h
    quarantined = []
    if os.path.exists("/opt/honeypot/logs/quarantine"):
        for fname in sorted(os.listdir("/opt/honeypot/logs/quarantine")):
            fpath = os.path.join("/opt/honeypot/logs/quarantine", fname)
            st = os.stat(fpath)
            mtime = datetime.fromtimestamp(st.st_mtime, timezone.utc)
            if mtime >= cutoff:
                # read preview
                try:
                    with open(fpath, "rb") as qf:
                        head = qf.read(256)
                        preview = repr(head)
                except Exception:
                    preview = ""
                quarantined.append({
                    "filename": fname,
                    "size": st.st_size,
                    "mtime": mtime.isoformat(),
                    "preview": preview
                })

    report = {
        "period": {
            "start": cutoff.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "end": now.strftime("%Y-%m-%d %H:%M:%S UTC")
        },
        "summary": {
            "total_events": total_events,
            "unique_actor_ips": len(ips),
            "http_426_upgrades": statuses.get(426, 0),
            "http_200_success": statuses.get(200, 0),
            "http_404_not_found": statuses.get(404, 0),
            "http_500_errors": statuses.get(500, 0),
            "shell_probes_detected": len(shell_probes),
            "creds_captured_24h": len(creds_24h),
            "p1_alerts_triggered": len(alerts_24h),
            "quarantined_samples_24h": len(quarantined),
            "malware_droppers_intercepted": len(malware_urls)
        },
        "methods": dict(methods),
        "statuses": dict(statuses),
        "route_classes": route_classes.most_common(20),
        "port_traps": dict(port_traps),
        "top_ips": ips.most_common(15),
        "top_user_agents": user_agents.most_common(10),
        "cve_breakdown": dict(cve_tags),
        "unique_shell_commands": sorted(list({sp['cmd'] for sp in shell_probes if sp.get('cmd')})),
        "shell_probes_detail": shell_probes,
        "credentials_captured": creds_24h,
        "p1_alerts": alerts_24h,
        "quarantined_files": quarantined,
        "malware_dropper_urls": list(malware_urls)
    }

    with open("/tmp/honeypot_24h_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("Report generated successfully at /tmp/honeypot_24h_report.json")
    print(f"Total Events: {total_events}")
    print(f"Unique IPs: {len(ips)}")
    print(f"Shell Probes: {len(shell_probes)}")
    print(f"Credentials Captured: {len(creds_24h)}")
    print(f"P1 Alerts: {len(alerts_24h)}")
    print(f"Quarantined Samples: {len(quarantined)}")
    print(f"Malware URLs: {list(malware_urls)}")

if __name__ == "__main__":
    main()
