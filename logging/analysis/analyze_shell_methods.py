#!/usr/bin/env python3
import sqlite3
import json
import pyarrow.parquet as pq
import glob
import os
from collections import Counter, defaultdict

conn = sqlite3.connect("/opt/honeypot/logs/analytics.db")
conn.row_factory = sqlite3.Row
cur = conn.cursor()

cur.execute("""
    SELECT session_id, src_ip, actor_fp, country_name, as_org, max_threat_score, 
           primary_objective, peak_phase, cves_triggered, commands_run, malware_urls, top_routes, user_agent, start_ts
    FROM sessions 
    WHERE peak_phase IN ('exploitation', 'command_and_control', 'weaponization_probe') 
       OR cves_triggered != '' 
       OR commands_run != '' 
       OR malware_urls != ''
""")
rows = [dict(r) for r in cur.fetchall()]

# Also load raw events that hit shell_emulator, shell_emulator_v3, or had shell_probe == True
all_shell_events = []
for pq_path in sorted(glob.glob("/opt/honeypot/parquet/date=*/events.parquet")):
    tbl = pq.read_table(pq_path)
    for r in tbl.to_pylist():
        if r.get("shell_probe") or r.get("route_class") in ("shell_emulator", "shell_emulator_v3") or r.get("cmd_text"):
            all_shell_events.append(r)

print(f"Total raw events that executed in shell: {len(all_shell_events)}")
unique_shell_ips = {r['src_ip'] for r in all_shell_events}
unique_shell_actors = {r['actor_fp'] for r in all_shell_events}
unique_shell_sessions = {r['session_id'] for r in all_shell_events}

print(f"Unique Actor IPs reaching shell: {len(unique_shell_ips)}")
print(f"Unique Actor Fingerprints reaching shell: {len(unique_shell_actors)}")
print(f"Unique Actor Sessions reaching shell: {len(unique_shell_sessions)}")

def determine_method(ev):
    cves = ev.get("cve_tags") or ""
    uri = ev.get("uri") or ""
    body = ev.get("post_body") or ""
    mal = ev.get("malware_urls") or ""
    cmd = ev.get("cmd_text") or ""
    comb = f"{uri} {body} {cmd}".lower()

    if "cve-2024-4577" in cves.lower() or "hello.world" in comb or "%add" in comb or "allow_url_include" in comb:
        return "CVE-2024-4577 (PHP-CGI %ADd Argument Injection RCE)"
    if "cve-2026-109618" in cves or "cve-2026-109619" in cves or ev.get("php2shell_stage") in ("stage1", "stage2"):
        return "PHP2Shell 2-Stage Trigger (CVE-2026-109618 OOM -> CVE-2026-109619 UAF)"
    if "phpunit" in comb or "eval-stdin" in comb:
        return "PHPUnit eval-stdin.php RCE (CVE-2017-9841)"
    if "cacti" in comb or "cmd_realtime" in comb:
        return "Cacti Network Monitor cmd_realtime.php RCE"
    if "gponform" in comb or "mozi" in mal.lower():
        return "GPON Home Gateway Command Injection (CVE-2018-10561)"
    if "iconv" in comb or "cve-2024-2961" in cves.lower():
        return "iconv Buffer Overflow RCE (CVE-2024-2961)"
    if "php-fpm" in comb or "cve-2019-11043" in cves.lower() or "php_value" in comb:
        return "PHP-FPM env_path_info Underflow RCE (CVE-2019-11043)"
    if "shell?" in comb or "akbarniga" in comb or "nopixel" in mal.lower():
        return "Embedded Web Shell Command Injection (/shell?killall...)"
    if "cmd=" in comb:
        return "Direct Web Shell Parameter Injection (?cmd=...)"
    return "Generic Interactive Shell Probe"

method_counts_events = Counter()
method_counts_ips = defaultdict(set)
method_counts_sessions = defaultdict(set)
actor_details = []

for ev in all_shell_events:
    m = determine_method(ev)
    method_counts_events[m] += 1
    method_counts_ips[m].add(ev["src_ip"])
    method_counts_sessions[m].add(ev["session_id"])

print("\n--- Methods Used to Reach Shell ---")
for m, count in method_counts_events.most_common():
    print(f"  {m}:")
    print(f"    Total Executions: {count}")
    print(f"    Unique Actor IPs: {len(method_counts_ips[m])} -> {sorted(list(method_counts_ips[m]))[:5]}")
    print(f"    Unique Sessions: {len(method_counts_sessions[m])}")

# Let's inspect session-level entries
session_methods = []
for r in rows:
    # determine method for session
    ev_pseudo = {
        "cve_tags": r["cves_triggered"],
        "uri": r["top_routes"],
        "cmd_text": r["commands_run"],
        "malware_urls": r["malware_urls"],
        "post_body": ""
    }
    sm = determine_method(ev_pseudo)
    session_methods.append({
        "session_id": r["session_id"],
        "ip": r["src_ip"],
        "country": r["country_name"],
        "asn": r["as_org"],
        "method": sm,
        "score": r["max_threat_score"],
        "commands": r["commands_run"],
        "malware": r["malware_urls"],
        "start_ts": r["start_ts"]
    })

print(f"\nTotal classified threat sessions: {len(session_methods)}")
