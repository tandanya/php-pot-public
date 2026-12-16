#!/usr/bin/env python3
import sqlite3
import pyarrow.parquet as pq
import glob
import os
from collections import Counter

DB_PATH = "/opt/honeypot/logs/analytics.db"
conn = sqlite3.connect(DB_PATH)
conn.row_factory = sqlite3.Row
cur = conn.cursor()

cur.execute("SELECT session_id, src_ip, country_name, as_org, actor_fp, primary_objective, max_threat_score, commands_run, cves_triggered, malware_urls, start_ts FROM sessions WHERE commands_run != '' OR malware_urls != '' OR cves_triggered != ''")
rows = [dict(r) for r in cur.fetchall()]

# Known commands explicitly handled in src/index.php
IMPLEMENTED_KEYWORDS = [
    "id", "whoami", "uname", "pwd", "ls", "ps", "env", "printenv", "free", "df",
    "cat", "uptime", "hostname", "get_current_user", "phpinfo", "md5", "sha1",
    "echo", "systemd-detect-virt", "nproc", "lscpu", "ip", "ifconfig", "ss", "netstat",
    "wget", "curl", "sudo", "su", "passwd", "chown", "mount", "nc", "netcat",
    "gcc", "make", "chmod", "rm", "mv", "cp", "touch", "mkdir", "crontab", "systemctl",
    "python", "perl", "ruby", "node"
]

all_commands = Counter()
unimplemented = Counter()
implemented = Counter()

for r in rows:
    crun = r["commands_run"]
    if crun:
        for c in crun.split(" | "):
            c = c.strip()
            if not c:
                continue
            all_commands[c] += 1
            words = [w.strip() for w in c.replace(";", " ").replace("|", " ").replace("&&", " ").split() if w.strip()]
            # check if any primary command word is handled
            is_handled = any(any(w.lower().startswith(ik) or ik in w.lower() for ik in IMPLEMENTED_KEYWORDS) for w in words)
            if is_handled:
                implemented[c] += 1
            else:
                unimplemented[c] += 1

print("=" * 60)
print(f"Total Shell Sessions: {len(rows)}")
print(f"Total Unique Command Lines: {len(all_commands)}")
print(f"Handled Commands: {sum(implemented.values())}")
print(f"Unimplemented / Fallback Commands: {sum(unimplemented.values())}")

print("\n--- Top Implemented Commands ---")
for cmd, count in implemented.most_common(15):
    print(f"  [{count}x] {cmd}")

print("\n--- Unimplemented / Fallback Commands ---")
for cmd, count in unimplemented.most_common(15):
    print(f"  [{count}x] {cmd}")

print("\n--- Detailed Shell Session Sample ---")
for r in rows[:10]:
    print(f"IP: {r['src_ip']} ({r['country_name']}) | Score: {r['max_threat_score']} | Obj: {r['primary_objective']}")
    print(f"  Commands: {r['commands_run']}")
    if r['malware_urls']:
        print(f"  Dropper URLs: {r['malware_urls']}")
    print()
