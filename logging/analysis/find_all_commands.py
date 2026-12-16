#!/usr/bin/env python3
import glob, json, gzip
from collections import Counter

files = sorted(glob.glob("/opt/honeypot/logs/events-*.jsonl*")) + ["/opt/honeypot/logs/honeypot.jsonl"]

commands = Counter()
probes = []

for f in set(files):
    op = gzip.open if f.endswith(".gz") else open
    try:
        with op(f, "rt", encoding="utf-8", errors="replace") as fp:
            for line in fp:
                try:
                    r = json.loads(line)
                    cmd = r.get("cmd_text") or ""
                    rc = r.get("route_class") or ""
                    sp = r.get("shell_probe") or False
                    uri = r.get("uri") or ""
                    if cmd or sp or "shell" in rc:
                        c = cmd if cmd else uri
                        commands[c] += 1
                        probes.append({
                            "ts": r.get("ts"),
                            "ip": r.get("src_ip") or r.get("ip"),
                            "cmd": c,
                            "route": rc,
                            "ua": r.get("user_agent") or r.get("ua"),
                            "post": r.get("post_body") or r.get("raw_body") or ""
                        })
                except Exception:
                    pass
    except Exception as e:
        print(f"Error {f}: {e}")

print("=== ALL EXTRACTED COMMANDS & SHELL PROBES ===")
for cmd, count in commands.most_common():
    print(f"[{count}x] {repr(cmd)}")

print(f"\nTotal shell probe events: {len(probes)}")
