#!/usr/bin/env python3
import os
import glob
import json

qdir = '/opt/honeypot/logs/quarantine'
print(f"Quarantine directory: {qdir}")
for f in sorted(glob.glob(qdir + '/*')):
    name = os.path.basename(f)
    size = os.path.getsize(f)
    print("=" * 70)
    print(f"FILE: {name} ({size} bytes)")
    with open(f, 'rb') as fp:
        raw = fp.read()
    print(f"REPR: {repr(raw)}")
    try:
        decoded = raw.decode('utf-8', errors='replace')
        print(f"TEXT:\n{decoded}")
    except Exception as e:
        print(f"Decode error: {e}")

print("=" * 70)
print("Correlating samples with log events...")
log_files = glob.glob("/opt/honeypot/logs/events-*.jsonl*") + glob.glob("/opt/honeypot/logs/honeypot.jsonl")

import gzip
sample_hashes = [os.path.basename(f).split('.')[0] for f in glob.glob(qdir + '/*')]

for path in set(log_files):
    opener = gzip.open if path.endswith('.gz') else open
    try:
        with opener(path, 'rt', encoding='utf-8', errors='replace') as fp:
            for line in fp:
                for sh in sample_hashes:
                    if sh in line:
                        try:
                            ev = json.loads(line)
                            print(f"\nHIT FOR {sh} in {os.path.basename(path)}:")
                            print(f"  Time: {ev.get('timestamp') or ev.get('ts')}")
                            print(f"  IP: {ev.get('ip') or ev.get('src_ip')}")
                            print(f"  URI: {ev.get('uri')}")
                            print(f"  UA: {ev.get('user_agent') or ev.get('ua')}")
                            print(f"  Route: {ev.get('route_class')}")
                        except Exception:
                            print(f"\nHIT FOR {sh} (raw): {line[:200]}")
    except Exception as e:
        print(f"Error reading {path}: {e}")
