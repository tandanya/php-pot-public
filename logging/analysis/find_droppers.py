#!/usr/bin/env python3
import json
import gzip
import glob

keys = ['Mozi.m', 'nopixel-rp', 'configx.txt', '178.206.175.149']
files = glob.glob('/opt/honeypot/logs/*events*') + ['/opt/honeypot/logs/honeypot.jsonl']

for p in set(files):
    op = gzip.open if p.endswith('.gz') else open
    try:
        with op(p, 'rt', encoding='utf-8', errors='replace') as fp:
            for line in fp:
                for k in keys:
                    if k in line:
                        try:
                            ev = json.loads(line)
                            print('='*50)
                            print(f'MATCH: {k}')
                            print(f'File: {p}')
                            print(f"IP: {ev.get('ip') or ev.get('src_ip')}")
                            print(f"Time: {ev.get('timestamp') or ev.get('ts')}")
                            print(f"URI: {ev.get('uri')}")
                            print(f"UA: {ev.get('user_agent') or ev.get('ua')}")
                            print(f"CMD: {ev.get('cmd_text')}")
                            print(f"Raw body / URLs: {ev.get('malware_urls') or ev.get('raw_body') or line[:200]}")
                        except Exception:
                            print(f"RAW: {line[:200]}")
                        break
    except Exception as e:
        print(f"Error {p}: {e}")
