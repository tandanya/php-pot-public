import glob
import json
import os
import sys

log_dir = sys.argv[1] if len(sys.argv) > 1 else "/tmp/honeypot_test/logs"
print("Listing:", os.listdir(log_dir))

creds_file = os.path.join(log_dir, "creds.jsonl")
if os.path.exists(creds_file):
    with open(creds_file) as f:
        print("Creds count:", len(f.readlines()))
        f.seek(0)
        print("Creds sample:", f.readline().strip())

event_files = sorted(glob.glob(os.path.join(log_dir, "events-*.jsonl")))
print("Event files:", event_files)
for fn in event_files:
    with open(fn, encoding="utf-8") as f:
        lines = [json.loads(line) for line in f]
    print(f"{os.path.basename(fn)}: {len(lines)} records")
    for r in lines:
        if not r.get("valid"):
            print("INVALID ROW:", r.get("invalid_fields"), r.get("uri"))
    if lines:
        last = lines[-1]
        print(f"Latest record: {last.get('method')} {last.get('uri')} -> status={last.get('status')}, route_class={last.get('route_class')}, valid={last.get('valid')}, severity={last.get('severity')}")
