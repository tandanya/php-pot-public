#!/usr/bin/env python3
import gzip, json, glob
from datetime import datetime, timezone, timedelta
from collections import Counter

now = datetime.now(timezone.utc)
cutoff = now - timedelta(hours=24)

# 1. Inspect Login POSTs
login_ips = Counter()
login_users = Counter()
login_passwords = Counter()

# 2. Inspect Lure accesses (.env, .git, backups, wallets)
lure_accesses = Counter()

# 3. Inspect GeoIP info / ASNs / Country if available
geo_counter = Counter()

# 4. Port trap hits in honeypot.jsonl
sensor_hits = Counter()

files = glob.glob("/opt/honeypot/logs/*events*") + ["/opt/honeypot/logs/honeypot.jsonl"]

for path in set(files):
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.strip():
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
                if ts < cutoff:
                    continue

                rc = ev.get("route_class", "")
                uri = ev.get("uri") or ev.get("path") or ""
                ip = ev.get("ip") or ev.get("src_ip") or ""
                method = ev.get("method") or ev.get("http_method") or ""

                if "port_trap" in rc or rc.startswith("TCP_"):
                    sensor_hits[f"{rc} from {ip}"] += 1

                if rc.startswith("lure_"):
                    lure_accesses[f"{rc} -> {uri}"] += 1

                if rc == "login" and method == "POST":
                    login_ips[ip] += 1
                    user = ev.get("username") or ev.get("user")
                    if user: login_users[user] += 1

                country = ev.get("geo_country") or ev.get("country")
                if country:
                    geo_counter[country] += 1
    except Exception as e:
        print(f"Error {path}: {e}")

print("=== DEEP INSPECTION RESULTS ===")
print("Login POST IPs:", login_ips.most_common(10))
print("Top Targeted Lures:", lure_accesses.most_common(15))
print("Port Trap / Sensor Hits:", sensor_hits.most_common(10))
print("Countries / Geolocation:", geo_counter.most_common(10))
