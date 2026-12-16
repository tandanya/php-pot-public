#!/usr/bin/env python3
"""
Builds a compact, ultra-fast SQLite GeoIP + ASN lookup database (/opt/honeypot/geoip/geolite2.db)
directly from GeoLite2-ASN-CSV and GeoLite2-City-CSV zip archives without extracting 450MB of raw CSVs.
Uses WITHOUT ROWID integer range indexing on ip_end for O(log N) <0.05ms lookups in PHP and Python.
"""
import csv
import glob
import io
import os
import socket
import sqlite3
import struct
import time
import zipfile

GEOIP_DIR = "/opt/honeypot/geoip"
DB_PATH = os.path.join(GEOIP_DIR, "geolite2.db")
TMP_DB_PATH = os.path.join(GEOIP_DIR, "geolite2.db.tmp")


def ipv4_cidr_to_range(cidr: str):
    ip_str, prefix_str = cidr.split("/")
    prefix = int(prefix_str)
    ip_int = struct.unpack("!I", socket.inet_aton(ip_str))[0]
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF if prefix > 0 else 0
    start = ip_int & mask
    end = start | (~mask & 0xFFFFFFFF)
    return start, end


def build_database():
    t0 = time.time()
    asn_zips = sorted(glob.glob(os.path.join(GEOIP_DIR, "GeoLite2-ASN-CSV_*.zip")))
    city_zips = sorted(glob.glob(os.path.join(GEOIP_DIR, "GeoLite2-City-CSV_*.zip")))

    if not asn_zips or not city_zips:
        raise FileNotFoundError(f"Missing GeoLite2 zip archives in {GEOIP_DIR}")

    asn_zip_path = asn_zips[-1]
    city_zip_path = city_zips[-1]
    print(f"Using ASN archive:  {asn_zip_path}")
    print(f"Using City archive: {city_zip_path}")

    if os.path.exists(TMP_DB_PATH):
        os.remove(TMP_DB_PATH)

    conn = sqlite3.connect(TMP_DB_PATH)
    cur = conn.cursor()
    cur.execute("PRAGMA synchronous = OFF;")
    cur.execute("PRAGMA journal_mode = MEMORY;")
    cur.execute("PRAGMA temp_store = MEMORY;")
    cur.execute("PRAGMA cache_size = -64000;")

    cur.execute("""
        CREATE TABLE asn_blocks (
            ip_end INTEGER PRIMARY KEY,
            ip_start INTEGER NOT NULL,
            asn INTEGER NOT NULL,
            as_org TEXT NOT NULL
        ) WITHOUT ROWID;
    """)

    cur.execute("""
        CREATE TABLE locations (
            geoname_id INTEGER PRIMARY KEY,
            country_code TEXT NOT NULL,
            country_name TEXT NOT NULL,
            region_name TEXT NOT NULL,
            city_name TEXT NOT NULL,
            timezone TEXT NOT NULL
        ) WITHOUT ROWID;
    """)

    cur.execute("""
        CREATE TABLE city_blocks (
            ip_end INTEGER PRIMARY KEY,
            ip_start INTEGER NOT NULL,
            geoname_id INTEGER NOT NULL,
            lat REAL NOT NULL,
            lon REAL NOT NULL
        ) WITHOUT ROWID;
    """)

    # 1. Load ASN IPv4 blocks
    print("Loading ASN IPv4 blocks...")
    with zipfile.ZipFile(asn_zip_path, "r") as zf:
        asn_csv_name = [n for n in zf.namelist() if n.endswith("GeoLite2-ASN-Blocks-IPv4.csv")][0]
        with zf.open(asn_csv_name, "r") as raw_f:
            reader = csv.reader(io.TextIOWrapper(raw_f, encoding="utf-8"))
            header = next(reader)
            batch = []
            count = 0
            for row in reader:
                if not row or not row[0]:
                    continue
                start, end = ipv4_cidr_to_range(row[0])
                asn = int(row[1]) if row[1] else 0
                org = row[2] if len(row) > 2 else ""
                batch.append((end, start, asn, org))
                count += 1
                if len(batch) >= 50000:
                    cur.executemany("INSERT OR REPLACE INTO asn_blocks VALUES (?, ?, ?, ?)", batch)
                    batch.clear()
            if batch:
                cur.executemany("INSERT OR REPLACE INTO asn_blocks VALUES (?, ?, ?, ?)", batch)
            conn.commit()
            print(f"  Loaded {count:,} ASN IPv4 blocks in {time.time() - t0:.1f}s")

    # 2. Load City Locations (en)
    print("Loading City Locations (en)...")
    with zipfile.ZipFile(city_zip_path, "r") as zf:
        loc_csv_name = [n for n in zf.namelist() if n.endswith("GeoLite2-City-Locations-en.csv")][0]
        with zf.open(loc_csv_name, "r") as raw_f:
            reader = csv.DictReader(io.TextIOWrapper(raw_f, encoding="utf-8"))
            batch = []
            loc_count = 0
            for row in reader:
                gid_str = row.get("geoname_id", "")
                if not gid_str:
                    continue
                gid = int(gid_str)
                cc = row.get("country_iso_code") or row.get("continent_code") or ""
                cn = row.get("country_name") or row.get("continent_name") or ""
                rn = row.get("subdivision_1_name") or ""
                city = row.get("city_name") or ""
                tz = row.get("time_zone") or ""
                batch.append((gid, cc, cn, rn, city, tz))
                loc_count += 1
                if len(batch) >= 25000:
                    cur.executemany("INSERT OR REPLACE INTO locations VALUES (?, ?, ?, ?, ?, ?)", batch)
                    batch.clear()
            if batch:
                cur.executemany("INSERT OR REPLACE INTO locations VALUES (?, ?, ?, ?, ?, ?)", batch)
            conn.commit()
            print(f"  Loaded {loc_count:,} English locations in {time.time() - t0:.1f}s")

        # 3. Load City IPv4 Blocks
        print("Loading City IPv4 blocks...")
        blk_csv_name = [n for n in zf.namelist() if n.endswith("GeoLite2-City-Blocks-IPv4.csv")][0]
        with zf.open(blk_csv_name, "r") as raw_f:
            reader = csv.reader(io.TextIOWrapper(raw_f, encoding="utf-8"))
            header = next(reader)
            # header: network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,
            #         is_anonymous_proxy,is_satellite_provider,postal_code,latitude,longitude,accuracy_radius,is_anycast
            idx_net = header.index("network")
            idx_gid = header.index("geoname_id")
            idx_reg_gid = header.index("registered_country_geoname_id")
            idx_lat = header.index("latitude")
            idx_lon = header.index("longitude")

            batch = []
            blk_count = 0
            for row in reader:
                if not row or not row[idx_net]:
                    continue
                start, end = ipv4_cidr_to_range(row[idx_net])
                gid_str = row[idx_gid] or row[idx_reg_gid] or "0"
                gid = int(gid_str) if gid_str.isdigit() else 0
                lat = float(row[idx_lat]) if row[idx_lat] else 0.0
                lon = float(row[idx_lon]) if row[idx_lon] else 0.0
                batch.append((end, start, gid, lat, lon))
                blk_count += 1
                if len(batch) >= 50000:
                    cur.executemany("INSERT OR REPLACE INTO city_blocks VALUES (?, ?, ?, ?, ?)", batch)
                    batch.clear()
            if batch:
                cur.executemany("INSERT OR REPLACE INTO city_blocks VALUES (?, ?, ?, ?, ?)", batch)
            conn.commit()
            print(f"  Loaded {blk_count:,} City IPv4 blocks in {time.time() - t0:.1f}s")

    cur.execute("PRAGMA journal_mode = DELETE;")
    cur.execute("PRAGMA synchronous = NORMAL;")
    conn.close()

    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    os.rename(TMP_DB_PATH, DB_PATH)
    os.chmod(DB_PATH, 0o644)

    size_mb = os.path.getsize(DB_PATH) / (1024 * 1024)
    print(f"Successfully built {DB_PATH} ({size_mb:.1f} MB) in {time.time() - t0:.1f}s")


def test_lookup(ip_str: str):
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    cur = conn.cursor()
    t0 = time.perf_counter()
    ip_int = struct.unpack("!I", socket.inet_aton(ip_str))[0]

    asn, as_org = 0, ""
    cur.execute("SELECT ip_start, asn, as_org FROM asn_blocks WHERE ip_end >= ? ORDER BY ip_end ASC LIMIT 1", (ip_int,))
    row = cur.fetchone()
    if row and row[0] <= ip_int:
        asn, as_org = row[1], row[2]

    cc, cn, rn, city, tz, lat, lon = "", "", "", "", "", 0.0, 0.0
    cur.execute("""
        SELECT b.ip_start, b.lat, b.lon, l.country_code, l.country_name, l.region_name, l.city_name, l.timezone
        FROM city_blocks b
        LEFT JOIN locations l ON b.geoname_id = l.geoname_id
        WHERE b.ip_end >= ?
        ORDER BY b.ip_end ASC LIMIT 1
    """, (ip_int,))
    row = cur.fetchone()
    if row and row[0] <= ip_int:
        lat, lon = row[1], row[2]
        cc = row[3] or ""
        cn = row[4] or ""
        rn = row[5] or ""
        city = row[6] or ""
        tz = row[7] or ""

    dt_ms = (time.perf_counter() - t0) * 1000
    conn.close()
    print(f"Lookup {ip_str} ({dt_ms:.3f} ms): ASN={asn} ({as_org}) | {city}, {rn}, {cn} [{cc}] ({lat}, {lon}) tz={tz}")


if __name__ == "__main__":
    build_database()
    for test_ip in ["80.94.95.211", "146.70.171.183", "13.140.80.140", "45.148.10.120", "178.206.175.149"]:
        test_lookup(test_ip)
