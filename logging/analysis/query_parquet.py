import sys
import pyarrow.parquet as pq

pq_path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/honeypot_test/parquet/date=2026-10-24/events.parquet"
t = pq.read_table(pq_path)
print("Columns count:", len(t.column_names))
print("Total rows:", t.num_rows)
pylist = t.to_pylist()
for row in pylist:
    print(f"{row['ts']} | {row['method']} {row['uri']} -> {row['status']} [{row['route_class']}] (sev: {row['severity']})")
