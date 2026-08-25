#!/usr/bin/env python3
"""Reduce data/raw/*.json to data/processed/{samples,cells}.csv.

Two record shapes are read:

* rec-<client>-<path>-r<N>.json   timed offload records. `boundary` carries the
  client's own eth0 byte counters and monotonic clock either side of the run.
* oracleA-<client>-r<N>.json      the A-compute-pulls-data run, paired with
  bracketA-<client>-r<N>.json, which holds eth0 counters sampled by the shell
  immediately around the client process.

Every emitted number comes from one of those files; nothing is modelled.
"""
import csv, json, pathlib, statistics, re

HERE = pathlib.Path(__file__).resolve().parent.parent
RAW, PROC = HERE / "data" / "raw", HERE / "data" / "processed"
PROC.mkdir(parents=True, exist_ok=True)

CLIENTS = {"48c": ("eaf1f600-3db6-11eb-8000-3cecef128080", 48),
           "08c": ("00000000-0000-0000-0000-0cc47a9f8416", 8)}

rows = []

# ---- offload paths: timed records -------------------------------------
for f in sorted(RAW.glob("rec-*.json")):
    m = re.match(r"rec-(\w+)-(.+)-r(\d+)\.json$", f.name)
    if not m:
        continue
    tag, path, rep = m.group(1), m.group(2), int(m.group(3))
    d = json.loads(f.read_text())
    b = d["boundary"]
    flows = {fl["peer_port"]: fl["packet_count"] for fl in d["flow_guard"]["observed_flows"]}
    rows.append(dict(
        client=tag, node=CLIENTS[tag][0], client_cpu=CLIENTS[tag][1],
        path=path, rep=rep, source="timed-record",
        elapsed_ns=b["elapsed_ns"],
        rx_delta_bytes=b["rx_delta_bytes"], tx_delta_bytes=b["tx_delta_bytes"],
        traffic_bytes=b["traffic_bytes"],
        pkts_s3_7070=flows.get(7070, 0), pkts_offload_9000=flows.get(9000, 0),
        capture_drops=d["flow_guard"]["capture_drops"],
        scalar=d["canonical_scalar"]["signed_scale_4_i64"],
    ))

# ---- A-compute-pulls-data: oracle record + shell bracket ---------------
for f in sorted(RAW.glob("oracleA-*.json")):
    m = re.match(r"oracleA-(\w+)-r(\d+)\.json$", f.name)
    if not m:
        continue
    tag, rep = m.group(1), int(m.group(2))
    br = RAW / f"bracketA-{tag}-r{rep}.json"
    if not br.exists():
        continue
    d, b = json.loads(f.read_text()), json.loads(br.read_text())
    flows = {fl["peer_port"]: fl for fl in d["flow_guard"]["observed_flows"]}
    s3 = flows.get(7070)
    rows.append(dict(
        client=tag, node=CLIENTS[tag][0], client_cpu=CLIENTS[tag][1],
        path="A-compute-pulls-data", rep=rep, source="oracle+bracket",
        elapsed_ns=b["wall_ns"],
        rx_delta_bytes=b["rx_delta_bytes"], tx_delta_bytes=b["tx_delta_bytes"],
        traffic_bytes=b["rx_delta_bytes"] + b["tx_delta_bytes"],
        pkts_s3_7070=s3["packet_count"] if s3 else 0,
        pkts_offload_9000=flows[9000]["packet_count"] if 9000 in flows else 0,
        capture_drops=d["flow_guard"]["capture_drops"],
        scalar=int(d["expected_canonical_scaled_integer"]),
        s3_flow_ns=(s3["last_realtime_ns"] - s3["first_realtime_ns"]) if s3 else "",
    ))

FIELDS = ["client", "node", "client_cpu", "path", "rep", "source", "elapsed_ns",
          "s3_flow_ns", "rx_delta_bytes", "tx_delta_bytes", "traffic_bytes",
          "pkts_s3_7070", "pkts_offload_9000", "capture_drops", "scalar"]
rows.sort(key=lambda r: (r["client"], r["path"], r["rep"]))
with (PROC / "samples.csv").open("w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=FIELDS)
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in FIELDS})

# ---- per-cell aggregate ------------------------------------------------
def agg(vals):
    vals = sorted(vals)
    return (len(vals), min(vals), statistics.median(vals), max(vals),
            round(statistics.mean(vals), 1),
            round(statistics.stdev(vals), 1) if len(vals) > 1 else 0.0)

cells = []
for tag in CLIENTS:
    for path in ["A-compute-pulls-data", "B-wasm-serial", "C-wasm-batch", "C-wasm-edma"]:
        sel = [r for r in rows if r["client"] == tag and r["path"] == path]
        if not sel:
            continue
        n, lo, med, hi, mean, sd = agg([r["elapsed_ns"] for r in sel])
        _, blo, bmed, bhi, bmean, bsd = agg([r["traffic_bytes"] for r in sel])
        scalars = {r["scalar"] for r in sel}
        cells.append(dict(
            client=tag, node=CLIENTS[tag][0], client_cpu=CLIENTS[tag][1], path=path,
            n=n,
            elapsed_ms_min=round(lo / 1e6, 1), elapsed_ms_median=round(med / 1e6, 1),
            elapsed_ms_max=round(hi / 1e6, 1), elapsed_ms_mean=round(mean / 1e6, 1),
            elapsed_ms_stdev=round(sd / 1e6, 1),
            bytes_min=blo, bytes_median=int(bmed), bytes_max=bhi,
            pkts_s3_median=int(statistics.median([r["pkts_s3_7070"] for r in sel])),
            pkts_offload_median=int(statistics.median([r["pkts_offload_9000"] for r in sel])),
            scalar_unique=";".join(str(s) for s in sorted(scalars)),
            capture_drops_total=sum(r["capture_drops"] for r in sel),
        ))
with (PROC / "cells.csv").open("w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(cells[0].keys()))
    w.writeheader()
    w.writerows(cells)

print(f"samples: {len(rows)}  cells: {len(cells)}")
for c in cells:
    print(f"  {c['client']:>4} {c['path']:<22} n={c['n']} "
          f"median={c['elapsed_ms_median']:>9.1f} ms  bytes={c['bytes_median']:>12,}  "
          f"scalar={c['scalar_unique']}")
