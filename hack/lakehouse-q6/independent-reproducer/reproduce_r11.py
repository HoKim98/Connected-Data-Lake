#!/usr/bin/env python3
"""Independent r11 multi-cell reproducer.

Reads the same collected campaign roots as the Rust analysis binary and
recomputes every grid, question, and gate with independently written
arithmetic. The output is canonical JSON (sorted keys, two-space indent);
compare_r11.py requires byte-identical output from both implementations
before anything binds.
"""

import argparse
import csv
import json
import os
import sys

CELLS = [("fabric", 15), ("loaded", 12), ("1g", 15), ("250m", 15), ("100m", 15)]
EXPECTED_SCALAR = "123304268884637"
CEILING_BPS = 6_300_000_000.0
FABRIC_GATE_BPS = CEILING_BPS * 0.80
STORAGE_GATE_BPS = CEILING_BPS * 0.85


def fail(message):
    print(f"error: {message}", file=sys.stderr)
    sys.exit(1)


def fixed4(value):
    return float(f"{value:.4f}")


def median_x2(values):
    ordered = sorted(values)
    n = len(ordered)
    if n % 2 == 1:
        return ordered[n // 2] * 2
    return ordered[n // 2 - 1] + ordered[n // 2]


def parse_rfc3339_ns(stamp):
    if not stamp.endswith("Z") or len(stamp) < 20:
        fail(f"unsupported timestamp {stamp}")
    year, month, day = int(stamp[0:4]), int(stamp[5:7]), int(stamp[8:10])
    hour, minute, second = int(stamp[11:13]), int(stamp[14:16]), int(stamp[17:19])
    fraction = stamp[19:-1]
    if fraction:
        if not fraction.startswith(".") or not 1 <= len(fraction[1:]) <= 9:
            fail(f"unsupported timestamp {stamp}")
        nanos = int(fraction[1:].ljust(9, "0"))
    else:
        nanos = 0
    y = year - 1 if month <= 2 else year
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (month - 3 if month > 2 else month + 9) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    days = era * 146097 + doe - 719468
    seconds = days * 86_400 + hour * 3_600 + minute * 60 + second
    return seconds * 1_000_000_000 + nanos


def read_cell(root, tier, expected):
    sheet_path = os.path.join(root, "RUN-SHEET.csv")
    records = []
    with open(sheet_path, newline="") as handle:
        rows = list(csv.reader(handle))
    for fields in rows[1:]:
        if len(fields) != 8:
            fail(f"malformed run-sheet row in {tier}")
        record_id = fields[1]
        raw_path = os.path.join(root, "evidence/final/raw", record_id + ".json")
        with open(raw_path) as handle:
            raw = json.load(handle)
        if raw.get("admitted") is not True or raw.get("complete") is not True:
            fail(f"record {record_id} is not admitted")
        scalar = raw.get("result", {}).get("canonical_scaled_integer")
        if scalar != EXPECTED_SCALAR:
            fail(f"record {record_id} scalar mismatch")
        checks = raw.get("admission_checks")
        if not isinstance(checks, dict) or not checks:
            fail(f"record {record_id} has no checks")
        for name, passed in checks.items():
            if passed is not True:
                fail(f"record {record_id} failed admission check {name}")
        start = raw["measurement"]["start"]["monotonic_ns"]
        observation = raw.get("observation", {})
        plan_done = observation.get("plan_verification_completed_monotonic_ns")
        action = observation.get("action_started_monotonic_ns")
        scalar_arrival = raw.get("result", {}).get("scalar_arrival_monotonic_ns")
        records.append(
            {
                "code": record_id.rsplit("-", 1)[1][0],
                "elapsed_ns": raw["measurement"]["elapsed_ns"],
                "traffic_bytes": raw["measurement"]["traffic_bytes"],
                "completed_epoch_ns": parse_rfc3339_ns(raw["completed_at_utc"]),
                "sync_boundary_ns": max(plan_done - start, 0)
                if plan_done is not None
                else None,
                "action_to_scalar_ns": max(scalar_arrival - action, 0)
                if scalar_arrival is not None and action is not None
                else None,
            }
        )
    if len(records) != expected:
        fail(f"cell {tier} has {len(records)} records, expected {expected}")
    return records


def build(campaign_root):
    cells = {}
    for tier, expected in CELLS:
        cells[tier] = read_cell(os.path.join(campaign_root, tier), tier, expected)

    grids = {}
    for tier, records in cells.items():
        by_path = {}
        for code in "ACD":
            subset = [r for r in records if r["code"] == code]
            if not subset:
                continue
            elapsed = [r["elapsed_ns"] for r in subset]
            traffic = [r["traffic_bytes"] for r in subset]
            entry = {
                "n": len(subset),
                "median_elapsed_ns_x2": median_x2(elapsed),
                "median_elapsed_seconds": fixed4(median_x2(elapsed) / 2e9),
                "median_traffic_bytes_x2": median_x2(traffic),
            }
            if code == "D":
                sync = [r["sync_boundary_ns"] for r in subset]
                local = [r["action_to_scalar_ns"] for r in subset]
                if any(v is None for v in sync + local):
                    fail("D record without decomposition boundary")
                entry["median_sync_ns_x2"] = median_x2(sync)
                entry["median_local_query_ns_x2"] = median_x2(local)
            by_path[code] = entry
        grids[tier] = by_path

    def med(tier, code, field):
        return grids[tier][code][field] / 2.0

    fab_a = med("fabric", "A", "median_elapsed_ns_x2")
    fab_c = med("fabric", "C", "median_elapsed_ns_x2")
    q1 = {
        "idle_elapsed_ratio_a_over_c": fixed4(fab_a / fab_c),
        "idle_demand_ratio_a_over_c": fixed4(
            med("fabric", "A", "median_traffic_bytes_x2")
            / med("fabric", "C", "median_traffic_bytes_x2")
        ),
    }

    load_a = med("loaded", "A", "median_elapsed_ns_x2")
    load_c = med("loaded", "C", "median_elapsed_ns_x2")
    load_a_traffic = med("loaded", "A", "median_traffic_bytes_x2")
    load_c_traffic = med("loaded", "C", "median_traffic_bytes_x2")
    lo = min(
        r["completed_epoch_ns"] - r["elapsed_ns"] for r in cells["loaded"]
    )
    hi = max(r["completed_epoch_ns"] for r in cells["loaded"])
    if lo >= hi:
        fail("loaded record window is empty")
    pain_median, above_fabric, above_storage = pain_summary(
        os.path.join(
            campaign_root, "loaded/host-load-evidence/lakehouse-pain-loaded2.log"
        ),
        lo,
        hi,
    )
    two = int(load_c < load_a) + int(load_c_traffic < load_a_traffic)
    q2 = {
        "loaded_elapsed_ratio_a_over_c": fixed4(load_a / load_c),
        "loaded_demand_ratio_a_over_c": fixed4(load_a_traffic / load_c_traffic),
        "loaded_a_over_idle_a": fixed4(load_a / fab_a),
        "loaded_c_over_idle_c": fixed4(load_c / fab_c),
        "pain_median_tx_bps": pain_median,
        "pain_fraction_above_fabric_gate": fixed4(above_fabric),
        "pain_fraction_above_storage_gate": fixed4(above_storage),
        "gate_fabric_egress": pain_median >= FABRIC_GATE_BPS,
        "gate_storage_side": pain_median >= STORAGE_GATE_BPS,
        "criterion_two_of_three": two >= 2,
        "secondary_degradation_prediction_falsified": load_a / fab_a < 2.0,
    }

    q3 = {}
    floor_all = True
    for tier, floor in [("1g", 2.5), ("250m", 6.0), ("100m", 15.0)]:
        ratio = med(tier, "A", "median_elapsed_ns_x2") / med(
            tier, "C", "median_elapsed_ns_x2"
        )
        floor_all = floor_all and ratio >= floor
        q3[f"floor_{tier}"] = {
            "ratio_a_over_c": fixed4(ratio),
            "registered_floor": floor,
            "holds": ratio >= floor,
        }
    c_meds = [
        med(t, "C", "median_elapsed_ns_x2")
        for t in ["fabric", "1g", "250m", "100m"]
    ]
    invariance = max(c_meds) / min(c_meds)
    collapse = med("100m", "A", "median_elapsed_ns_x2") / fab_a
    q3["c_rate_invariance_max_over_min"] = fixed4(invariance)
    q3["c_rate_invariance_holds"] = invariance <= 1.10
    q3["a_collapse_100m_over_fabric"] = fixed4(collapse)
    q3["a_collapse_holds"] = collapse >= 5.0

    q4 = {}
    for tier in ["fabric", "1g", "250m", "100m"]:
        sync = med(tier, "D", "median_sync_ns_x2")
        local = med(tier, "D", "median_local_query_ns_x2")
        per_query = med(tier, "C", "median_elapsed_ns_x2")
        gain = per_query - local
        q4[tier] = {
            "median_sync_seconds": fixed4(sync / 1e9),
            "median_local_query_seconds": fixed4(local / 1e9),
            "offload_per_query_seconds": fixed4(per_query / 1e9),
            "n_star": fixed4(sync / gain) if gain > 0 else "never",
        }

    return {
        "schema_version": "lakehouse.r11-analysis.v1",
        "expected_canonical_scaled_integer": EXPECTED_SCALAR,
        "grids": grids,
        "q1_idle_fabric": q1,
        "q2_loaded": q2,
        "q3_wide_area": q3,
        "q4_crossover": q4,
        "gate_all_floors": floor_all,
    }


def pain_summary(path, lo, hi):
    txs = []
    with open(path) as handle:
        for line in handle:
            if not line.startswith("utc="):
                continue
            parts = line.split()
            stamp = parts[0][4:]
            tx_field = next(
                (p for p in parts[1:] if p.startswith("tx_bps=")), None
            )
            if tx_field is None:
                continue
            try:
                epoch = parse_rfc3339_ns(stamp + ("" if stamp.endswith("Z") else "Z"))
            except SystemExit:
                raise
            if lo <= epoch <= hi:
                txs.append(int(tx_field[len("tx_bps=") :]))
    if not txs:
        fail("no pain samples inside the record window")
    median = median_x2(txs) // 2
    above_fabric = sum(1 for t in txs if t >= FABRIC_GATE_BPS) / len(txs)
    above_storage = sum(1 for t in txs if t >= STORAGE_GATE_BPS) / len(txs)
    return median, above_fabric, above_storage


LINE_RATE_GATE_BPS = 11_250_000_000.0
SERVICE_SHARE_GATE_BPS = CEILING_BPS * 0.85


def relative_verdict(a_over_c):
    if a_over_c >= 1.05:
        return "superior"
    if a_over_c > 0.95:
        return "equal"
    return "inferior"


def median_log_bps(path, field, lo, hi):
    prefix = field + "="
    values = []
    with open(path) as handle:
        for line in handle:
            if not line.startswith("utc="):
                continue
            parts = line.split()
            stamp = parts[0][4:]
            value = next(
                (p[len(prefix):] for p in parts[1:] if p.startswith(prefix)),
                None,
            )
            if value is None:
                continue
            epoch = parse_rfc3339_ns(stamp)
            if lo <= epoch <= hi:
                values.append(int(value))
    if not values:
        fail(f"no {field} samples inside the record window in {path}")
    return median_x2(values) // 2


def core_scenario(root):
    records = read_cell(root, "loaded", 12)
    lo = min(r["completed_epoch_ns"] - r["elapsed_ns"] for r in records)
    hi = max(r["completed_epoch_ns"] for r in records)
    if lo >= hi:
        fail("core scenario record window is empty")

    def arm(code):
        subset = [r for r in records if r["code"] == code]
        return (
            [r["elapsed_ns"] for r in subset],
            [r["traffic_bytes"] for r in subset],
        )

    a_elapsed, a_traffic = arm("A")
    c_elapsed, c_traffic = arm("C")
    if len(a_elapsed) != 6 or len(c_elapsed) != 6:
        fail("core scenario expects six records per arm")

    responses_input = [
        (
            "bandwidth_bytes_per_query",
            median_x2(a_traffic) / 2.0,
            median_x2(c_traffic) / 2.0,
        ),
        ("latency_ns", median_x2(a_elapsed) / 2.0, median_x2(c_elapsed) / 2.0),
        ("total_elapsed_ns", float(sum(a_elapsed)), float(sum(c_elapsed))),
    ]
    responses = {}
    superior = 0
    equal = 0
    for name, a, c in responses_input:
        ratio = a / c
        verdict = relative_verdict(ratio)
        if verdict == "superior":
            superior += 1
        elif verdict == "equal":
            equal += 1
        responses[name] = {
            "pull": fixed4(a),
            "offload": fixed4(c),
            "pull_over_offload": fixed4(ratio),
            "offload_verdict": verdict,
        }
    host = os.path.join(root, "host-load-evidence")
    egress_median = median_log_bps(
        os.path.join(host, "pain-a100.log"), "tx_bps", lo, hi
    )
    total_rx_median = median_log_bps(
        os.path.join(host, "load-rx.log"), "rx_bps", lo, hi
    )
    filler_rx_median = median_log_bps(
        os.path.join(host, "filler-rx.log"), "filler_rx_bps", lo, hi
    )
    service_share = max(total_rx_median - filler_rx_median, 0)
    storage_pod_cpu = median_log_bps(
        os.path.join(host, "pain-a100.log"), "pod_cpu_cores_x1000", lo, hi
    )
    client_pod_cpu = median_log_bps(
        os.path.join(host, "client-c432.log"), "pod_cpu_cores_x1000", lo, hi
    )
    return {
        "responses": responses,
        "superior_count": superior,
        "equal_count": equal,
        "hypothesis_holds": superior >= 2 and superior + equal == 3,
        "gate_line_rate_egress": egress_median >= LINE_RATE_GATE_BPS,
        "egress_median_bps": egress_median,
        "gate_service_share": service_share >= SERVICE_SHARE_GATE_BPS,
        "service_share_median_bps": service_share,
        "load_host_total_rx_median_bps": total_rx_median,
        "filler_median_bps": filler_rx_median,
        "utilization": {
            "storage_pod_cpu_cores_x1000_median": storage_pod_cpu,
            "client_pod_cpu_cores_x1000_median": client_pod_cpu,
        },
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--campaign-root", required=True)
    parser.add_argument("--r12-root")
    parser.add_argument("--analysis-json", required=True)
    args = parser.parse_args()
    if os.path.exists(args.analysis_json):
        fail(f"refusing to overwrite {args.analysis_json}")
    analysis = build(args.campaign_root)
    if args.r12_root:
        analysis["core_scenario"] = core_scenario(args.r12_root)
    with open(args.analysis_json, "x") as handle:
        json.dump(analysis, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print("r11_reproduction_complete=true")


if __name__ == "__main__":
    main()
