#!/usr/bin/env python3
"""Attach GPT FP32 boundary parity records to their HTTP benchmark requests."""

import argparse
import csv
import json
import re
from pathlib import Path


BOUNDARY = re.compile(
    rb"RNGD MXFP4 FP32 boundary parity rows=(\d+) columns=(\d+) "
    rb"checked=(\d+) matches=(\d+) mismatches=(\d+)"
)
FIELDS = (
    "route", "phase", "pair", "pe_state_log_offset", "boundary_records",
    "boundary_checked", "boundary_matches", "boundary_mismatches",
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--direct-log", type=Path, required=True)
    parser.add_argument("--driver-log", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with args.csv.open(newline="", encoding="utf-8") as source:
        trial_rows = list(csv.DictReader(source))
    args.output.mkdir(parents=True, exist_ok=True)
    records = []
    for route, log_path in (("direct", args.direct_log), ("driver", args.driver_log)):
        data = log_path.read_bytes()
        boundaries = list(BOUNDARY.finditer(data))
        previous = 0
        matches = [row for row in trial_rows if row["route"] == route]
        for trial in matches:
            end = int(trial["pe_state_log_offset"])
            current = [match for match in boundaries
                       if previous <= match.start() < end]
            records.append({
                "route": route, "phase": trial["phase"], "pair": trial["pair"],
                "pe_state_log_offset": end,
                "boundary_records": len(current),
                "boundary_checked": sum(int(match.group(3)) for match in current),
                "boundary_matches": sum(int(match.group(4)) for match in current),
                "boundary_mismatches": sum(int(match.group(5)) for match in current),
            })
            previous = end + 1
    with (args.output / "boundary-per-request.csv").open(
        "w", newline="", encoding="utf-8"
    ) as target:
        writer = csv.DictWriter(target, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(records)
    summary = {
        "rows": len(records),
        "by_route_phase": {
            f"{route}_{phase}": {
                field: sum(int(row[field]) for row in records
                           if row["route"] == route and row["phase"] == phase)
                for field in FIELDS[4:]
            }
            for route in ("direct", "driver") for phase in ("warmup", "sample")
        },
    }
    summary["all_boundary_rows_match"] = all(
        row["boundary_checked"] == row["boundary_matches"]
        and row["boundary_mismatches"] == 0 for row in records
    )
    summary["boundary_observed_per_route"] = {
        route: sum(row["boundary_checked"] for row in records
                   if row["route"] == route) > 0
        for route in ("direct", "driver")
    }
    summary["boundary_verified"] = (
        summary["all_boundary_rows_match"]
        and all(summary["boundary_observed_per_route"].values())
    )
    (args.output / "boundary-summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
