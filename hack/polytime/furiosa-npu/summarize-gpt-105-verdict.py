#!/usr/bin/env python3
"""Join GPT HTTP/PCI equivalence and exact NPU boundary evidence."""

import argparse
import json
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--equivalence", type=Path, required=True)
    parser.add_argument("--boundary", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    equivalence = json.loads(args.equivalence.read_text(encoding="utf-8"))
    boundary = json.loads(args.boundary.read_text(encoding="utf-8"))
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if equivalence["polyasm_sha256"] != manifest["polyasm_sha256"]:
        raise ValueError("measured PolyASM SHA differs from deployment manifest")
    if equivalence["host_sha256"] != manifest["host_sha256"]:
        raise ValueError("measured gateway SHA differs from deployment manifest")
    if boundary["rows"] != 210:
        raise ValueError("boundary audit requires 210 HTTP trial rows")
    phases = equivalence["pe_phase_comparison"]
    checks = {
        "same_image_and_host_bytes": True,
        "five_warmups_and_100_samples_per_route": (
            equivalence["warmups_per_route"] == 5
            and equivalence["measured_pairs"] == 100
        ),
        "same_exact_model_response_all_pairs":
            equivalence["paired_route_gates"]["http_semantics_npu_invocation_and_zero_fallback"],
        "pe_and_weight_resident": (
            equivalence["weight_residency_audited"]
            and equivalence["pe_digest_audited"]
            and equivalence["same_resident_pe_images_after_warmup"]
        ),
        "npu_boundary_rows_observed_and_bit_exact": boundary["boundary_verified"],
        "http_latency_ci_within_5_percent":
            equivalence["equivalent_at_95_ci"],
        "upload_ci_within_5_percent":
            phases["upload_us_delta"]["equivalent_at_95_ci"],
        "launch_ci_within_5_percent":
            phases["launch_us_delta"]["equivalent_at_95_ci"],
        "download_ci_within_5_percent":
            phases["download_us_delta"]["equivalent_at_95_ci"],
    }
    result = {
        "model": equivalence["model"],
        "polyasm_sha256": equivalence["polyasm_sha256"],
        "host_sha256": equivalence["host_sha256"],
        "own_module_sha256": manifest["own_module_sha256"],
        "checks": checks,
        "paired_aot_routes_all_checks_pass": all(checks.values()),
        "comparison_scope": equivalence["comparison_scope"],
        "native_serving_baseline_audited": False,
        "confidence_95_direct_over_driver": {
            "http": equivalence["confidence_95_ratio"],
            "upload": phases["upload_us_delta"]["confidence_95_ratio"],
            "launch": phases["launch_us_delta"]["confidence_95_ratio"],
            "download": phases["download_us_delta"]["confidence_95_ratio"],
        },
        "geometric_direct_over_driver": {
            "http": equivalence["geometric_mean_ratio"],
            "upload": phases["upload_us_delta"]["geometric_mean_ratio"],
            "launch": phases["launch_us_delta"]["geometric_mean_ratio"],
            "download": phases["download_us_delta"]["geometric_mean_ratio"],
        },
        "boundary": boundary,
        "equivalence_json": str(args.equivalence),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
