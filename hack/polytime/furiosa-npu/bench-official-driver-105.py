#!/usr/bin/env python3
"""Capture 105 official-driver Chat requests and compare with a saved own-driver run.

The capture uses the same urllib/perf_counter_ns HTTP timer as the saved native
Qwen and GPT runs. The first five requests warm the loaded model. Each request
has a CSV row and a saved response body. Comparison uses 100 observations per
driver, a log-latency Welch interval, and a Bartlett HAC lag-five variance
floor for serial correlation. The 95% interval must fit within [0.95, 1.05]
for performance equivalence; an upper bound at most 1.05 also meets the
equivalent-or-better speed objective.
"""

import argparse
import csv
import datetime as dt
import hashlib
import json
import math
import os
import platform
import statistics
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path


WARMUPS = 5
SAMPLES = 100
TRIALS = WARMUPS + SAMPLES
MARGIN = 0.05
HAC_LAGS = 5
FIELDS = (
    "run_id", "trial", "phase", "discarded_warmup", "timestamp_utc",
    "route", "deployment_scope", "url", "request_sha256", "request_path", "http_code",
    "elapsed_ms", "first_byte_ms", "response_sha256", "response_path",
    "semantic_sha256", "native_semantic_match", "model", "prompt_tokens",
    "completion_tokens", "prompt_ids_sha256", "generated_ids_sha256",
    "content_sha256", "finish_reason", "error",
)
def sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    return sha256(path.read_bytes())


def stable_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def projection(answer):
    if not isinstance(answer, dict):
        return None
    choices = answer.get("choices") or []
    if len(choices) != 1 or not isinstance(choices[0], dict):
        return None
    choice = choices[0]
    message = choice.get("message") or {}
    usage = answer.get("usage") or {}
    if not isinstance(message, dict) or not isinstance(usage, dict):
        return None
    return {
        "model": answer.get("model"),
        "role": message.get("role"),
        "content": message.get("content"),
        "reasoning": message.get("reasoning"),
        "tool_calls": message.get("tool_calls"),
        "finish_reason": choice.get("finish_reason"),
        "token_ids": choice.get("token_ids"),
        "prompt_token_ids": answer.get("prompt_token_ids"),
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
    }


def read_answer(path):
    return json.loads(path.read_bytes())


def guest_vm_identity():
    def sys_text(path):
        return Path(path).read_text(encoding="utf-8").strip()

    vendor = sys_text("/sys/class/dmi/id/sys_vendor")
    product = sys_text("/sys/class/dmi/id/product_name")
    if vendor not in ("QEMU", "Red Hat", "innotek GmbH") and \
            not any(word in product.lower() for word in ("qemu", "kvm", "virtualbox")):
        raise ValueError(f"benchmark process is outside the NPU guest VM: {vendor}/{product}")
    npu_devices = []
    for pci in Path("/sys/bus/pci/devices").iterdir():
        if sys_text(pci / "vendor").lower() == "0x1ed2":
            npu_devices.append({
                "guest_bdf": pci.name,
                "device_id": sys_text(pci / "device").lower(),
            })
    if not npu_devices:
        raise ValueError("NPU PCI function is absent from the benchmark guest VM")
    memory = next(line.split()[1] for line in
                  sys_text("/proc/meminfo").splitlines()
                  if line.startswith("MemTotal:"))
    return {
        "dmi_vendor": vendor,
        "dmi_product": product,
        "kernel_release": platform.release(),
        "virtual_cpus": os.cpu_count(),
        "memory_total_kib": int(memory),
        "npu_pci_functions": sorted(npu_devices, key=lambda device: device["guest_bdf"]),
        "kernel_command_line": sys_text("/proc/cmdline"),
    }


def client_host_identity():
    def sys_text(path):
        return Path(path).read_text(encoding="utf-8").strip()

    vendor = sys_text("/sys/class/dmi/id/sys_vendor")
    product = sys_text("/sys/class/dmi/id/product_name")
    if vendor == "QEMU" or "qemu" in product.lower():
        raise ValueError("measurement client must execute on the NPU host")
    memory = next(line.split()[1] for line in
                  sys_text("/proc/meminfo").splitlines()
                  if line.startswith("MemTotal:"))
    return {
        "dmi_vendor": vendor,
        "dmi_product": product,
        "kernel_release": platform.release(),
        "logical_cpus": os.cpu_count(),
        "memory_total_kib": int(memory),
        "python_executable": sys.executable,
        "python_version": platform.python_version(),
        "cpu_affinity": sorted(os.sched_getaffinity(0)),
    }


def capture(args):
    if args.deployment_scope != "guest_vm":
        raise ValueError("model server must execute in the NPU-node guest VM")
    if not args.server_executable:
        raise ValueError("record the identical server executable for both VM runs")
    server_executable_sha = file_sha256(Path(args.server_executable))
    vm_record = read_answer(args.server_vm_identity)
    vm_identity = vm_record.get("configuration")
    if not isinstance(vm_identity, dict) or not vm_identity.get("npu_pci_functions") \
            or not vm_record.get("boot_id"):
        raise ValueError("server VM requires a current guest-recorded NPU configuration")
    host_identity = client_host_identity()
    if args.output.exists():
        raise ValueError(f"choose a fresh output directory: {args.output}")
    body = args.request.read_bytes()
    request = json.loads(body)
    if not isinstance(request, dict) or request.get("temperature") != 0 \
            or request.get("return_token_ids") is not True:
        raise ValueError("request requires temperature=0 and return_token_ids=true")
    native_body = args.native_request.read_bytes()
    if body != native_body:
        raise ValueError("request bytes differ from saved own-driver request")
    native = projection(read_answer(args.native_response))
    if native is None or native["model"] != request.get("model"):
        raise ValueError("native reference response and request model differ")
    if not isinstance(native["token_ids"], list) \
            or not isinstance(native["prompt_token_ids"], list):
        raise ValueError("native reference requires generated and prompt token IDs")
    args.output.mkdir(parents=True)
    responses = args.output / "responses"
    responses.mkdir()
    (args.output / "request.json").write_bytes(body)
    run_id = f"{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:12]}"
    manifest = {
        "run_id": run_id,
        "route": args.route,
        "deployment_scope": args.deployment_scope,
        "guest_vm_identity": vm_identity,
        "server_vm_boot_id": vm_record["boot_id"],
        "server_vm_identity_sha256": file_sha256(args.server_vm_identity),
        "client_host_identity": host_identity,
        "server_executable": args.server_executable,
        "server_executable_sha256": server_executable_sha,
        "url": args.url,
        "request_sha256": sha256(body),
        "reference_response_sha256": file_sha256(args.native_response),
        "warmup_trials": WARMUPS,
        "measured_trials": SAMPLES,
        "timer": "urllib.request.urlopen; perf_counter_ns before request and after full body",
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
    }
    (args.output / "manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    csv_path = args.output / "experiment_rows.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=FIELDS)
        writer.writeheader()
        target.flush()
        for trial in range(1, TRIALS + 1):
            response_path = responses / f"{args.route}-{trial:03d}.json"
            timestamp = dt.datetime.now(dt.timezone.utc).isoformat()
            request_object = urllib.request.Request(
                args.url, data=body,
                headers={"Content-Type": "application/json"}, method="POST")
            started = time.perf_counter_ns()
            first_byte_ns = None
            error = ""
            status = 0
            payload = b""
            try:
                with urllib.request.urlopen(request_object,
                                            timeout=args.timeout_s) as response:
                    status = response.status
                    first_byte_ns = time.perf_counter_ns()
                    payload = response.read()
            except urllib.error.HTTPError as exc:
                status = exc.code
                first_byte_ns = time.perf_counter_ns()
                payload = exc.read()
                error = str(exc)
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                error = str(exc)
            elapsed_ns = time.perf_counter_ns() - started
            response_path.write_bytes(payload)
            try:
                answer = json.loads(payload)
                actual = projection(answer)
            except (UnicodeDecodeError, json.JSONDecodeError):
                actual = None
            matched = status == 200 and actual == native
            if status != 200 or not matched:
                error = error or "HTTP response or model output differs from native reference"
            row = {
                "run_id": run_id,
                "trial": trial,
                "phase": "warmup" if trial <= WARMUPS else "sample",
                "discarded_warmup": str(trial <= WARMUPS),
                "timestamp_utc": timestamp,
                "route": args.route,
                "deployment_scope": args.deployment_scope,
                "url": args.url,
                "request_sha256": sha256(body),
                "request_path": "request.json",
                "http_code": status,
                "elapsed_ms": elapsed_ns / 1_000_000,
                "first_byte_ms": (first_byte_ns - started) / 1_000_000
                    if first_byte_ns else "",
                "response_sha256": sha256(payload),
                "response_path": str(response_path.relative_to(args.output)),
                "semantic_sha256": sha256(stable_bytes(actual)) if actual else "",
                "native_semantic_match": str(matched),
                "model": actual["model"] if actual else "",
                "prompt_tokens": actual["prompt_tokens"] if actual else "",
                "completion_tokens": actual["completion_tokens"] if actual else "",
                "prompt_ids_sha256": sha256(stable_bytes(actual["prompt_token_ids"]))
                    if actual and actual["prompt_token_ids"] is not None else "",
                "generated_ids_sha256": sha256(stable_bytes(actual["token_ids"]))
                    if actual and actual["token_ids"] is not None else "",
                "content_sha256": sha256(stable_bytes(actual["content"]))
                    if actual else "",
                "finish_reason": actual["finish_reason"] if actual else "",
                "error": error,
            }
            writer.writerow(row)
            target.flush()
            print(f"{args.route} {trial:03d}/{TRIALS} HTTP {status} "
                  f"{row['elapsed_ms']:.3f} ms semantic={matched}", flush=True)
            if not matched:
                raise RuntimeError(f"trial {trial} recorded an incomplete comparison: {error}")
    print(f"wrote {TRIALS} records: {csv_path}")


def student_beta_fraction(a, b, x):
    tiny = 1e-300
    c = 1.0
    d = 1.0 - (a + b) * x / (a + 1.0)
    d = 1.0 / (d if abs(d) >= tiny else tiny)
    value = d
    for index in range(1, 1001):
        product = index * (b - index) * x / ((a + 2 * index - 1) * (a + 2 * index))
        d = 1.0 + product * d
        c = 1.0 + product / c
        d = 1.0 / (d if abs(d) >= tiny else tiny)
        c = c if abs(c) >= tiny else tiny
        value *= d * c
        product = -(a + index) * (a + b + index) * x / (
            (a + 2 * index) * (a + 2 * index + 1))
        d = 1.0 + product * d
        c = 1.0 + product / c
        d = 1.0 / (d if abs(d) >= tiny else tiny)
        c = c if abs(c) >= tiny else tiny
        change = d * c
        value *= change
        if abs(change - 1.0) < 3e-14:
            return value
    raise ArithmeticError("Student t beta fraction convergence")


def regularized_beta(a, b, x):
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    front = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                     + a * math.log(x) + b * math.log1p(-x))
    if x < (a + 1.0) / (a + b + 2.0):
        return front * student_beta_fraction(a, b, x) / a
    return 1.0 - front * student_beta_fraction(b, a, 1.0 - x) / b


def student_cdf(value, degrees):
    if degrees < 1:
        raise ValueError("Student t degrees of freedom")
    tail = regularized_beta(degrees / 2.0, 0.5,
                            degrees / (degrees + value * value)) / 2.0
    return tail if value < 0.0 else 1.0 - tail


def student_quantile(probability, degrees):
    low, high = 0.0, 1.0
    while student_cdf(high, degrees) < probability:
        high *= 2.0
    for _ in range(80):
        middle = (low + high) / 2.0
        if student_cdf(middle, degrees) < probability:
            low = middle
        else:
            high = middle
    return (low + high) / 2.0


def mean_variance_hac(values):
    count = len(values)
    mean = statistics.fmean(values)
    centered = [value - mean for value in values]
    classical = statistics.variance(values) / count
    covariance = sum(value * value for value in centered) / count
    for lag in range(1, min(HAC_LAGS, count - 1) + 1):
        lagged = sum(centered[index] * centered[index - lag]
                     for index in range(lag, count)) / count
        covariance += 2.0 * (1.0 - lag / (HAC_LAGS + 1)) * lagged
    return classical, max(0.0, covariance) / count


def load_csv(path):
    with path.open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def native_samples(path):
    rows = load_csv(path)
    if len(rows) != 2 * TRIALS:
        raise ValueError("own-driver CSV requires 105 gateway and 105 driver rows")
    observed = {(int(row["pair"]), row["route"]) for row in rows}
    expected = {(trial, route) for trial in range(1, TRIALS + 1)
                for route in ("gateway", "driver")}
    if observed != expected:
        raise ValueError("own-driver pair inventory differs")
    request_hashes = {row["request_sha256"] for row in rows}
    if len(request_hashes) != 1:
        raise ValueError("own-driver request hashes differ")
    drivers = sorted((row for row in rows if row["route"] == "driver"),
                     key=lambda row: int(row["pair"]))
    reference = None
    for row in drivers:
        trial = int(row["pair"])
        if row["discarded_warmup"] != str(trial <= WARMUPS):
            raise ValueError(f"own-driver warmup label differs: {trial}")
        if row["http_code"] != "200" or float(row["elapsed_ms"]) <= 0:
            raise ValueError(f"own-driver HTTP record failed: {trial}")
        for field in ("prompt_ids_equal", "generated_ids_equal"):
            if row.get(field) != "True":
                raise ValueError(f"own-driver paired token IDs differ: {trial} {field}")
        for field in ("content_equal", "display_content_equal"):
            if field in row and row[field] != "True":
                raise ValueError(f"own-driver paired displayed content differs: {trial}")
        own_response = path.parent / f"pair-{trial:03d}-driver.json"
        actual = projection(read_answer(own_response))
        if actual is None:
            raise ValueError(f"own-driver response lacks Chat semantics: {trial}")
        if reference is None:
            reference = actual
        if actual != reference:
            raise ValueError(f"own-driver model output varies: {trial}")
    return rows, drivers[WARMUPS:], reference, next(iter(request_hashes))


def single_run_samples(path, request_hash, reference, route):
    rows = load_csv(path)
    if len(rows) != TRIALS:
        raise ValueError(f"{route} CSV requires 105 rows")
    rows.sort(key=lambda row: int(row["trial"]))
    if [int(row["trial"]) for row in rows] != list(range(1, TRIALS + 1)):
        raise ValueError(f"{route} trial inventory differs")
    if file_sha256(path.parent / "request.json") != request_hash:
        raise ValueError(f"{route} request bytes differ")
    for row in rows:
        trial = int(row["trial"])
        if row["phase"] != ("warmup" if trial <= WARMUPS else "sample") \
                or row["discarded_warmup"] != str(trial <= WARMUPS):
            raise ValueError(f"{route} warmup label differs: {trial}")
        if row["request_sha256"] != request_hash or row["route"] != route:
            raise ValueError(f"{route} request or route differs: {trial}")
        if row["http_code"] != "200" or row["native_semantic_match"] != "True" \
                or float(row["elapsed_ms"]) <= 0:
            raise ValueError(f"{route} HTTP or semantic record failed: {trial}")
        response_path = path.parent / row["response_path"]
        if file_sha256(response_path) != row["response_sha256"]:
            raise ValueError(f"{route} response digest differs: {trial}")
        actual = projection(read_answer(response_path))
        if actual != reference or sha256(stable_bytes(actual)) != row["semantic_sha256"]:
            raise ValueError(f"{route} model output differs: {trial}")
    scopes = {row["deployment_scope"] for row in rows}
    if len(scopes) != 1:
        raise ValueError(f"{route} deployment scopes differ")
    return rows[WARMUPS:], next(iter(scopes))


def single_run_reference(path):
    rows = load_csv(path)
    if not rows:
        raise ValueError("capture CSV has no rows")
    return projection(read_answer(path.parent / rows[0]["response_path"]))


def verified_guest_manifest(csv_path, route, scope):
    manifest = read_answer(csv_path.parent / "manifest.json")
    if scope != "guest_vm" or manifest.get("deployment_scope") != "guest_vm":
        raise ValueError(f"{route} timing was recorded outside the NPU guest VM")
    if manifest.get("route") != route:
        raise ValueError(f"{route} manifest route differs")
    if manifest.get("request_sha256") != file_sha256(csv_path.parent / "request.json"):
        raise ValueError(f"{route} manifest request digest differs")
    identity = manifest.get("guest_vm_identity")
    if not isinstance(identity, dict) or not identity.get("npu_pci_functions"):
        raise ValueError(f"{route} guest VM configuration is unrecorded")
    if not manifest.get("server_executable"):
        raise ValueError(f"{route} server executable is unrecorded")
    if not manifest.get("server_executable_sha256") \
            or not manifest.get("client_host_identity") \
            or not manifest.get("server_vm_boot_id"):
        raise ValueError(f"{route} host client or server VM provenance is unrecorded")
    return manifest


def compare(args):
    if args.native_csv or not args.own_csv:
        raise ValueError("compare requires an own-driver capture inside the NPU guest VM")
    own_source = args.own_csv
    reference = single_run_reference(own_source)
    if reference is None:
        raise ValueError("own-driver reference lacks Chat semantics")
    request_hash = file_sha256(own_source.parent / "request.json")
    own, own_scope = single_run_samples(
        own_source, request_hash, reference, "own_driver")
    official, scope = single_run_samples(
        args.official_csv, request_hash, reference, "official_driver")
    own_manifest = verified_guest_manifest(own_source, "own_driver", own_scope)
    official_manifest = verified_guest_manifest(args.official_csv, "official_driver", scope)
    if own_manifest["guest_vm_identity"] != official_manifest["guest_vm_identity"]:
        raise ValueError("own and official benchmark guest VM configurations differ")
    if own_manifest["server_executable"] != official_manifest["server_executable"]:
        raise ValueError("own and official benchmark server executables differ")
    if own_manifest["server_executable_sha256"] != official_manifest["server_executable_sha256"]:
        raise ValueError("own and official benchmark server executable contents differ")
    if own_manifest["client_host_identity"] != official_manifest["client_host_identity"]:
        raise ValueError("own and official benchmark client host configurations differ")
    own_ms = [float(row["elapsed_ms"]) for row in own]
    official_ms = [float(row["elapsed_ms"]) for row in official]
    own_logs = [math.log(value) for value in own_ms]
    official_logs = [math.log(value) for value in official_ms]
    own_classical, own_hac = mean_variance_hac(own_logs)
    official_classical, official_hac = mean_variance_hac(official_logs)
    own_variance = max(own_classical, own_hac)
    official_variance = max(official_classical, official_hac)
    variance = own_variance + official_variance
    denominator = (own_variance ** 2 + official_variance ** 2) / (SAMPLES - 1)
    degrees = variance ** 2 / denominator if denominator else float(2 * SAMPLES - 2)
    mean = statistics.fmean(own_logs) - statistics.fmean(official_logs)
    se = math.sqrt(variance)
    critical = student_quantile(0.975, degrees)
    lower, upper = math.exp(mean - critical * se), math.exp(mean + critical * se)
    if se:
        difference_p = 2 * min(student_cdf(mean / se, degrees),
                               1 - student_cdf(mean / se, degrees))
        tost_low = 1 - student_cdf((mean - math.log(1 - MARGIN)) / se, degrees)
        tost_high = student_cdf((mean - math.log(1 + MARGIN)) / se, degrees)
        tost_p = max(tost_low, tost_high)
    else:
        difference_p = 1.0 if mean == 0 else 0.0
        tost_p = 0.0 if math.log(1 - MARGIN) < mean < math.log(1 + MARGIN) else 1.0
    result = {
        "model": reference["model"],
        "own_driver_deployment_scope": own_scope,
        "official_driver_deployment_scope": scope,
        "guest_vm_identity": own_manifest["guest_vm_identity"],
        "client_host_identity": own_manifest["client_host_identity"],
        "server_executable": own_manifest["server_executable"],
        "server_executable_sha256": own_manifest["server_executable_sha256"],
        "request_sha256": request_hash,
        "own_driver_csv_sha256": file_sha256(own_source),
        "official_driver_csv_sha256": file_sha256(args.official_csv),
        "warmups_per_route": WARMUPS,
        "measured_requests_per_route": SAMPLES,
        "timing_basis": "HTTP request to full response in Python urllib, perf_counter_ns",
        "method": "independent log-latency Welch t; Bartlett HAC lag 5 variance floor",
        "independent_run_time_order_confounded": True,
        "own_driver_median_ms": statistics.median(own_ms),
        "official_driver_median_ms": statistics.median(official_ms),
        "own_over_official_geometric_ratio": math.exp(mean),
        "confidence_95_ratio": [lower, upper],
        "equivalence_bounds": [1 - MARGIN, 1 + MARGIN],
        "equivalent_at_95_ci": lower >= 1 - MARGIN and upper <= 1 + MARGIN,
        "equivalent_or_better_at_95_ci": upper <= 1 + MARGIN,
        "difference_significant_at_95_ci": lower > 1 or upper < 1,
        "difference_two_sided_p_value": difference_p,
        "equivalence_tost_p_value": tost_p,
        "degrees_of_freedom": degrees,
        "own_driver_classical_mean_variance": own_classical,
        "own_driver_hac_mean_variance": own_hac,
        "official_driver_classical_mean_variance": official_classical,
        "official_driver_hac_mean_variance": official_hac,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


def compare_gateway(args):
    own_source = args.own_csv
    gateway_source = args.gateway_csv
    reference = single_run_reference(own_source)
    if reference is None:
        raise ValueError("own-driver reference lacks Chat semantics")
    request_hash = file_sha256(own_source.parent / "request.json")
    own, own_scope = single_run_samples(
        own_source, request_hash, reference, "own_driver")
    gateway, gateway_scope = single_run_samples(
        gateway_source, request_hash, reference, "gateway")
    own_manifest = verified_guest_manifest(own_source, "own_driver", own_scope)
    gateway_manifest = verified_guest_manifest(gateway_source, "gateway", gateway_scope)
    if own_manifest["guest_vm_identity"] != gateway_manifest["guest_vm_identity"]:
        raise ValueError("gateway and own-driver benchmark guest VM configurations differ")
    if own_manifest["client_host_identity"] != gateway_manifest["client_host_identity"]:
        raise ValueError("gateway and own-driver benchmark client host configurations differ")
    gateway_ms = [float(row["elapsed_ms"]) for row in gateway]
    own_ms = [float(row["elapsed_ms"]) for row in own]
    gateway_logs = [math.log(value) for value in gateway_ms]
    own_logs = [math.log(value) for value in own_ms]
    gateway_classical, gateway_hac = mean_variance_hac(gateway_logs)
    own_classical, own_hac = mean_variance_hac(own_logs)
    gateway_variance = max(gateway_classical, gateway_hac)
    own_variance = max(own_classical, own_hac)
    variance = gateway_variance + own_variance
    denominator = (gateway_variance ** 2 + own_variance ** 2) / (SAMPLES - 1)
    degrees = variance ** 2 / denominator if denominator else float(2 * SAMPLES - 2)
    mean = statistics.fmean(gateway_logs) - statistics.fmean(own_logs)
    se = math.sqrt(variance)
    critical = student_quantile(0.975, degrees)
    lower, upper = math.exp(mean - critical * se), math.exp(mean + critical * se)
    if se:
        difference_p = 2 * min(student_cdf(mean / se, degrees),
                               1 - student_cdf(mean / se, degrees))
        tost_low = 1 - student_cdf((mean - math.log(1 - MARGIN)) / se, degrees)
        tost_high = student_cdf((mean - math.log(1 + MARGIN)) / se, degrees)
        tost_p = max(tost_low, tost_high)
    else:
        difference_p = 1.0 if mean == 0 else 0.0
        tost_p = 0.0 if math.log(1 - MARGIN) < mean < math.log(1 + MARGIN) else 1.0
    result = {
        "model": reference["model"],
        "gateway_deployment_scope": gateway_scope,
        "own_driver_deployment_scope": own_scope,
        "request_sha256": request_hash,
        "gateway_csv_sha256": file_sha256(gateway_source),
        "own_driver_csv_sha256": file_sha256(own_source),
        "warmups_per_route": WARMUPS,
        "measured_requests_per_route": SAMPLES,
        "timing_basis": "HTTP request to full response in Python urllib, perf_counter_ns",
        "method": "independent log-latency Welch t; Bartlett HAC lag 5 variance floor",
        "independent_run_time_order_confounded": True,
        "gateway_median_ms": statistics.median(gateway_ms),
        "own_driver_median_ms": statistics.median(own_ms),
        "gateway_over_own_geometric_ratio": math.exp(mean),
        "confidence_95_ratio": [lower, upper],
        "equivalence_bounds": [1 - MARGIN, 1 + MARGIN],
        "equivalent_at_95_ci": lower >= 1 - MARGIN and upper <= 1 + MARGIN,
        "equivalent_or_better_at_95_ci": upper <= 1 + MARGIN,
        "difference_significant_at_95_ci": lower > 1 or upper < 1,
        "difference_two_sided_p_value": difference_p,
        "equivalence_tost_p_value": tost_p,
        "degrees_of_freedom": degrees,
        "gateway_classical_mean_variance": gateway_classical,
        "gateway_hac_mean_variance": gateway_hac,
        "own_driver_classical_mean_variance": own_classical,
        "own_driver_hac_mean_variance": own_hac,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    capture_cmd = commands.add_parser("capture", help="record official-driver requests")
    capture_cmd.add_argument("--url", required=True)
    capture_cmd.add_argument("--request", required=True, type=Path)
    capture_cmd.add_argument("--native-request", required=True, type=Path)
    capture_cmd.add_argument("--native-response", "--reference-response",
                             dest="native_response", required=True, type=Path)
    capture_cmd.add_argument("--route", choices=("official_driver", "own_driver", "gateway"),
                             default="official_driver")
    capture_cmd.add_argument("--output", required=True, type=Path)
    capture_cmd.add_argument("--timeout-s", type=float, default=1200)
    capture_cmd.add_argument("--deployment-scope", choices=("host_physical", "guest_vm"),
                             default="host_physical")
    capture_cmd.add_argument("--server-executable", required=True)
    capture_cmd.add_argument("--server-vm-identity", required=True, type=Path)
    vm_cmd = commands.add_parser("record-vm-identity", help="record NPU guest VM configuration")
    vm_cmd.add_argument("--output", required=True, type=Path)
    compare_cmd = commands.add_parser("compare", help="compare captured and own-driver CSVs")
    compare_cmd.add_argument("--native-csv", type=Path)
    compare_cmd.add_argument("--own-csv", type=Path)
    compare_cmd.add_argument("--official-csv", required=True, type=Path)
    compare_cmd.add_argument("--output", required=True, type=Path)
    gateway_cmd = commands.add_parser("compare-gateway", help="compare gateway and own-driver CSVs")
    gateway_cmd.add_argument("--gateway-csv", required=True, type=Path)
    gateway_cmd.add_argument("--own-csv", required=True, type=Path)
    gateway_cmd.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.command == "record-vm-identity":
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps({
            "configuration": guest_vm_identity(),
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "recorded_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        }, indent=2) + "\n", encoding="utf-8")
    elif args.command == "capture":
        capture(args)
    elif args.command == "compare":
        compare(args)
    else:
        compare_gateway(args)


if __name__ == "__main__":
    main()
