#!/usr/bin/env python3
"""Pin one native published-performance probe run as evidence.

Reads the JSON lines that `rngd-performance-probe` prints on the accelerator
host. Every published RNGD serving-throughput claim appears six times: under
the request, decode and prefill timing boundaries one generation divides into,
and under the device `CNTVCT_EL0` counter and the host monotonic clock. Each
case carries the published number, the measured number, the ratio between them,
an independent recomputation of the same metric and a match flag. A case that
misses its measurement model fails this verifier; a case that leaves the
per-stream target its published conditions imply unreached leaves
`performance_verified` false.

A device case reads its rate from `CNTFRQ_EL0` alone, so this verifier rejects
a device row whose counter frequency reads zero: a device span that borrows the
host span it stands beside establishes nothing.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
CLAIMS = (
    'qwen3-32b-4card-b64-sdk-2026-03-13',
    'qwen3-32b-4card-b64-sdk-2026-02-14',
    'qwen3-32b-4card-b32-sdk-2026-03-13',
    'qwen3-32b-4card-b32-sdk-2026-02-14',
    'qwen3-32b-4card-slo-20-tps-per-user',
    'qwen3-32b-4card-slo-30-tps-per-user',
    'qwen3-32b-4card-slo-40-tps-per-user',
    'llama-3-1-8b-fp8-1card-180w',
    'ten-billion-class-1card-low',
    'ten-billion-class-1card-high',
)
METRICS = ('decode_tokens_per_second', 'prefill_tokens_per_second',
           'request_tokens_per_second')
CLOCKS = ('device-cntvct', 'host-monotonic')
REQUIRED = tuple(f'{claim}/{metric}/{clock}'
                 for claim in CLAIMS for metric in METRICS for clock in CLOCKS)
TOLERANCE = 1e-9


def check(rows):
    """Confirm every required case reaches this run and holds its model."""
    cases = {row['case']: row for row in rows}
    for name in REQUIRED:
        row = cases.get(name)
        if row is None:
            raise ValueError(f'{name} is missing from the run')
        if row.get('matches_measurement_model') is not True:
            raise ValueError(f'{name} misses its measurement model: {row}')
        observed = float(row['observed_tokens_per_second'])
        expected = float(row['expected_tokens_per_second'])
        scale = abs(expected) if abs(expected) > 0 else 1.0
        if abs(observed - expected) / scale > TOLERANCE:
            raise ValueError(f'{name} disagrees with its independent model')
        published = float(row['published_tokens_per_second'])
        ratio = float(row['ratio_against_published'])
        if abs(ratio * published - observed) / max(abs(observed), 1.0) > 1e-6:
            raise ValueError(f'{name} reports a ratio its numbers reject')
        if row.get('schedule_holds') is not True:
            raise ValueError(f'{name} leaves a planned iteration unretired')
        if row['launches_retired'] != row['launches_planned']:
            raise ValueError(f'{name} retires fewer launches than it plans')
        if row.get('device_span_inside_host_span') is not True:
            raise ValueError(f'{name} lets its device span leave the host span')
        if row['clock'] == 'device-cntvct' and int(
                row['device_counter_frequency']) <= 0:
            raise ValueError(f'{name} reads no rate from CNTFRQ_EL0')
        target = float(row['per_stream_target_tokens_per_second'])
        reached = row.get('meets_published_claim') is True
        if reached != (observed >= target):
            raise ValueError(f'{name} reaches on a basis its numbers reject')
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-performance.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    cases = check(rows)
    reached = [name for name in REQUIRED
               if cases[name].get('meets_published_claim') is True]
    unreached = [name for name in REQUIRED if name not in reached]
    evidence = {
        'scope': 'Native decode, prefill and request throughput for every '
                 'published RNGD serving-throughput claim, measured under the '
                 'device CNTVCT_EL0 counter and the host monotonic clock in '
                 'one session run',
        'boundary_contract': 'Request throughput counts every generated token '
                             'over the whole request span; decode throughput '
                             'counts the tokens after the first over the span '
                             'after the first token; prefill throughput counts '
                             'the prompt tokens over the first launch that '
                             'carries them',
        'clock_contract': 'The device counter takes its rate from CNTFRQ_EL0 '
                          'alone, and its span stays inside the host span that '
                          'brackets the same launches, so the two clocks bound '
                          'one generation from both sides independently',
        'claim_contract': 'Each case reports the ratio of its measured rate to '
                          'the published rate and to the per-stream target the '
                          'published conditions imply, and reaches its claim '
                          'when the measurement meets that per-stream target, '
                          'because one plan runs one stream on one card',
        'performance_verified': not unreached,
        'claims': list(CLAIMS),
        'metrics': list(METRICS),
        'clocks': list(CLOCKS),
        'required_cases': len(REQUIRED),
        'claims_reached': reached,
        'claims_unreached': unreached,
        'implementation': 'src/arch/furiosa/rngd/benchmark.rs',
        'task_builder': 'src/arch/furiosa/rngd/benchmark.rs:timed_task',
        'driver_example': 'examples/rngd-performance-probe.rs',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'unreached': len(unreached)}))


if __name__ == '__main__':
    main()
