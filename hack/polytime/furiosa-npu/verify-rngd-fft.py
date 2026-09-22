#!/usr/bin/env python3
"""Pin one native Fourier transform sweep as evidence.

Reads the JSON lines that `rngd-fft-probe` prints on the accelerator host. The
sweep covers every transform mode the RNGD butterfly schedules support: sizes 2
through 512, forward and inverse directions, complex and real sample domains,
and radix 2, 4, 8 and 16 wherever the radix powers reach the complex length.
Every one of those modes matches the term-by-term discrete Fourier transform the
probe evaluates in f64, inside the relative bound the probe records, and every
real forward mode publishes a Hermitian spectrum.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
SIZES = (2, 4, 8, 16, 32, 64, 128, 256, 512)
RADICES = (2, 4, 8, 16)
DOMAINS = ('complex', 'real')
DIRECTIONS = ('forward', 'inverse')
ARENA_BASE = '0xc010fe0000'
ARENA_BYTES = 0x10000


def power_of(length, radix):
    """True when `length` is a whole power of `radix`."""
    width = 1
    while width < length:
        width *= radix
    return width == length


def modes():
    """Every mode name the sweep owes, in the order the probe prints them."""
    names = []
    for domain in DOMAINS:
        for points in SIZES:
            for radix in RADICES:
                for direction in DIRECTIONS:
                    length = points if domain == 'complex' else points // 2
                    if length < radix or not power_of(length, radix):
                        continue
                    names.append(
                        f'{domain}-{direction}-radix{radix}-{points}')
    return names


def check_row(name, row):
    """Hold one row to the contract the probe run owes."""
    if 'error' in row:
        raise ValueError(f'{name} reports {row["error"]}')
    if row.get('matches_reference') is not True:
        raise ValueError(f'{name} misses the reference transform: {row}')
    tolerance = row.get('tolerance')
    if tolerance is None:
        raise ValueError(f'{name} records no bound')
    if row.get('max_absolute_error', float('inf')) > tolerance:
        raise ValueError(f'{name} leaves its bound: {row}')
    if 'hermitian_gap' in row and row['hermitian_gap'] > tolerance:
        raise ValueError(f'{name} breaks conjugate symmetry: {row}')
    if row.get('arena_base') != ARENA_BASE:
        raise ValueError(f'{name} addresses {row.get("arena_base")}')
    if row.get('arena_bytes') != ARENA_BYTES:
        raise ValueError(f'{name} spans {row.get("arena_bytes")} bytes')
    if row.get('readback_bytes') != row.get('result_values', 0) * 32:
        raise ValueError(f'{name} reads back {row.get("readback_bytes")}')
    for field in ('task_digest', 'butterfly_groups', 'device_operations',
                  'observed_head', 'expected_head', 'relative_error'):
        if field not in row:
            raise ValueError(f'{name} records no {field}')
    if len(row['observed_head']) != len(row['expected_head']):
        raise ValueError(f'{name} publishes a short head')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-fft.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    required = modes()
    names = [row['case'] for row in rows]
    if len(names) != len(set(names)):
        raise ValueError('the run records a mode twice')
    if set(names) != set(required):
        missing = sorted(set(required) - set(names))
        extra = sorted(set(names) - set(required))
        raise ValueError(f'missing {missing}, unknown {extra}')
    cases = {row['case']: row for row in rows}
    for name in required:
        check_row(name, cases[name])
    for field, owed in (('points', set(SIZES)), ('radix', set(RADICES)),
                        ('domain', set(DOMAINS)),
                        ('direction', set(DIRECTIONS))):
        covered = {row[field] for row in rows}
        if covered != owed:
            raise ValueError(f'the sweep covers {field} {sorted(covered)}')
    hermitian = [row['hermitian_gap'] for row in rows
                 if 'hermitian_gap' in row]
    real_forward = [row for row in rows if row['domain'] == 'real'
                    and row['direction'] == 'forward']
    if len(hermitian) != len(real_forward):
        raise ValueError('a real forward mode records no Hermitian gap')
    evidence = {
        'scope': 'Native Fourier transform sweep over every size, direction, '
                 'radix and sample domain the RNGD butterfly schedules '
                 'support, checked against a term-by-term discrete Fourier '
                 'transform evaluated in f64',
        'mode_space': 'Sizes 2, 4, 8, 16, 32, 64, 128, 256 and 512; forward '
                      'and inverse directions; complex and real sample '
                      'domains; radix 2, 4, 8 and 16 wherever the radix '
                      'powers reach the complex length',
        'modes_enumerated': len(required),
        'schedule_contract': 'A transform lowers into a digit-reversal '
                             'permutation in the radix base, one twiddle '
                             'multiply per butterfly leg, and a radix-point '
                             'core built from two-point butterflies, with the '
                             'inverse 1/length scale folded into the closing '
                             'stage',
        'real_domain_contract': 'A real forward transform packs sample pairs '
                                'into a half-length complex transform and '
                                'splits its spectrum into the full Hermitian '
                                'spectrum; a real inverse transform runs that '
                                'split in reverse',
        'arena': 'The sweep owns one 64-KiB window of the reachable DRAM '
                 'range at 0xc010fe0000, one FP32 value per 32-byte vector '
                 'window',
        'tolerance_contract': 'Every mode holds a deviation of at most '
                              '4e-6 * (1 + spectrum peak) against the f64 '
                              'model, and every real forward mode holds its '
                              'conjugate mirror inside the same bound',
        'hermitian_cases': len(hermitian),
        'widest_hermitian_gap': max(hermitian) if hermitian else 0.0,
        'widest_relative_error': max(row['relative_error'] for row in rows),
        'task_digests': {row['case']: row['task_digest'] for row in rows},
        'implementation': 'src/arch/furiosa/rngd/compute.rs',
        'driver_example': 'examples/rngd-fft-probe.rs',
        'fft_verified': True,
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'modes': len(required)}))


if __name__ == '__main__':
    main()
