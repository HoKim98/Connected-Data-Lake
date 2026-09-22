#!/usr/bin/env python3
"""Pin one native contraction precision sweep as evidence.

Reads the JSON lines that `rngd-contraction-probe` prints on the accelerator
host. One run sweeps the four main-map fields that select a contraction
precision: the fetch `type_conversion` nibble in byte 0x0e over all sixteen
values the four-bit field encodes, and the `DotProductEngine` element-type
bytes `feed_data_type` at 0x97, `mac_tree_types` at 0xea and `reg_types` at
0xf0 over all 256 values each whole byte carries, which makes 784 modes. The
required rows are the four the verified BF16 8x16 kernel fixes: the
triple (3, 4, 3) with conversion 0. Each required row reaches the lane words
the probe's exact software reference computes, and every other row either
holds the queue or answers with one of the enumerated readings the probe
carries for the same uploaded bytes.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
GROUPS = ('feed_data_type', 'mac_tree_types', 'reg_types', 'type_conversion')
TYPE_FIELD_VALUES = 256
CONVERSION_VALUES = 16
EXPECTED_ROWS = {'feed_data_type': TYPE_FIELD_VALUES,
                 'mac_tree_types': TYPE_FIELD_VALUES,
                 'reg_types': TYPE_FIELD_VALUES,
                 'type_conversion': CONVERSION_VALUES}
RENDERINGS = ('binary32', 'bfloat16', 'twos-complement')
PRECISIONS = ('int4', 'int8', 'int16', 'float8e4m3', 'float8e5m2',
              'bfloat16', 'float16', 'float32')
READINGS = {'cleared'} | {f'{p}/{r}' for p in PRECISIONS for r in RENDERINGS}
VERIFIED_TRIPLE = {'feed_data_type': 3, 'mac_tree_types': 4, 'reg_types': 3}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-contraction.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    cases = {row['case']: row for row in rows}
    counts = {group: 0 for group in GROUPS}
    for row in rows:
        group = row.get('group')
        if group not in counts:
            raise ValueError(f'{row.get("case")} carries an unknown group')
        counts[group] += 1
    for group, expected in EXPECTED_ROWS.items():
        if counts[group] != expected:
            raise ValueError(f'{group} carries {counts[group]} rows, '
                             f'the field encodes {expected}')
    required = [row for row in rows if row.get('required') is True]
    if len(required) != 4:
        raise ValueError(f'{len(required)} required rows, the pinned BF16 '
                         'kernel fixes four')
    for row in required:
        if row.get('outcome') != 'retired':
            raise ValueError(f'{row["case"]} holds the queue')
        if row.get('matches_model') is not True:
            raise ValueError(f'{row["case"]} misses its model: {row}')
        if row['observed_lanes'] != row['expected_lanes']:
            raise ValueError(f'{row["case"]} lanes disagree with the model')
        if row.get('identified_reading') != 'bfloat16/binary32':
            raise ValueError(f'{row["case"]} identifies '
                             f'{row.get("identified_reading")}')
    for row in rows:
        if row.get('matches_model') is not True:
            raise ValueError(f'{row["case"]} answers outside the enumeration')
        offered = set(row.get('expected_readings') or ())
        if not offered <= READINGS:
            raise ValueError(f'{row["case"]} offers {offered - READINGS}')
        if row.get('outcome') == 'retired':
            found = row.get('identified_reading')
            if found not in READINGS:
                raise ValueError(f'{row["case"]} names the reading {found}')
            if row['observed_lanes'] != row['candidate_models'][found]:
                raise ValueError(f'{row["case"]} names a reading its lanes '
                                 'miss')
        elif row.get('outcome') != 'held':
            raise ValueError(f'{row["case"]} carries no outcome')
    for field, value in VERIFIED_TRIPLE.items():
        name = f'{field.replace("_", "-")}-{value}'
        if name not in cases:
            raise ValueError(f'{name} is missing from the run')
    modes = sorted({row['case'] for row in rows})
    evidence = {
        'scope': 'Native contraction precision sweep over the four main-map '
                 'bytes that select an arithmetic precision, probed against '
                 'the verified BF16 8x16 spatial geometry',
        'precision_field_contract': 'The fetch type_conversion nibble in '
                                    'main-map byte 0x0e encodes sixteen '
                                    'values, fifteen of which name a source '
                                    'and widened target pair over Int4, Int8, '
                                    'Int16, Float8e4m3, Float8e5m2, Bfloat16, '
                                    'Float16 and Float32; the '
                                    'DotProductEngine bytes feed_data_type at '
                                    '0x97, mac_tree_types at 0xea and '
                                    'reg_types at 0xf0 each carry one whole '
                                    'byte of the component at main-map offset '
                                    '136, so each encodes 256 values',
        'verified_triple': VERIFIED_TRIPLE,
        'reference_model': 'Every element encoding is decoded from its own '
                           'bit fields, every product and sum is formed in a '
                           'width that holds the exact result, and each sum '
                           'is rendered into the lane word under binary32, '
                           'bfloat16 and twos complement, so the twenty five '
                           'candidate readings of the uploaded bytes close '
                           'the enumeration a lane word answers with',
        'implementation': 'src/arch/furiosa/rngd/dot.rs',
        'driver_example': 'examples/rngd-contraction-probe.rs',
        'modes_enumerated': len(modes),
        'mode_space': 3 * TYPE_FIELD_VALUES + CONVERSION_VALUES,
        'group_rows': counts,
        'contraction_verified': True,
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'modes': len(modes)}))


if __name__ == '__main__':
    main()
