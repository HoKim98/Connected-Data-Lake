#!/usr/bin/env python3
"""Pin one native fetch-conversion and table-lookup run as evidence.

Reads the JSON lines that `rngd-fetch-modes-probe` prints on the accelerator
host. The run covers all 16 `type_conversion` codes the four-bit field holds,
the four `fetch_mode` values with the whole zero-point field range, every
value of every `mode_indirect_table` field, and every table geometry the
`LoadTable` argument registers carry. Each required case must appear, every
table case must carry the response the pinned opcode sweep models, and the
`fetch_modes_verified` flag holds only while every case matches the model the
probe computes for it.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'

CONVERSIONS = [
    'None', 'Int4ToInt5', 'Int4ToInt32', 'Int8ToInt9', 'Int8ToInt32',
    'Int16ToInt32', 'Float8e4m3ToFloat32', 'Float8e5m2ToFloat32',
    'Bfloat16ToFloat32', 'Float16ToFloat32', 'Float32ToBfloat16',
    'Int4ToInt9', 'Int16ToInt9', 'Float8e4m3ToBfloat16',
    'Float8e5m2ToBfloat16',
]
MODE_CODES = (0, 1, 2, 3)
CONVERSION_CODES = 16
UNNAMED_CONVERSION_CODE = 15
TABLE_RESPONSE = 'Pending'
LOOKUP_FIELDS = {
    'fetch_mode': 4,
    'num_zero_points': 4,
    'zero_point0': 5,
    'zero_point1': 5,
    'entry_size': 8,
    'tables': 16,
    'table_base': 6,
    'access_dimension': 8,
    'table_base_mode': 2,
    'pointer_size': 4,
    'zero_point_tail_mode': 2,
}
TABLE_FIELDS = {
    'table_lookup_width': 16,
    'table_banks': 14,
    'fetch_base': 4,
    'fetch_limit': 4,
    'commit_base': 4,
    'topology': 10,
    'slice_dim': 9,
    'dim0_size': 9,
    'dim1_size': 9,
    'words_per_packet': 10,
    'all': 2,
}
GROUP_SIZES = {
    'conversion': 16,
    'fetch-mode': 13,
    'lookup-geometry': 64,
    'table-lookup': 91,
}


def group(rows, name):
    return [row for row in rows if row.get('group') == name]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-fetch-modes.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]

    conversions = group(rows, 'conversion')
    codes = [row['conversion_code'] for row in conversions]
    require(codes == list(range(CONVERSION_CODES)),
            f'the run covers conversion codes {codes}, and the four-bit '
            f'field holds {CONVERSION_CODES}')
    for row in conversions:
        code = row['conversion_code']
        if code == UNNAMED_CONVERSION_CODE:
            require(row['conversion'] == 'Unnamed',
                    f'{row["case"]} carries the code the formatter leaves '
                    'unnamed')
        else:
            require(row['conversion'] == CONVERSIONS[code],
                    f'{row["case"]} carries a code outside its name')

    modes = group(rows, 'fetch-mode')
    present = sorted({row['mode_code'] for row in modes})
    require(list(present) == list(MODE_CODES),
            f'the run covers fetch modes {present}, and the field holds 0..3')
    points = sorted({(row['num_zero_points'], row['zero_point_tail_mode'])
                     for row in modes if row['mode_code'] == 3})
    require(len(points) == 8,
            f'the zero-point space holds eight settings, and the run has {points}')
    edges = sorted({tuple(row['zero_points']) for row in modes
                    if row['mode_code'] == 3})
    require((0, 0) in edges and (255, 255) in edges,
            f'the zero-point bytes reach both range ends, and the run has {edges}')

    lookups = group(rows, 'lookup-geometry')
    for field, count in LOOKUP_FIELDS.items():
        values = {row['value'] for row in lookups if row['field'] == field}
        require(len(values) == count,
                f'lookup field {field} reaches {count} values, '
                f'and the run has {sorted(values)}')

    tables = group(rows, 'table-lookup')
    for field, count in TABLE_FIELDS.items():
        values = {row['value'] for row in tables if row['field'] == field}
        require(len(values) == count,
                f'table field {field} reaches {count} values, '
                f'and the run has {sorted(values)}')
    require(all(row['command_word'] == '0x16084000' for row in tables),
            'every table case publishes LoadTable with registers 1 and 2')
    require(all(row['expected_response'] == TABLE_RESPONSE for row in tables),
            'every table case models the response the pinned opcode sweep '
            'establishes for LoadTable')
    require(all(row.get('response') == TABLE_RESPONSE for row in tables),
            'every table case answers the modeled response')

    for name, size in GROUP_SIZES.items():
        found = len(group(rows, name))
        require(found == size,
                f'group {name} enumerates {size} modes, and the run has {found}')

    missed = [row['case'] for row in rows if row.get('matches_model') is not True]
    verified = not missed and len(rows) == len(conversions) + len(modes) + \
        len(lookups) + len(tables)
    evidence = {
        'scope': 'Every RNGD fetch conversion code, every fetch mode word '
                 'and every LoadTable table geometry, probed in one hardware '
                 'session',
        'modes_enumerated': sum(GROUP_SIZES.values()),
        'conversion_contract': 'The four-bit type_conversion field holds 16 '
                               'codes; each of the 15 named codes selects a '
                               'source type and a target type, so one '
                               'eight-element packet of the source type '
                               'commits as eight containers of the target '
                               'type, and the unnamed code keeps the pinned '
                               '32-byte copy geometry',
        'mode_contract': 'fetch_mode 0 drives the linear tensor loop, and '
                         'zero-point fields with no zero-point dimension keep '
                         'the fetched stream',
        'lookup_contract': 'The mode_indirect_table word carries the fetch '
                           'mode, the zero-point count, both zero-point '
                           'bytes, the tail flag and the lookup geometry in '
                           'entry_size, tables, table base, access dimension, '
                           'base mode and pointer size, and the fetch mode '
                           'SFR returns the whole word',
        'table_contract': 'LoadTable reads argument registers 1 and 2, which '
                          'carry fetch base, fetch limit, lookup width, bank '
                          'count, commit base, topology, slice and dimension '
                          'logarithms and the packet word count',
        'table_response_contract': 'rngd-opcode-universe.json records opcode '
                                   '11 holding the queue for every probed '
                                   'word whose argument register index '
                                   'exceeds zero, so every geometry here '
                                   'models a held response',
        'fetch_modes_verified': verified,
        'cases_missing_their_model': missed,
        'conversion_cases': len(conversions),
        'mode_cases': len(modes),
        'lookup_geometry_cases': len(lookups),
        'table_lookup_cases': len(tables),
        'implementation': 'src/arch/furiosa/rngd/fetch.rs',
        'driver_example': 'examples/rngd-fetch-modes-probe.rs',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'verified': verified, 'missed': missed}))
    if not verified:
        sys.exit(1)


if __name__ == '__main__':
    main()
