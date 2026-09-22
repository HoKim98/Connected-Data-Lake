#!/usr/bin/env python3
"""Pin one native fetch-conversion and table-lookup run as evidence.

Reads the JSON lines that `rngd-fetch-modes-probe` prints on the accelerator
host. The run covers all 16 `type_conversion` codes the four-bit field holds,
the four `fetch_mode` values with the whole zero-point field range, every
value of every `mode_indirect_table` field, and every table geometry the
`LoadTable` argument registers carry. Each required case must appear, each
case must name the recovered rule its model applies, every table case must
carry the response a quiesced controller answers, and the `fetch_modes_verified`
flag holds only while every case matches the model the probe computes for it.

Two rules decide the outcome each case models. The fetch conversion stage
holds one step against the 32-bit main data-path lane, so a code whose source
encoding or committed container occupies the whole lane commits its window
and a code that keeps a narrow encoding on both sides answers with a launch
rejection. The RNGD fetch sequencer drives `TensorLoop`, `IndirectLoop` and
`TableLookUp`, and `TensorLoopWithZeropoints` ships on renegade-s, so the
image that selects it answers with that same rejection.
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
TABLE_RESPONSE = 'Retired'
COMMIT_ACCESS_BYTES = 32
FETCH_ACCESS_BYTES = 32
RULE_COMMIT_ACCESS = 'commit-access-holds-thirty-two-bytes'
RULE_PINNED_COPY = 'conversion-none-keeps-the-pinned-copy'
RULE_UNNAMED_CODE = 'unnamed-conversion-code-rejects-the-task'
RULE_ONE_STEP = 'conversion-holds-one-step-against-the-main-lane'
# Rejection the RNGD launch answers with when the fetch unit refuses the
# task image. A row whose model holds that outcome names this text, and the
# hardware answers the same text.
REFUSED = 'RNGD task launch failed'
RULE_LINEAR_LOOP = 'tensor-loop-keeps-the-linear-window'
RULE_INDIRECT_LOOP = 'indirect-loop-leaves-the-linear-window'
RULE_TABLE_LOOKUP = 'table-lookup-follows-a-published-table'
RULE_ZERO_POINTS = 'zero-point-mode-belongs-to-renegade-s'
RULE_MODE_READBACK = 'mode-sfr-latches-bits-zero-through-fifty-eight-and-sixty'
RULE_TABLE_RETIRES = 'load-table-retires-from-a-quiesced-controller'
MODE_SFR_READBACK_MASK = 0x17ffffffffffffff
# Elements one 32-byte commit access holds, by committed container width.
PACKET_ELEMENTS = {8: 32, 16: 16, 32: 8}
# Width in bits of the main data-path lane the conversion stage converts
# against, and the source/committed widths each named code carries.
MAIN_LANE_BITS = 32
CONVERSION_WIDTHS = [
    (32, 32), (4, 8), (4, 32), (8, 16), (8, 32), (16, 32), (8, 32),
    (8, 32), (16, 32), (16, 32), (32, 16), (4, 16), (16, 16), (8, 16),
    (8, 16),
]
# The named codes whose source encoding and committed container both stay
# narrower than the main lane, so the conversion stage needs a second step.
TWO_STEP_CODES = [code for code, widths in enumerate(CONVERSION_WIDTHS)
                  if MAIN_LANE_BITS not in widths]
# Fetch modes the RNGD sequencer drives; mode 3 ships on renegade-s.
RETIRING_MODES = (0, 1, 2)
RECOVERED_RULES = [
    'The commit unit holds one 32-byte commit access for every conversion, '
    'so a conversion whose container is narrower than 32 bits fills the '
    'access with more elements: 8 elements for a 32-bit container, 16 for a '
    'halfword and 32 for a byte.',
    'The fetch access carries the source packet, a packet above the '
    '32-byte fetch network width arrives as several accesses, and the '
    'staging descriptor carries one 32-byte iteration per access into '
    'SRAM.',
    'The four-bit type_conversion field names 15 conversions, and the fetch '
    'unit rejects the sixteenth code.',
    'The fetch mode TensorLoopWithZeropoints reads its zero points through '
    'one named zero-point dimension in last_dim_info and a matching '
    'zero_point_fetch_limit.',
    'The fetch mode TableLookUp reads through a table a preceding LoadTable '
    'publishes, and the mode word names that table in tables, entry_size and '
    'the table base.',
    'The fetch mode SFR latches bits 0 through 58 together with bit 60, and '
    'returns zero at table_base_mode, at the high bit of '
    'indirect_table_pointer_size and at zero_point_tail_mode.',
    'LoadTable with registers 1 and 2 retires from a freshly booted '
    'controller for every geometry the argument registers carry.',
    'The fetch conversion stage holds one step against the 32-bit main '
    'data-path lane, so the fetch unit retires the nine named codes whose '
    'source encoding or committed container occupies the whole lane, and '
    'rejects the six that keep a narrow encoding on both sides: Int4ToInt5, '
    'Int8ToInt9, Int4ToInt9, Int16ToInt9, Float8e4m3ToBfloat16 and '
    'Float8e5m2ToBfloat16.',
    'The RNGD fetch sequencer drives TensorLoop, IndirectLoop and '
    'TableLookUp; TensorLoopWithZeropoints ships on renegade-s, so an RNGD '
    'task image that selects it answers with a launch rejection, and the '
    'fetch mode SFR latches every bit of the mode word.',
]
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
            require(row['rule'] == RULE_UNNAMED_CODE,
                    f'{row["case"]} names the rule the unnamed code applies')
            require(row['expected_outcome'] == 'launch-rejected',
                    f'{row["case"]} models the rejection the fetch unit '
                    'answers with')
            require(row.get('expected_error') == REFUSED,
                    f'{row["case"]} names the rejection it models')
            require(row.get('error') == REFUSED,
                    f'{row["case"]} returns the rejection it models')
            continue
        require(row['conversion'] == CONVERSIONS[code],
                f'{row["case"]} carries a code outside its name')
        source_bits, committed_bits = CONVERSION_WIDTHS[code]
        require((row['source_bits'], row['committed_bits']) ==
                (source_bits, committed_bits),
                f'{row["case"]} carries the widths its name states')
        one_step = MAIN_LANE_BITS in (source_bits, committed_bits)
        require(one_step == (code not in TWO_STEP_CODES),
                f'{row["case"]} states the steps its conversion holds')
        require(row.get('conversion_steps') == (1 if one_step else 2),
                f'{row["case"]} counts the steps the conversion stage holds')
        if code == 0:
            rule = RULE_PINNED_COPY
        elif one_step:
            rule = RULE_COMMIT_ACCESS
        else:
            rule = RULE_ONE_STEP
        require(row['rule'] == rule,
                f'{row["case"]} names the rule its model applies')
        elements = PACKET_ELEMENTS[row['committed_bits']]
        require(row['packet_elements'] == elements,
                f'{row["case"]} carries the {elements} elements one '
                'commit access holds')
        if one_step:
            require(row['expected_outcome'] == 'committed-window',
                    f'{row["case"]} models one commit access')
            require(len(row['expected']) == COMMIT_ACCESS_BYTES * 2,
                    f'{row["case"]} models one 32-byte commit access')
            require(row.get('expected_error') is None,
                    f'{row["case"]} models a commit window and no rejection')
            require(row.get('error') is None,
                    f'{row["case"]} commits the window it models')
            require(row.get('observed') == row['expected'],
                    f'{row["case"]} returns the bytes its model computes')
        else:
            require(row['expected_outcome'] == 'launch-rejected',
                    f'{row["case"]} models the rejection a second '
                    'conversion step answers with')
            require(row.get('expected') is None,
                    f'{row["case"]} models no commit window')
            require(row.get('expected_error') == REFUSED,
                    f'{row["case"]} names the rejection it models')
            require(row.get('error') == REFUSED,
                    f'{row["case"]} returns the rejection it models')
            require(row.get('observed') is None,
                    f'{row["case"]} publishes no commit window')
        require(row['source_bits'] * elements % 8 == 0,
                f'{row["case"]} carries a whole number of source bytes')
        require(elements * row['committed_bits'] == COMMIT_ACCESS_BYTES * 8,
                f'{row["case"]} fills one commit access')
        require(row['commit_access_bytes'] == COMMIT_ACCESS_BYTES,
                f'{row["case"]} keeps the pinned commit access')
        packet = row['source_packet_bytes']
        require(packet * 8 == row['source_bits'] * elements,
                f'{row["case"]} carries its packet at the source width')
        require(0 < row['fetch_access_bytes'] <= FETCH_ACCESS_BYTES,
                f'{row["case"]} reads inside the fetch network width')
        require(row['fetch_access_bytes'] * row['fetch_accesses'] == packet,
                f'{row["case"]} reads its packet in whole accesses')
        require(len(row['input']) >= packet * 2,
                f'{row["case"]} uploads the packet the fetch unit reads')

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
    mode_rules = {0: RULE_LINEAR_LOOP, 1: RULE_INDIRECT_LOOP,
                  2: RULE_TABLE_LOOKUP, 3: RULE_ZERO_POINTS}
    for row in modes:
        require(row['rule'] == mode_rules[row['mode_code']],
                f'{row["case"]} names the rule its model applies')
        retires = row['mode_code'] in RETIRING_MODES
        require(row.get('expected_outcome') ==
                ('fetched-window' if retires else 'launch-rejected'),
                f'{row["case"]} models the outcome its sequencer answers')
        if row['mode_code'] == 3:
            require(row['zero_point_fetch_limit'] ==
                    max(1, row['num_zero_points']),
                    f'{row["case"]} reads one word per named zero point')
            require(row.get('expected_error') == REFUSED,
                    f'{row["case"]} names the rejection it models')
            require(row.get('error') == REFUSED,
                    f'{row["case"]} returns the rejection it models')
            require(row.get('observed') is None,
                    f'{row["case"]} publishes no fetched window')
            require(row.get('expected_linear_copy') is False,
                    f'{row["case"]} models a destination the fetch leaves '
                    'clear')
        else:
            require(isinstance(row.get('observed'), str),
                    f'{row["case"]} publishes the window it fetches')
            require(row.get('expected_error') is None,
                    f'{row["case"]} models a fetch and no rejection')
            require(row.get('error') is None,
                    f'{row["case"]} fetches the window it models')
            require((row['observed'] == row['identity_window']) ==
                    row['expected_linear_copy'],
                    f'{row["case"]} copies exactly when its model says so')
        if row['mode_code'] == 2:
            require(row['tables'] >= 1 and row['table_base'] > 0,
                    f'{row["case"]} names the table it reads through')
            require(row.get('table_precondition') == TABLE_RESPONSE,
                    f'{row["case"]} follows a LoadTable the controller '
                    'retires')

    lookups = group(rows, 'lookup-geometry')
    for field, count in LOOKUP_FIELDS.items():
        values = {row['value'] for row in lookups if row['field'] == field}
        require(len(values) == count,
                f'lookup field {field} reaches {count} values, '
                f'and the run has {sorted(values)}')
    for row in lookups:
        require(row['rule'] == RULE_MODE_READBACK,
                f'{row["case"]} names the rule its model applies')
        written = int(row['written_word'], 16)
        require(int(row['encoded_word'], 16) == written,
                f'{row["case"]} encodes into the modeled bit positions')
        require(int(row['expected_word'], 16) ==
                written & MODE_SFR_READBACK_MASK,
                f'{row["case"]} models the bits the fetch mode SFR latches')

    tables = group(rows, 'table-lookup')
    for field, count in TABLE_FIELDS.items():
        values = {row['value'] for row in tables if row['field'] == field}
        require(len(values) == count,
                f'table field {field} reaches {count} values, '
                f'and the run has {sorted(values)}')
    require(all(row['command_word'] == '0x16084000' for row in tables),
            'every table case publishes LoadTable with registers 1 and 2')
    require(all(row['rule'] == RULE_TABLE_RETIRES for row in tables),
            'every table case names the rule its model applies')
    require(all(row['expected_response'] == TABLE_RESPONSE for row in tables),
            'every table case models the response a quiesced controller '
            'answers for LoadTable')
    require(all(row.get('response') == TABLE_RESPONSE for row in tables),
            'every table case answers the modeled response')
    require(all(row['observed_registers'] == row['expected_registers']
                for row in tables),
            'every table case returns its own argument words')
    require(all(isinstance(row.get('rule'), str) for row in rows),
            'every case names the recovered rule its model applies')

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
                               'source type and a target type, the commit '
                               'unit holds one 32-byte commit access, so one '
                               'packet carries the element count that access '
                               'holds; the conversion stage holds one step '
                               'against the 32-bit main data-path lane, so '
                               'the nine codes with the lane on one side '
                               'commit their window and the six codes that '
                               'keep a narrow encoding on both sides join '
                               'the sixteenth code in the rejection the '
                               'fetch unit answers with',
        'mode_contract': 'fetch_mode 0 drives the linear tensor loop, '
                         'fetch_mode 1 leaves it, fetch_mode 2 reads through '
                         'a table a preceding LoadTable publishes, and '
                         'fetch_mode 3 carries its zero points and a '
                         'matching zero_point_fetch_limit into a sequencer '
                         'that ships on renegade-s, so the RNGD tensor unit '
                         'answers its image with a launch rejection',
        'lookup_contract': 'The mode_indirect_table word carries the fetch '
                           'mode, the zero-point count, both zero-point '
                           'bytes, the tail flag and the lookup geometry in '
                           'entry_size, tables, table base, access dimension, '
                           'base mode and pointer size, and the fetch mode '
                           'SFR returns the bits it latches',
        'table_contract': 'LoadTable reads argument registers 1 and 2, which '
                          'carry fetch base, fetch limit, lookup width, bank '
                          'count, commit base, topology, slice and dimension '
                          'logarithms and the packet word count',
        'table_response_contract': 'LoadTable with registers 1 and 2 retires '
                                   'from a freshly booted controller, so '
                                   'every geometry here reaches a quiesced '
                                   'table engine and models a retired '
                                   'response',
        'readback_contract': 'The fetch mode SFR latches bits 0 through 58 '
                             'together with bit 60 and returns zero at '
                             'table_base_mode, at the high bit of '
                             'indirect_table_pointer_size and at '
                             'zero_point_tail_mode',
        'recovered_rules': RECOVERED_RULES,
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
