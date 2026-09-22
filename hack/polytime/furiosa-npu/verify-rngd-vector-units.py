#!/usr/bin/env python3
"""Pin one native vector-unit sweep as evidence.

Reads the JSON lines that `rngd-vector-units-probe` prints on the accelerator
host. The run covers every encodable operation nibble on all seventeen vector
arithmetic units, the forty-four unit and mode pairs the pinned tables name,
every fixed-point add/multiply/shift mode through its named encoder, every
predicate field triple on all five operand ports, every argument-mode nibble
under the two operations that separate all four binary operand selections, and
every accumulator indexer configuration. Each case carries the model the
example computes for itself, so this script checks coverage and agreement,
then writes the evidence file the Rust integration test reads.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
UNIT_MODE_PAIRS = 44
OPERATION_NIBBLE_UNIVERSE = 17 * 16
FIXED_POINT_MODES = 11
PREDICATE_CASES = 5 * 4 * 16 * 16
ARGUMENT_MODES = 16
ARGUMENT_MODE_CASES = 2 * ARGUMENT_MODES
INDEXER_CASES = 314
INDEXER_BASES = 256
BINARY_SELECTIONS = ('00', '01', '10', '11')
MAGNITUDE_CLIP_PAIRS = (
    ('ClipMaximum', 2), ('ClipMaximum', 4),
    ('ClipMinimum', 2), ('ClipMinimum', 4),
)
PORTS = ('reg0', 'reg1', 'reg2', 'rhs_or_rf', 'acc')


def grouped(rows, name):
    return [row for row in rows if row.get('group') == name]


def check_arithmetic(rows):
    pairs = {(row['unit'], row['op_mode']) for row in rows}
    if len(pairs) != UNIT_MODE_PAIRS:
        raise ValueError(f'the run covers {len(pairs)} unit and mode pairs, '
                         f'{UNIT_MODE_PAIRS} required')
    for pair in MAGNITUDE_CLIP_PAIRS:
        if pair not in pairs:
            raise ValueError(f'the run skips the magnitude clip mode {pair}')
    return sorted(f'{unit}/{mode}' for unit, mode in pairs)


def check_operation_nibbles(rows):
    if len(rows) != OPERATION_NIBBLE_UNIVERSE:
        raise ValueError(f'{len(rows)} operation nibble cases, '
                         f'{OPERATION_NIBBLE_UNIVERSE} required')
    pairs = {(row['unit'], row['op_mode']) for row in rows}
    if len(pairs) != OPERATION_NIBBLE_UNIVERSE:
        raise ValueError('the operation nibble sweep repeats a pair')
    nibbles = {row['op_mode'] for row in rows}
    if nibbles != set(range(16)):
        raise ValueError(f'the sweep covers nibbles {sorted(nibbles)}')
    named = sum(1 for row in rows if row['named'])
    if named != UNIT_MODE_PAIRS:
        raise ValueError(f'{named} nibbles carry an exact lane model, '
                         f'{UNIT_MODE_PAIRS} required')
    return sorted({row['unit'] for row in rows})


def check_fixed_point(rows):
    if len(rows) != FIXED_POINT_MODES:
        raise ValueError(f'{len(rows)} fixed-point mode cases, '
                         f'{FIXED_POINT_MODES} required')
    for row in rows:
        if row['mode_word'] & 0xf != row['op_mode']:
            raise ValueError(f'mode nibble disagrees with the encoder: {row}')
    return sorted(row['encoder'] for row in rows)


def check_predicates(rows):
    if len(rows) != PREDICATE_CASES:
        raise ValueError(f'{len(rows)} predicate cases, '
                         f'{PREDICATE_CASES} required')
    seen = {(row['target'], row['comparison'], row['execution_id'],
             row['execution_id_mask']) for row in rows}
    if len(seen) != PREDICATE_CASES:
        raise ValueError('the predicate sweep repeats a field triple')
    ports = {row['target'] for row in rows}
    if ports != set(PORTS):
        raise ValueError(f'the predicate sweep covers {sorted(ports)}')
    for row in rows:
        running = row['running_execution_id']
        identifier = row['execution_id'] & row['execution_id_mask']
        masked = running & row['execution_id_mask']
        holds = {0: False, 1: True, 2: identifier == masked,
                 3: identifier != masked}[row['comparison']]
        if holds is not row['predicate_holds']:
            raise ValueError(f'the recorded condition misses its model: {row}')
    return sorted(ports)


def check_arguments(rows, joins):
    if len(rows) != ARGUMENT_MODE_CASES:
        raise ValueError(f'{len(rows)} argument-mode cases, '
                         f'{ARGUMENT_MODE_CASES} required')
    operations = {row['operation'] for row in rows}
    if len(operations) != 2:
        raise ValueError(f'the sweep runs {sorted(operations)}, '
                         'a subtraction and a multiplication required')
    for operation in operations:
        modes = {row['arg_mode'] for row in rows
                 if row['operation'] == operation}
        if modes != set(range(ARGUMENT_MODES)):
            raise ValueError(f'{operation} covers {sorted(modes)}')
    if len(joins) != ARGUMENT_MODES:
        raise ValueError(f'{len(joins)} joined nibbles, '
                         f'{ARGUMENT_MODES} required')
    resolved = {}
    for row in joins:
        if row['selection'] not in BINARY_SELECTIONS:
            raise ValueError(f'the run reaches an unresolved nibble: {row}')
        resolved[row['arg_mode']] = row['selection']
    if resolved.get(0) != '01':
        raise ValueError('nibble zero leaves the selection every pinned '
                         f'fixture establishes: {resolved.get(0)}')
    for nibble, selection in resolved.items():
        if selection != resolved[nibble & 3]:
            raise ValueError('the high two bits of the nibble change the '
                             f'selection: {nibble} reaches {selection}')
    return {str(nibble): selection
            for nibble, selection in sorted(resolved.items())}


def check_indexers(rows):
    if len(rows) != INDEXER_CASES:
        raise ValueError(f'{len(rows)} indexer cases, '
                         f'{INDEXER_CASES} required')
    bases = {row['acc_indexer_base'] for row in rows}
    if len(bases) != INDEXER_BASES:
        raise ValueError(f'the sweep reaches {len(bases)} indexer bases')
    proceed = {row['acc_indexer_proceed'] for row in rows}
    if proceed != {0, 1}:
        raise ValueError(f'the sweep reaches proceed rules {sorted(proceed)}')
    return sorted({row['field'] for row in rows})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-vector-units.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    missed = [row for row in rows if row.get('matches_model') is not True]
    if missed:
        raise ValueError(f'{len(missed)} cases miss their model, '
                         f'first: {missed[0]}')
    units = check_arithmetic(grouped(rows, 'arithmetic'))
    nibble_units = check_operation_nibbles(grouped(rows, 'op-mode-universe'))
    encoders = check_fixed_point(grouped(rows, 'fixed-point-mode'))
    ports = check_predicates(grouped(rows, 'predicate'))
    selections = check_arguments(grouped(rows, 'argument-mode'),
                                 grouped(rows, 'argument-mode-join'))
    fields = check_indexers(grouped(rows, 'indexer'))
    evidence = {
        'scope': 'Native vector arithmetic, predicate and indexer mode space: '
                 'every encodable operation nibble on all seventeen units, '
                 'every named unit and operation mode, every fixed-point '
                 'add/multiply/shift mode, every predicate field triple on '
                 'five operand ports, every argument-mode nibble under two '
                 'separating operations and every accumulator indexer '
                 'configuration in one session run',
        'arithmetic_contract': 'Each cluster route word selects one unit for '
                               'the cluster port, and the unit mode nibble '
                               'selects the operation the eight i32 or eight '
                               'f32 lanes receive',
        'magnitude_clip_contract': 'Clip integer mode 2 and clip FP32 mode 4 '
                                   'reach the magnitude maximum and magnitude '
                                   'minimum the pinned native receipts in '
                                   'rngd-vector-units-native.json establish: '
                                   'a lane keeps its value while its '
                                   'magnitude satisfies the comparison, a '
                                   'zero lane stays zero, and any other lane '
                                   'takes the operand magnitude under its own '
                                   'sign',
        'fixed_point_contract': 'Add modes 1 through 4, multiply modes 1 and '
                                '2 and shift modes 1 through 3 reach the '
                                'named encoders and the same lane results',
        'operation_nibble_contract': 'Every one of the sixteen four-bit '
                                     'operation values encodes on every unit; '
                                     'a named pair reaches its exact lane '
                                     'model and any other nibble drives the '
                                     'commit path uniformly, leaving eight '
                                     'written lanes or the untouched poison '
                                     'fill',
        'predicate_contract': 'A predicate holds when its condition accepts '
                              'the masked running execution identifier, the '
                              'reg0 port gates the immediate operand, and the '
                              'four remaining ports keep the lane result',
        'argument_contract': 'A subtraction separates the 01 and 10 operand '
                             'selections and a multiplication separates 00 '
                             'from 11, so the pair resolves each nibble to '
                             'one binary selection; nibble zero reaches 01 '
                             'and the high two bits of the nibble leave the '
                             'selection alone',
        'indexer_contract': 'Every reduce-mode field, including both '
                            'accumulator indexer proceed rules and all 256 '
                            'indexer bases, keeps the arithmetic lane result '
                            'while the reduce channel stays unselected',
        'vector_units_verified': not missed,
        'unit_mode_pairs': units,
        'operation_nibble_units': nibble_units,
        'fixed_point_encoders': encoders,
        'predicate_ports': ports,
        'argument_mode_selections': selections,
        'indexer_fields': fields,
        'implementation': 'src/arch/furiosa/rngd/vector.rs',
        'task_builder': 'src/arch/furiosa/rngd/arithmetic.rs:unit_task',
        'driver_example': 'examples/rngd-vector-units-probe.rs',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows)}))


if __name__ == '__main__':
    main()
