#!/usr/bin/env python3
"""Pin one native vector-unit sweep as evidence.

Reads the JSON lines that `rngd-vector-units-probe` prints on the accelerator
host. The run covers every encodable operation nibble on all seventeen vector
arithmetic units, the forty-four unit and mode pairs the pinned tables name,
every fixed-point add/multiply/shift mode through its named encoder, every
predicate field triple on all five operand ports, every argument-mode nibble
under the two operations that separate all four binary operand selections, and
every accumulator indexer configuration. Each case carries the model the
example computes for itself and the rule that model applies, so this script
checks coverage, agreement and rule coverage, then writes the evidence file the
Rust integration test reads.

The run establishes six rules this script enforces. A predicate comparison
reads the whole four-bit execution identifier and the mask field leaves the
outcome alone. The floating-point cluster commits four f32 lanes and writes
zero into the four remaining destination words, while the clipping cluster
commits eight. An arg_mode nibble carrying bit 2 drives both operand ports to
zero. Every operand-port sweep runs under operand selection 01, the pair that
stages the unit immediate slot on the rhs_or_rf port. The four ports carrying
one source apply their condition to the operand that source delivers, and the
rhs_or_rf port carries the two sources its name lists and selects between
them: a condition that fails reads the staged immediate slot and commits the
register stream plus the immediate, and a condition that holds reads the
vector register file. A unit task publishes the immediate slot alone, so the
512 rhs_or_rf triples whose condition holds name an unpublished register file
and the firmware answers each of their images with a launch rejection.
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
OPERAND_SELECTIONS = BINARY_SELECTIONS + ('zero',)
FLOAT_CLUSTER_LANES = 4
WIDE_CLUSTER_LANES = 8
RIGHT_HAND_PORT = 'rhs_or_rf'
MAGNITUDE_CLIP_PAIRS = (
    ('ClipMaximum', 2), ('ClipMaximum', 4),
    ('ClipMinimum', 2), ('ClipMinimum', 4),
)
PORTS = ('reg0', 'reg1', 'reg2', 'rhs_or_rf', 'acc')
GATING_PORT = 'reg0'
RHS_SOURCE = 'scalar_reg_sram'
REGISTER_FILE_SOURCE = 'vrf'
REFUSED = 'RNGD task launch failed'
REJECTED_TRIPLES = 4 * 16 * 16 // 2
INTEGER_INPUT = (-2147483648, -1073741825, -7, -1, 0, 1, 1073741824,
                 2147483647)
PREDICATE_IMMEDIATE = 2
RUNNING_EXECUTION_ID = 0
PORT_SELECTION = '01'
WORD_SPAN = 1 << 32
WORD_SIGN = 1 << 31


def grouped(rows, name):
    return [row for row in rows if row.get('group') == name]


def operand_selection(arg_mode):
    """Selection one argument-mode nibble names.

    Bits 0 and 1 carry the operand pair, bit 2 reaches the zero pair and bit 3
    leaves the selection alone.
    """
    if arg_mode & 4:
        return 'zero'
    return ('01', '00', '10', '11')[arg_mode & 3]


def wrapped(value):
    """One i32 lane under the wrapping arithmetic the add unit commits."""
    return ((value + WORD_SIGN) % WORD_SPAN) - WORD_SIGN


def operand_pair(selection, stream, immediate):
    """Operands the named selection routes to the two unit ports.

    The left symbol names the operand reading the mainstream register stream
    and the right symbol names the operand reading the rhs_or_rf port, so
    selection 00 reads the stream on both operands and selection 01 pairs the
    stream with the immediate the port stages.
    """
    return {'00': (stream, stream), '01': (stream, immediate),
            '10': (immediate, stream), '11': (immediate, immediate),
            'zero': (0, 0)}[selection]


def predicate_holds(comparison, execution_id):
    """Outcome one comparison reaches against the running identifier.

    The comparison reads all four identifier bits, so the execution_id_mask
    field leaves the outcome alone.
    """
    return {0: False, 1: True,
            2: execution_id == RUNNING_EXECUTION_ID,
            3: execution_id != RUNNING_EXECUTION_ID}[comparison]


def predicate_lanes(selection, target, holds):
    """Lanes the fixed-point add unit commits under one predicate row.

    The selected pair reads its left operand through reg0, so a closed
    predicate on that port drives the left operand to the retained register
    stream and the three remaining gating ports keep the lane result.
    """
    if target == GATING_PORT and not holds:
        return list(INTEGER_INPUT)
    return [wrapped(sum(operand_pair(selection, lane, PREDICATE_IMMEDIATE)))
            for lane in INTEGER_INPUT]


def port_source(target, holds):
    """Source the rhs_or_rf port reads under one predicate row.

    The rhs_or_rf condition selects between the two sources the port name
    lists: a condition that fails keeps the staged immediate slot and a
    condition that holds takes the vector register file. The four remaining
    ports leave the rhs_or_rf condition closed, so the port keeps the
    immediate slot while their own conditions gate their operands.
    """
    if target == RIGHT_HAND_PORT and holds:
        return REGISTER_FILE_SOURCE
    return RHS_SOURCE


def check_rules(rows):
    """Every case names the recovered rule its model applies."""
    rules = {row.get('rule') for row in rows}
    if None in rules:
        missing = next(row for row in rows if row.get('rule') is None)
        raise ValueError(f'a case leaves its rule unnamed: {missing}')
    return sorted(rules)


def check_cluster_lanes(rows):
    """Every row commits the lane count its cluster fixes.

    The floating-point cluster writes four results and zero in the four
    remaining destination words; the logic, fixed-point and clipping clusters
    write all eight lanes.
    """
    clusters = {}
    for row in rows:
        cluster = row.get('cluster')
        if cluster is None:
            continue
        expected = (FLOAT_CLUSTER_LANES if cluster == 'Float'
                    else WIDE_CLUSTER_LANES)
        if row.get('committed_lanes') != expected:
            raise ValueError(f'the row misses its cluster lane width: {row}')
        clusters[cluster] = expected
        observed = row.get('observed')
        if cluster != 'Float' or not isinstance(observed, list):
            continue
        for word in observed[FLOAT_CLUSTER_LANES:]:
            if word not in (0, 0.0):
                raise ValueError('an uncommitted float word carries a value: '
                                 f'{row}')
    if clusters.get('Float') != FLOAT_CLUSTER_LANES:
        raise ValueError('the run reaches no floating-point cluster row')
    return dict(sorted(clusters.items()))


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
    if RIGHT_HAND_PORT not in ports:
        raise ValueError('the sweep leaves the right-hand port out')
    masks = {}
    rejected = 0
    for row in rows:
        if row['running_execution_id'] != RUNNING_EXECUTION_ID:
            raise ValueError(f'the row runs another execution: {row}')
        identifier = row['execution_id']
        holds = predicate_holds(row['comparison'], identifier)
        if holds is not row['predicate_holds']:
            raise ValueError(f'the recorded condition misses its model: {row}')
        selection = PORT_SELECTION
        if row.get('operand_selection') != selection:
            raise ValueError(f'the port runs under another operand pair: {row}')
        # The pair stages the unit immediate slot on the rhs_or_rf port, and
        # that port's own condition selects between the staged slot and the
        # vector register file.
        if row.get('stages_the_rhs_port') is not True:
            raise ValueError(f'the pair stages no rhs source: {row}')
        if row.get('rhs_source') != RHS_SOURCE:
            raise ValueError(f'the task publishes another source: {row}')
        selects = row['target'] == RIGHT_HAND_PORT
        if row.get('selects_the_port_source') is not selects:
            raise ValueError(f'the port names another selector: {row}')
        source = port_source(row['target'], holds)
        if row.get('port_source') != source:
            raise ValueError(f'the port reads another source: {row}')
        published = source == RHS_SOURCE
        if row.get('port_source_published') is not published:
            raise ValueError(f'the row names another publisher: {row}')
        gates = row['target'] == GATING_PORT
        if row.get('gates_the_operand') is not gates:
            raise ValueError(f'the port names another gate: {row}')
        if published:
            lanes = predicate_lanes(selection, row['target'], holds)
            if row.get('expected_outcome') != 'committed-lanes':
                raise ValueError(f'the row names another outcome: {row}')
            if row.get('expected') != lanes:
                raise ValueError(f'the row carries another lane model: {row}')
            if row.get('error') is not None:
                raise ValueError(f'the row misses its launch: {row}')
            if row.get('observed') != lanes:
                raise ValueError(f'the lanes miss their model: {row}')
        else:
            # The vector register file arrives through its own load command,
            # so the unit task naming it meets the firmware rejection.
            rejected += 1
            if row.get('expected_outcome') != 'launch-rejected':
                raise ValueError(f'the row names another outcome: {row}')
            if row.get('expected') is not None:
                raise ValueError(f'the row carries a lane model: {row}')
            if row.get('gate') != 'vector register file':
                raise ValueError(f'the row names another gate: {row}')
            if row.get('expected_error') != REFUSED:
                raise ValueError(f'the row names another rejection: {row}')
            if row.get('error') != REFUSED:
                raise ValueError(f'the launch answers another way: {row}')
        key = (row['target'], row['comparison'], identifier)
        masks.setdefault(key, set()).add(row['execution_id_mask'])
    for key, seen in masks.items():
        if seen != set(range(16)):
            raise ValueError(f'{key} reaches masks {sorted(seen)}')
    if rejected != REJECTED_TRIPLES:
        raise ValueError(f'{rejected} triples name the register file, '
                         f'{REJECTED_TRIPLES} required')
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
    for row in rows:
        named = operand_selection(row['arg_mode'])
        if row.get('operand_selection') != named:
            raise ValueError(f'the nibble reaches another selection: {row}')
        # The class names every selection this operation holds together, so
        # it carries the selection the nibble table names and the join
        # resolves the two classes to that one selection.
        if named not in str(row.get('selection')).split('|'):
            raise ValueError(f'the class leaves the named selection: {row}')
        covered = {code
                   for outcome in row.get('outcomes', ())
                   for code in outcome['selection'].split('|')}
        if covered != set(OPERAND_SELECTIONS):
            raise ValueError(f'the outcome classes leave a selection: {row}')
    resolved = {}
    for row in joins:
        if row['selection'] not in OPERAND_SELECTIONS:
            raise ValueError(f'the run reaches an unresolved nibble: {row}')
        resolved[row['arg_mode']] = row['selection']
    if resolved.get(0) != '01':
        raise ValueError('nibble zero leaves the selection every pinned '
                         f'fixture establishes: {resolved.get(0)}')
    for nibble, selection in resolved.items():
        if selection != operand_selection(nibble):
            raise ValueError('the nibble table names another selection: '
                             f'{nibble} reaches {selection}')
        if selection != resolved[nibble & 7]:
            raise ValueError('bit 3 of the nibble changes the selection: '
                             f'{nibble} reaches {selection}')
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
    rules = check_rules(rows)
    cluster_lanes = check_cluster_lanes(rows)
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
                               'selects the operation the committed lanes '
                               'receive',
        'cluster_lane_contract': 'The floating-point cluster runs a four-lane '
                                 'data path: a 32-byte packet reaches four '
                                 'f32 results in the low sixteen destination '
                                 'bytes and zero in the four remaining '
                                 'destination words. The logic, fixed-point '
                                 'and clipping clusters commit all eight '
                                 'lanes, so the clip cluster FP32 modes '
                                 'deliver eight f32 results',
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
                                     'commit path uniformly, leaving the '
                                     'committed lanes written together or '
                                     'holding the untouched poison fill, with '
                                     'zero in every uncommitted word',
        'predicate_contract': 'A predicate holds when its condition accepts '
                              'the running execution identifier: condition 0 '
                              'holds for none, condition 1 for every '
                              'identifier, condition 2 for the running '
                              'identifier and condition 3 for every other '
                              'identifier. The comparison reads all four '
                              'identifier bits, so the execution_id_mask '
                              'field keeps its value and leaves the outcome '
                              'alone. The reg0 port gates the operand the '
                              'selected pair reads first, the reg1, reg2 and '
                              'acc ports gate an operand the pair leaves '
                              'unread and keep the lane result, and the '
                              'rhs_or_rf condition selects the source its '
                              'port reads',
        'operand_port_contract': 'The rhs_or_rf port carries the two sources '
                                 'its name lists and its own condition '
                                 'selects between them. Every port sweep runs '
                                 'under arg_mode 0, operand selection 01, '
                                 'which pairs the mainstream register stream '
                                 'with the unit immediate slot staged on that '
                                 'port, following the recovered RhsId source '
                                 'scalar_reg_sram. A condition that fails '
                                 'keeps that staged slot, so each of the 512 '
                                 'rhs_or_rf triples reaching it commits the '
                                 'register stream plus the immediate on all '
                                 'eight lanes. A condition that holds takes '
                                 'the vector register file, which arrives '
                                 'through its own load command with the '
                                 'access window the operand validator '
                                 'accepts, so each of the 512 rhs_or_rf '
                                 'triples reaching it names state the unit '
                                 'task leaves unpublished and the firmware '
                                 'answers its image with the launch '
                                 'rejection the model names',
        'argument_contract': 'A subtraction separates the 01 and 10 operand '
                             'selections and a multiplication separates 00 '
                             'from 11, so the pair resolves each nibble. Bits '
                             '0 and 1 name the pair, with nibble zero '
                             'reaching 01, nibble one reaching 00, nibble two '
                             'reaching 10 and nibble three reaching 11. Bit 2 '
                             'drives both operand ports to zero, so the unit '
                             'writes zero lanes. Bit 3 leaves the selection '
                             'alone',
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
        'recovered_rules': rules,
        'cluster_committed_lanes': cluster_lanes,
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
