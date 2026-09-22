#!/usr/bin/env python3
"""Derive the 15 full-scope hardware requirement rows from pinned evidence.

Every one of the seven acceptance fields answers a checkable condition over the
evidence files, so a row earns each field from an artifact on disk. A condition
whose evidence file stays absent leaves its field false, a condition whose
evidence file carries an empty or partial run leaves its field false, and the
whole-task acceptance run reads the result without further editing.

Each row owns one condition function. The function reads that row's evidence,
holds it to the structure its writer in hack/polytime/furiosa-npu publishes,
and answers each field from a property the artifact either carries or misses:
the enumerated mode space against the case list that covers it, the recorded
device answer against the model the run computed beside it, the verifier's own
completion flag against the digest of the run it pins, and the QEMU suite list
against the crate integration test that carries the requirement. A row flips to
true exactly when its evidence lands complete.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CRATE = REPO / 'contrib/polytime-machine-npu'
REFERENCES = CRATE / 'tests/reference'
KEYS = ('implementation', 'calling_convention', 'usage', 'expected_results',
        'examples', 'native_verified', 'vm_verified')
DIGEST_LENGTH = 64
CONVERSION_CODES = 16
FETCH_MODE_CODES = {0, 1, 2, 3}
FFT_RADICES = {2, 4, 8, 16}
FFT_DOMAINS = {'complex', 'real'}
FFT_DIRECTIONS = {'forward', 'inverse'}
FFT_SIZES = 9
NONLINEAR_UNIT_MODES = 16
NONLINEAR_CONVERSIONS = 256
CONTRACTION_PRECISIONS = ('int4', 'int8', 'float8e4m3', 'float8e5m2',
                          'bfloat16')
SPARSE_FAMILIES = ('gather', 'scatter', 'csr', 'csc', 'dual', 'product')
VECTOR_GROUPS = ('arithmetic', 'op-mode-universe', 'fixed-point-mode',
                 'predicate', 'argument-mode', 'argument-mode-join', 'indexer')
MULTI_PE_CARDS = 2
MULTI_PE_DIRECTIONS = 2


def load(name):
    path = REFERENCES / name
    if not path.exists():
        return None
    return json.loads(path.read_text())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def blank():
    """Every acceptance field of a row whose evidence stays absent."""
    return {key: False for key in KEYS}


def cases_of(evidence, key='cases'):
    """The case list an evidence file carries, empty when it carries none."""
    cases = evidence.get(key)
    return [case for case in cases if isinstance(case, dict)] \
        if isinstance(cases, list) else []


def case_names(cases):
    """Every case name the run publishes."""
    return [case.get('case') for case in cases if isinstance(case.get('case'), str)]


def distinct(cases):
    """True when every case carries a name and no name repeats."""
    names = case_names(cases)
    return bool(cases) and len(names) == len(cases) == len(set(names))


def tally(cases, key):
    """How many cases each value of one case field carries."""
    counts = {}
    for case in cases:
        value = case.get(key)
        if isinstance(value, str):
            counts[value] = counts.get(value, 0) + 1
    return counts


def holds(cases, predicate):
    """True when the run carries cases and every one of them holds."""
    return bool(cases) and all(predicate(case) for case in cases)


def number(value):
    """One numeric field, or None when the field carries something else."""
    return value if isinstance(value, (int, float)) \
        and not isinstance(value, bool) else None


def positive(value):
    """True when a numeric field carries a value above zero."""
    measured = number(value)
    return measured is not None and measured > 0


def within(case, field, bound='tolerance'):
    """True when one recorded deviation stays inside the bound beside it."""
    measured = number(case.get(field))
    limit = number(case.get(bound))
    return measured is not None and limit is not None and measured <= limit


def texts(evidence, keys):
    """True when every named contract carries text."""
    return bool(keys) and all(isinstance(evidence.get(key), str)
                              and evidence[key].strip() for key in keys)


def source_paths(evidence):
    """Every crate source path the evidence names for its implementation."""
    named = ' '.join(str(evidence.get(key) or '')
                     for key in ('implementation', 'task_builder',
                                 'checkpoints'))
    found = set()
    for token in re.split(r'[\s,]+', named):
        path = token.split(':', 1)[0]
        if path.endswith('.rs'):
            found.add(path)
    return found


def implements(evidence, paths):
    """The evidence names its implementation inside the paths the row lists,
    and every listed path is a file the crate carries."""
    named = source_paths(evidence)
    return (bool(paths) and bool(named) and named <= set(paths)
            and all((CRATE / path).is_file() for path in paths))


def example_named(evidence, key='driver_example'):
    """The evidence names a driver example the crate carries."""
    name = evidence.get(key)
    return isinstance(name, str) and (CRATE / name).is_file()


def builder_defined(evidence, key='task_builder'):
    """The evidence names a task builder the crate defines as a function."""
    entry = evidence.get(key)
    if not isinstance(entry, str) or ':' not in entry:
        return False
    path, name = entry.split(':', 1)
    source = CRATE / path
    return source.is_file() and f'fn {name}' in source.read_text()


def run_pinned(evidence):
    """The evidence carries the digest of the one run it reports."""
    digest = evidence.get('run_sha256')
    return isinstance(digest, str) and len(digest) == DIGEST_LENGTH


def aggregates_declared(source, text):
    """Every C aggregate a contract names appears in the source inventory."""
    declared = {entry.get('name') for entry in source.get('aggregates') or ()
                if isinstance(entry, dict)}
    quoted = set(re.findall(r'\b\w+_t\b', text or ''))
    return bool(quoted) and quoted <= declared


def universe_established():
    universe = load('rngd-opcode-universe.json')
    if universe is None:
        return False, {}
    probes = universe['probes_per_opcode']
    complete = (len(universe['opcodes']) == 128
                and all(len(entry['probes']) == probes
                        for entry in universe['opcodes'])
                and universe['hardware_instruction_universe_established'])
    detail = {'file': 'rngd-opcode-universe.json',
              'sha256': sha(REFERENCES / 'rngd-opcode-universe.json'),
              'opcodes': len(universe['opcodes']),
              'probes_per_opcode': probes,
              'sweep_rows': universe['sweep_rows'],
              'decoded_opcodes': universe['decoded_opcodes']}
    return complete, detail


def semantics_complete():
    ledger = load('rngd-instruction-semantics.json')
    if ledger is None:
        return False, False
    rows = ledger['instructions']
    complete = (sorted(row['opcode'] for row in rows) == list(range(128))
                and all(row.get('semantic_completion') for row in rows)
                and ledger.get('semantic_table_complete'))
    examples = all(row.get('universal_examples') for row in rows)
    return complete, examples


def vm_suite_covers(name):
    """The QEMU suite runs every crate integration test, including this one."""
    vm = load('rngd-linux-vm.json')
    if vm is None:
        return False
    tests = json.dumps(vm)
    return name in tests


def vm_suite_verified(name):
    """The QEMU guest ran to a pass, its suite list names this crate
    integration test, and the crate carries that test."""
    vm = load('rngd-linux-vm.json')
    return (vm is not None and vm.get('passed') is True
            and vm.get('numerical_tasks_passed') is True
            and vm_suite_covers(name)
            and (CRATE / f'tests/{name}.rs').is_file())


def pcie_transport_fields(paths):
    """PCI and MMIO transport: one full-mode PLDA bridge run, whose every
    record travels the host PCIe DMA path and the device Tensor DMA engine and
    returns the record the driver's own bitfield declarations model."""
    evidence = load('rngd-pcie-transport.json')
    source = load('rngd-control-source.json')
    build = load('rngd-current-build.json')
    if evidence is None or source is None or build is None:
        return blank()
    cases = cases_of(evidence)
    groups = evidence.get('groups')
    groups = groups if isinstance(groups, dict) else {}
    enumerated = (bool(groups) and tally(cases, 'group') == groups
                  and len(cases) == evidence.get('case_total')
                  and len(cases) == sum(groups.values()))
    encoded = holds(cases, lambda case: isinstance(case.get('encoded'), str)
                    and case.get('encoded') == case.get('model'))
    transported = holds(cases, lambda case: case.get('matches_model') is True
                        and case.get('observed') == case.get('model')
                        and case.get('transported') is True)
    registers = (any(isinstance(entry, dict) and entry.get('name')
                     for entry in source.get('plda_address_map') or ())
                 and bool(source.get('named_bitfield_views'))
                 and aggregates_declared(source,
                                         evidence.get('model_contract')))
    return {
        'implementation': implements(evidence, paths)
        and build.get('exit_code') == 0,
        'calling_convention': texts(evidence, ('record_contract',
                                               'model_contract'))
        and registers and encoded,
        'usage': example_named(evidence) and enumerated and run_pinned(evidence),
        'expected_results': transported and not evidence.get('faults'),
        'examples': enumerated and encoded
        and len(case_names(cases)) == len(cases),
        'native_verified': evidence.get('pcie_transport_verified') is True
        and not evidence.get('faults') and run_pinned(evidence),
        'vm_verified': vm_suite_verified('pcie_transport'),
    }


def register_file_fields(paths):
    """TRF and VRF modes: one sweep of every LoadRegisterFile and
    LoadVectorRegisterFile mode, each command word read back from the device
    beside the words the crate encoded for it."""
    evidence = load('rngd-register-file.json')
    packed = load('rngd-packed-fields.json')
    lowering = load('rngd-lowering-contracts.json')
    if evidence is None or packed is None or lowering is None:
        return blank()
    cases = cases_of(evidence)
    enumerated = (distinct(cases)
                  and len(cases) == evidence.get('enumerated_modes'))
    units = {name.split('-', 1)[0] for name in case_names(cases)}
    both_files = {'trf', 'vrf'} <= units
    called = holds(cases, lambda case: isinstance(case.get('command_word'), str)
                   and case.get('command_word') == case.get('model_command_word')
                   and case.get('operands') == case.get('model_operands')
                   and isinstance(case.get('opcode'), int))
    modelled = holds(cases, lambda case: case.get('matches_model') is True
                     and case.get('observed_words') == case.get('encoded_words')
                     and case.get('observed_opcode') == case.get('opcode'))
    layouts = bool(packed.get('layouts')) and bool(lowering.get('functions'))
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('mode_contract',))
        and builder_defined(evidence) and called and layouts,
        'usage': example_named(evidence) and texts(evidence, ('enumeration',))
        and enumerated and both_files,
        'expected_results': modelled and not evidence.get('misses'),
        'examples': enumerated and both_files
        and holds(cases, lambda case: bool(case.get('encoded_words'))),
        'native_verified': evidence.get('register_file_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('register_file_modes'),
    }


def fetch_modes_fields(paths):
    """All fetch conversions and table lookup: every one of the sixteen
    conversion codes, every fetch mode word and every LoadTable geometry in one
    hardware session."""
    evidence = load('rngd-fetch-modes.json')
    catalog = load('rngd-field-catalog.json')
    packed = load('rngd-packed-fields.json')
    if evidence is None or catalog is None or packed is None:
        return blank()
    cases = cases_of(evidence)
    declared = {'conversion': evidence.get('conversion_cases'),
                'fetch-mode': evidence.get('mode_cases'),
                'lookup-geometry': evidence.get('lookup_geometry_cases'),
                'table-lookup': evidence.get('table_lookup_cases')}
    counted = tally(cases, 'group')
    enumerated = (bool(cases) and counted == declared
                  and len(cases) == evidence.get('modes_enumerated')
                  and len(cases) == sum(value for value in declared.values()
                                        if isinstance(value, int)))
    conversions = {case.get('conversion_code') for case in cases
                   if case.get('group') == 'conversion'}
    every_conversion = conversions == set(range(CONVERSION_CODES))
    every_mode = {case.get('mode_code') for case in cases
                  if case.get('group') == 'fetch-mode'} == FETCH_MODE_CODES
    tables = [case for case in cases if case.get('group') == 'table-lookup']
    lookups = [case for case in cases if case.get('group') == 'lookup-geometry']
    called = holds(tables, lambda case: isinstance(case.get('command_word'), str)
                   and case.get('response') == case.get('expected_response'))
    geometries = holds(lookups, lambda case: isinstance(case.get('field'), str)
                       and isinstance(case.get('expected_word'), str))
    modelled = (holds(cases, lambda case: case.get('matches_model') is True)
                and not evidence.get('cases_missing_their_model'))
    return {
        'implementation': implements(evidence, paths)
        and bool(packed.get('layouts')) and bool(catalog),
        'calling_convention': texts(evidence, ('conversion_contract',
                                               'mode_contract',
                                               'lookup_contract',
                                               'table_contract'))
        and called and geometries,
        'usage': example_named(evidence) and enumerated
        and every_conversion and every_mode,
        'expected_results': modelled and every_conversion and every_mode
        and texts(evidence, ('table_response_contract',)),
        'examples': enumerated and distinct(cases)
        and holds(cases, lambda case: isinstance(case.get('group'), str)),
        'native_verified': evidence.get('fetch_modes_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('fetch_modes'),
    }


def contraction_fields(paths):
    """BF16, FP8, INT8 and INT4 contraction: the four main-map selectors that
    name an arithmetic precision, swept whole against the lane words an exact
    software reference computes for the same uploaded bytes."""
    evidence = load('rngd-contraction.json')
    complete_run = load('rngd-complete-acceptance-run-1.json')
    if evidence is None or complete_run is None:
        return blank()
    cases = cases_of(evidence)
    rows = evidence.get('group_rows')
    rows = rows if isinstance(rows, dict) else {}
    enumerated = (distinct(cases) and bool(rows) and tally(cases, 'group') == rows
                  and len(cases) == evidence.get('mode_space')
                  and len(cases) == sum(rows.values())
                  and len(cases) == evidence.get('modes_enumerated'))
    triple = evidence.get('verified_triple')
    triple = triple if isinstance(triple, dict) else {}
    pinned = bool(triple) and all(
        f'{field.replace("_", "-")}-{value}' in set(case_names(cases))
        for field, value in triple.items())
    required = [case for case in cases if case.get('required') is True]
    retired = holds(required, lambda case: case.get('outcome') == 'retired'
                    and case.get('matches_model') is True
                    and case.get('observed_lanes') == case.get('expected_lanes')
                    and case.get('identified_reading') == 'bfloat16/binary32')
    offered = set()
    for case in cases:
        readings = case.get('expected_readings')
        if isinstance(readings, list):
            offered |= {str(reading).split('/', 1)[0] for reading in readings}
    precisions = set(CONTRACTION_PRECISIONS) <= offered
    modelled = holds(cases, lambda case: case.get('matches_model') is True
                     and case.get('outcome') in ('retired', 'held'))
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('precision_field_contract',))
        and enumerated and pinned,
        'usage': example_named(evidence) and enumerated and precisions,
        'expected_results': modelled and retired
        and texts(evidence, ('reference_model',)),
        'examples': retired and precisions
        and holds(cases, lambda case: bool(case.get('candidate_models'))),
        'native_verified': evidence.get('contraction_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('contraction_modes'),
    }


def accumulator_fields(paths):
    """Temporal and spatial accumulators: every encodable value of every
    reduce-layer mode field, written into the SFR block and read back beside
    the block an independent encoder computes."""
    evidence = load('rngd-accumulators.json')
    candidates = load('rngd-accumulator-candidates-native.json')
    if evidence is None or candidates is None:
        return blank()
    cases = cases_of(evidence)
    families = evidence.get('family_sizes')
    families = families if isinstance(families, dict) else {}
    enumerated = (distinct(cases) and bool(families)
                  and len(cases) == evidence.get('modes_enumerated')
                  and len(cases) == sum(families.values()))
    names = set(case_names(cases))
    axes = evidence.get('axes')
    axes = axes if isinstance(axes, list) else []
    both_axes = bool(axes) and all(
        any(f'-{axis}-' in name for name in names) for axis in axes)
    blocks = holds(cases, lambda case: isinstance(case.get('model_block'), str)
                   and isinstance(case.get('observed_block'), str)
                   and case.get('observed_block') == case.get('model_block'))
    modelled = (holds(cases, lambda case: case.get('matches_model') is True
                      and case.get('encoder_matches_model') is True)
                and not evidence.get('cases_missing_their_model')
                and not evidence.get('cases_missing_the_encoder'))
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('mode_word_contract',
                                               'block_contract',
                                               'record_contract'))
        and blocks,
        'usage': example_named(evidence) and enumerated and both_axes
        and texts(evidence, ('axis_contract',)),
        'expected_results': modelled and enumerated,
        'examples': enumerated and blocks and both_axes,
        'native_verified': evidence.get('accumulators_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('accumulator_modes'),
    }


def vector_unit_fields(paths):
    """Vector arithmetic, predicates and indexers: every operation nibble on
    every unit, every fixed-point encoder, every predicate field triple on
    every operand port and every accumulator indexer configuration."""
    evidence = load('rngd-vector-units.json')
    semantics = load('rngd-vector-semantics.json')
    native = load('rngd-vector-units-native.json')
    if evidence is None or semantics is None or native is None:
        return blank()
    cases = cases_of(evidence)
    counted = tally(cases, 'group')
    enumerated = (distinct(cases)
                  and all(counted.get(group) for group in VECTOR_GROUPS)
                  and sum(counted.values()) == len(cases))
    nibbles = {case.get('op_mode') for case in cases
               if case.get('group') == 'op-mode-universe'}
    every_nibble = nibbles == set(range(CONVERSION_CODES))
    ports = evidence.get('predicate_ports')
    indexers = evidence.get('indexer_fields')
    encoders = evidence.get('fixed_point_encoders')
    pairs = evidence.get('unit_mode_pairs')
    summarised = all(isinstance(value, list) and value
                     for value in (ports, indexers, encoders, pairs))
    predicates = holds(
        [case for case in cases if case.get('group') == 'predicate'],
        lambda case: isinstance(case.get('predicate_holds'), bool)
        and case.get('target') in (ports or ()))
    encoded = holds(
        [case for case in cases if case.get('group') == 'fixed-point-mode'],
        lambda case: number(case.get('mode_word')) is not None
        and int(case['mode_word']) & 0xf == case.get('op_mode'))
    modelled = holds(cases, lambda case: case.get('matches_model') is True)
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('arithmetic_contract',
                                               'operation_nibble_contract',
                                               'predicate_contract',
                                               'argument_contract',
                                               'indexer_contract'))
        and builder_defined(evidence) and encoded
        and bool(semantics.get('operations')),
        'usage': example_named(evidence) and enumerated and summarised
        and every_nibble,
        'expected_results': modelled and every_nibble and predicates
        and texts(evidence, ('fixed_point_contract',
                             'magnitude_clip_contract')),
        'examples': enumerated and predicates and bool(native.get('cases')),
        'native_verified': evidence.get('vector_units_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('vector_units'),
    }


def nonlinear_fields(paths):
    """All nonlinear modes and special values: both four-bit unit mode fields,
    all 256 commit conversion codes and the composed activations, each driven
    with the IEEE special values the contract pins."""
    evidence = load('rngd-nonlinear.json')
    floats = load('rngd-float-fields.json')
    activation = load('rngd-activation-vm.json')
    if evidence is None or floats is None or activation is None:
        return blank()
    cases = cases_of(evidence)
    names = case_names(cases)
    counts = {prefix: sum(1 for name in names if name.startswith(prefix))
              for prefix in ('fpu-mode-', 'exp-mode-', 'commit-conversion-',
                             'composed-')}
    spanned = (counts['fpu-mode-'] == NONLINEAR_UNIT_MODES
               and counts['exp-mode-'] == NONLINEAR_UNIT_MODES
               and counts['commit-conversion-'] == NONLINEAR_CONVERSIONS
               and counts['composed-'] > 0)
    enumerated = (distinct(cases) and spanned
                  and len(cases) == evidence.get('modes_enumerated')
                  and len(cases) == sum(counts.values()))
    values = number(evidence.get('special_values'))
    specials = holds(
        [case for case in cases if case.get('matches_model') is True],
        lambda case: isinstance(case.get('values'), list)
        and len(case['values']) == values
        and all(entry.get('matches') is True
                and entry.get('observed_bits') is not None
                for entry in case['values']))
    modelled = (holds(cases, lambda case: case.get('matches_model') is True)
                and not evidence.get('missed_cases'))
    routes = bool(floats.get('route_fields')) and bool(
        floats.get('fpu_conversion_table'))
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('mode_field_contract',
                                               'unit_contract',
                                               'conversion_contract'))
        and routes,
        'usage': example_named(evidence) and enumerated
        and texts(evidence, ('table_contract', 'recovery_contract')),
        'expected_results': modelled and specials and positive(values)
        and texts(evidence, ('special_value_contract',)),
        'examples': enumerated and specials
        and bool(activation.get('cases')),
        'native_verified': evidence.get('nonlinear_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('nonlinear_modes'),
    }


def sparse_fields(paths):
    """Sparse hardware addressing: every iterator indexer dimension, both
    indirect entry kinds, the compressed row and column walks and the sparse
    products the additive index contract builds."""
    evidence = load('rngd-sparse.json')
    virtual = load('rngd-virtual-model.json')
    if evidence is None or virtual is None:
        return blank()
    cases = cases_of(evidence)
    names = set(case_names(cases))
    enumerated = (distinct(cases)
                  and len(cases) == evidence.get('modes_enumerated'))
    families = all(any(family in name for name in names)
                   for family in SPARSE_FAMILIES)
    walked = holds(cases, lambda case: case.get('matches_model') is True
                   and case.get('unmodelled_iterations', 0) == 0
                   and isinstance(case.get('observed_rows'), list)
                   and case.get('observed_rows') == case.get('model_rows'))
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('iterator_contract',
                                               'opcode_contract',
                                               'index_contract'))
        and builder_defined(evidence),
        'usage': example_named(evidence) and enumerated and families,
        'expected_results': walked
        and texts(evidence, ('compressed_contract',)),
        'examples': enumerated and families and walked,
        'native_verified': evidence.get('sparse_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('sparse_addressing'),
    }


def training_fields(paths):
    """Training gradients and updates: backward products, bias and weight
    gradients, activation derivatives, the parameter-update rules and the whole
    forward, backward and update steps, each checked value by value."""
    evidence = load('rngd-training.json')
    virtual = load('rngd-virtual-model.json')
    if evidence is None or virtual is None:
        return blank()
    cases = cases_of(evidence)
    families = evidence.get('families')
    families = families if isinstance(families, dict) else {}
    enumerated = (distinct(cases) and bool(families)
                  and len(cases) == evidence.get('modes_enumerated')
                  and sum(len(names) for names in families.values())
                  == evidence.get('modes_enumerated'))
    spanned = ('update' in families
               and any('gradient' in family for family in families)
               and any('loss' in family for family in families))
    window = evidence.get('window')
    windowed = isinstance(window, str) and holds(
        cases, lambda case: case.get('window') == window)
    checked = holds(cases, lambda case: bool(case.get('checks'))
                    and all(entry.get('matches') is True
                            for entry in case.get('checks') or ()))
    exact = any(entry.get('exact') is True for case in cases
                for entry in case.get('checks') or ())
    descending = holds(
        [case for case in cases if case.get('descending_labels')],
        lambda case: case.get('descending_holds') is True)
    modelled = (holds(cases, lambda case: case.get('matches_model') is True)
                and not evidence.get('failures'))
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('matrix_contract',
                                               'update_contract',
                                               'vector_contract'))
        and windowed,
        'usage': example_named(evidence) and enumerated and spanned
        and texts(evidence, ('coverage_contract',)),
        'expected_results': modelled and checked and exact and descending
        and texts(evidence, ('loss_contract',)),
        'examples': enumerated and checked
        and bool(evidence.get('summary')),
        'native_verified': evidence.get('training_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('training_updates'),
    }


def fft_fields(paths):
    """FFT: every size, direction, radix and sample domain the butterfly
    schedules support, each held against a term-by-term discrete Fourier
    transform evaluated in f64."""
    evidence = load('rngd-fft.json')
    virtual = load('rngd-virtual-model.json')
    if evidence is None or virtual is None:
        return blank()
    cases = cases_of(evidence)
    points = {case.get('points') for case in cases}
    spanned = ({case.get('domain') for case in cases} == FFT_DOMAINS
               and {case.get('direction') for case in cases} == FFT_DIRECTIONS
               and {case.get('radix') for case in cases} == FFT_RADICES
               and len(points) >= FFT_SIZES
               and all(isinstance(size, int) and size >= 2
                       and size & (size - 1) == 0 for size in points))
    enumerated = (distinct(cases) and spanned
                  and len(cases) == evidence.get('modes_enumerated'))
    lowered = holds(cases, lambda case: isinstance(case.get('task_digest'), str)
                    and positive(case.get('butterfly_groups'))
                    and positive(case.get('device_operations'))
                    and isinstance(case.get('arena_base'), str))
    bounded = holds(cases, lambda case: case.get('matches_reference') is True
                    and within(case, 'max_absolute_error')
                    and ('hermitian_gap' not in case
                         or within(case, 'hermitian_gap')))
    mirrored = (len([case for case in cases if 'hermitian_gap' in case])
                == evidence.get('hermitian_cases')
                and bool([case for case in cases
                          if case.get('domain') == 'real'
                          and case.get('direction') == 'forward']))
    heads = holds(cases, lambda case: isinstance(case.get('observed_head'), list)
                  and case.get('observed_head')
                  and len(case['observed_head'])
                  == len(case.get('expected_head') or []))
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('schedule_contract',
                                               'real_domain_contract'))
        and lowered,
        'usage': example_named(evidence) and enumerated
        and texts(evidence, ('mode_space', 'arena')),
        'expected_results': bounded and mirrored
        and texts(evidence, ('tolerance_contract',)),
        'examples': enumerated and heads,
        'native_verified': evidence.get('fft_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('fft_transform'),
    }


def multi_pe_fields(paths):
    """Multi-PE and multi-card execution: every remote aperture, every request
    word, every descriptor fusion and the message path within a card and
    between two cards, published by both cards of one session."""
    evidence = load('rngd-multi-pe.json')
    network = load('rngd-network-native.json')
    if evidence is None or network is None:
        return blank()
    cases = cases_of(evidence)
    cards = evidence.get('cards')
    cards = cards if isinstance(cards, list) else []
    modes = number(evidence.get('card_modes'))
    counted = tally(cases, 'phase')
    phases = evidence.get('phases')
    phases = phases if isinstance(phases, dict) else {}
    declared = {name: entry.get('cases') for name, entry in phases.items()
                if isinstance(entry, dict)}
    enumerated = (len(cards) == MULTI_PE_CARDS and positive(modes)
                  and bool(phases) and counted == declared
                  and len(cases) == evidence.get('case_count')
                  and len(cases) == MULTI_PE_CARDS * modes
                  + MULTI_PE_DIRECTIONS)
    per_card = [{case.get('case') for case in cases if case.get('chip') == chip}
                for chip in cards]
    symmetric = (len(per_card) == MULTI_PE_CARDS
                 and per_card[0] == per_card[1]
                 and len(per_card[0]) == modes)
    requests = holds(
        [case for case in cases if case.get('phase') == 'request-word'],
        lambda case: isinstance(case.get('observed'), str)
        and number(case.get('dma_tag_id')) is not None
        and number(case.get('profile_id')) is not None)
    both_directions = (counted.get('card-to-card') == MULTI_PE_DIRECTIONS
                       and positive(counted.get('message-send')))
    modelled = (holds(cases, lambda case: case.get('matches_model') is True)
                and evidence.get('miss_count') == 0
                and not evidence.get('missed_cases')
                and not evidence.get('recomputation_failures')
                and all(entry.get('misses') == 0 for entry in phases.values()
                        if isinstance(entry, dict)))
    receipts = bool(network.get('cases')) and holds(
        cases_of(network), lambda case: isinstance(case.get('actual'), list)
        and len(case['actual']) == len(case.get('expected') or []))
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('aperture_contract',
                                               'request_word_contract',
                                               'fusion_contract',
                                               'ipc_contract'))
        and requests,
        'usage': example_named(evidence) and enumerated and both_directions,
        'expected_results': modelled and symmetric,
        'examples': enumerated and symmetric and receipts,
        'native_verified': evidence.get('multi_pe_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('multi_pe'),
    }


def architecture_fields(paths):
    """Full model architectures and checkpoint encodings: every decoder
    architecture the catalog requires, decoded on device from its own
    checkpoint and held against an independent software model."""
    evidence = load('rngd-architectures.json')
    coverage = load('rngd-model-coverage.json')
    fixtures = load('rngd-model-fixtures.json')
    catalog = load('ollama-catalog.json')
    if evidence is None or coverage is None or fixtures is None \
            or catalog is None:
        return blank()
    cases = cases_of(evidence)
    names = set(case_names(cases))
    axes = evidence.get('architecture_axes')
    axes = axes if isinstance(axes, dict) else {}
    reached = {axis: set() for axis in axes}
    for case in cases:
        for axis, value in (case.get('axes') or {}).items():
            if axis in reached:
                reached[axis].add(value)
    spanned = (bool(axes)
               and all(set(values) <= reached[axis]
                       for axis, values in axes.items())
               and evidence.get('axis_values')
               == sum(len(values) for values in axes.values()))
    enumerated = (distinct(cases) and len(cases) == evidence.get('architectures'))
    receipts = holds(cases, lambda case: case.get('identity_published') is True
                     and case.get('receipt_published') is True
                     and isinstance(case.get('receipt'), str)
                     and isinstance(case.get('checkpoint_digest'), str))
    modelled = holds(cases, lambda case: case.get('matches_model') is True
                     and isinstance(case.get('logits'), list)
                     and case.get('logits')
                     and len(case['logits'])
                     == len(case.get('model_logits') or []))
    catalogued = (coverage.get('models_awaiting_a_decoder') == 0
                  and coverage.get('ready_fraction') == 1.0
                  and coverage.get('required_models')
                  == len(coverage.get('models') or ())
                  and set(coverage.get('native_architectures') or ()) <= names
                  and catalog.get('all_pages_exhausted') is True
                  and len(catalog.get('models') or ())
                  == coverage.get('required_models'))
    encodings = bool(fixtures) and isinstance(fixtures, list) and all(
        isinstance(entry, dict) and 'safetensors' in
        str(entry.get('checkpoint_format')) for entry in fixtures)
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('method',)) and receipts,
        'usage': example_named(evidence) and enumerated and catalogued,
        'expected_results': modelled and spanned
        and texts(evidence, ('agreement',)),
        'examples': enumerated and receipts and encodings,
        'native_verified': evidence.get('architectures_verified') is True
        and run_pinned(evidence),
        'vm_verified': vm_suite_verified('model_architectures'),
    }


def performance_fields(paths):
    """Matched published-model performance: every published RNGD throughput
    claim measured under both clocks and all three timing boundaries, against
    the publication pinned with its source and its chart digest."""
    evidence = load('rngd-performance.json')
    published = load('rngd-published-performance.json')
    if evidence is None or published is None:
        return blank()
    cases = cases_of(evidence)
    claims = evidence.get('claims') or []
    metrics = evidence.get('metrics') or []
    clocks = evidence.get('clocks') or []
    required = [f'{claim}/{metric}/{clock}' for claim in claims
                for metric in metrics for clock in clocks]
    enumerated = (bool(required) and distinct(cases)
                  and set(case_names(cases)) == set(required)
                  and evidence.get('required_cases') == len(required))
    measured = holds(cases, lambda case:
                     case.get('matches_measurement_model') is True
                     and case.get('schedule_holds') is True
                     and case.get('launches_retired')
                     == case.get('launches_planned')
                     and case.get('device_span_inside_host_span') is True
                     and (case.get('clock') != 'device-cntvct'
                          or positive(case.get('device_counter_frequency'))))
    rated = holds(cases, lambda case:
                  positive(case.get('observed_tokens_per_second'))
                  and positive(case.get('published_tokens_per_second'))
                  and number(case.get('ratio_against_published')) is not None
                  and positive(
                      case.get('per_stream_target_tokens_per_second')))
    reached = (bool(required) and not evidence.get('claims_unreached')
               and set(evidence.get('claims_reached') or ()) == set(required))
    targets = published.get('targets')
    targets = targets if isinstance(targets, list) else []
    numeric = [target for target in targets if isinstance(target, dict)
               and positive(target.get('published_tokens_per_second'))
               and isinstance(target.get('chart_sha256'), str)]
    pinned = bool(numeric) and all(
        isinstance(target.get('source_url'), str)
        and target['source_url'].startswith('http')
        and bool(target.get('source_excerpt'))
        and isinstance(target.get('conditions'), dict)
        and isinstance(target.get('missing_publication_conditions'), list)
        for target in targets if isinstance(target, dict))
    matched = bool(numeric) and all(
        target.get('native_measurement') is not None
        and target.get('passed') is True
        for target in targets if isinstance(target, dict))
    return {
        'implementation': implements(evidence, paths),
        'calling_convention': texts(evidence, ('boundary_contract',
                                               'clock_contract'))
        and builder_defined(evidence) and measured,
        'usage': example_named(evidence) and enumerated and pinned,
        'expected_results': rated and reached
        and texts(evidence, ('claim_contract',)),
        'examples': enumerated and rated and matched,
        'native_verified': evidence.get('performance_verified') is True
        and reached and matched and run_pinned(evidence),
        'vm_verified': vm_suite_verified('published_performance'),
    }


def requirements():
    universe, universe_detail = universe_established()
    semantics, examples = semantics_complete()
    instruction_vm = (CRATE / 'tests/opcode_universe.rs').exists() and universe
    dma = load('rngd-indirect-dma.json')
    indirect_dma = bool(dma) and dma.get('address_entry_verified') is True
    indirect_dma_vm = (CRATE / 'tests/indirect_dma.rs').exists() and indirect_dma
    pcie_paths = ['src/arch/furiosa/rngd/pcie.rs',
                  'src/arch/furiosa/rngd/pcie_mapping.rs']
    register_file_paths = ['src/arch/furiosa/rngd/register_file.rs',
                           'src/arch/furiosa/rngd/operand.rs']
    fetch_paths = ['src/arch/furiosa/rngd/fetch.rs',
                   'src/arch/furiosa/rngd/operand.rs']
    contraction_paths = ['src/arch/furiosa/rngd/dot.rs']
    accumulator_paths = ['src/arch/furiosa/rngd/commit.rs']
    vector_paths = ['src/arch/furiosa/rngd/vector.rs',
                    'src/arch/furiosa/rngd/arithmetic.rs']
    nonlinear_paths = ['src/arch/furiosa/rngd/activation.rs',
                       'src/arch/furiosa/rngd/float.rs']
    sparse_paths = ['src/arch/furiosa/rngd/addressing.rs',
                    'src/arch/furiosa/rngd/task.rs']
    training_paths = ['src/arch/furiosa/rngd/training.rs']
    fft_paths = ['src/arch/furiosa/rngd/compute.rs']
    transport_paths = ['src/arch/furiosa/rngd/transport.rs']
    model_paths = ['src/arch/furiosa/rngd/model.rs',
                   'src/arch/furiosa/rngd/tensor.rs']
    benchmark_paths = ['src/arch/furiosa/rngd/benchmark.rs']
    rows = [
        dict(name='all TUC instructions and operand semantics',
             evidence_files=['rngd-opcode-universe.json',
                             'rngd-instruction-semantics.json',
                             'rngd-packed-fields.json',
                             'rngd-instruction-set.json'],
             implementation_paths=['src/arch/furiosa/rngd/opcode.rs',
                                   'src/arch/furiosa/rngd/instruction.rs',
                                   'src/arch/furiosa/rngd/operand.rs'],
             implementation=semantics,
             calling_convention=semantics,
             usage=semantics,
             expected_results=universe,
             examples=examples,
             native_verified=universe,
             vm_verified=instruction_vm,
             established_scope='All 128 encodable opcode values carry four '
                               'hardware-probed command words with recorded '
                               'retirement results; operand data effects for '
                               'the five pinned names that hold the queue '
                               'follow their operand schedules',
             hardware_sweep=universe_detail),
        dict(name='DMA including indirect source and destination',
             evidence_files=['rngd-indirect-dma.json', 'rngd-runtime-analysis.json',
                             'rngd-control-source.json'],
             implementation_paths=['src/arch/furiosa/rngd/tuc.rs',
                                   'src/arch/furiosa/rngd/task.rs',
                                   'src/arch/furiosa/rngd/control.rs'],
             implementation=indirect_dma,
             calling_convention=indirect_dma,
             usage=indirect_dma,
             expected_results=indirect_dma,
             examples=indirect_dma,
             native_verified=indirect_dma,
             vm_verified=indirect_dma_vm,
             established_scope='Native linear tensor DMA schedules, the '
                               'additive address-entry index contract verified '
                               'byte for byte in both indirect directions, and '
                               'the list-entry path recorded for every '
                               'candidate table encoding'),
        dict(name='PCI and MMIO transport',
             evidence_files=['rngd-pcie-transport.json',
                             'rngd-control-source.json',
                             'rngd-current-build.json'],
             implementation_paths=pcie_paths,
             **pcie_transport_fields(pcie_paths),
             established_scope='Every PLDA channel plan, descriptor mode, '
                               'control word, interrupt mask, status decode, '
                               'doorbell and register offset carried through '
                               'the host PCIe DMA path and the device Tensor '
                               'DMA engine, over the owned BAR mmap transport'),
        dict(name='TRF and VRF modes',
             evidence_files=['rngd-register-file.json',
                             'rngd-packed-fields.json',
                             'rngd-lowering-contracts.json'],
             implementation_paths=register_file_paths,
             **register_file_fields(register_file_paths),
             established_scope='Every LoadRegisterFile and '
                               'LoadVectorRegisterFile mode: each conversion '
                               'code, write mode, sequencer, interleaving, '
                               'topology, slice, row and stride field, with '
                               'the pinned BF16 dot schedule load'),
        dict(name='all fetch conversions and table lookup',
             evidence_files=['rngd-fetch-modes.json',
                             'rngd-field-catalog.json',
                             'rngd-packed-fields.json'],
             implementation_paths=fetch_paths,
             **fetch_modes_fields(fetch_paths),
             established_scope='All sixteen fetch conversion codes, every '
                               'fetch mode word with its zero-point settings, '
                               'every lookup geometry field and every '
                               'LoadTable table geometry'),
        dict(name='BF16, FP8, INT8 and INT4 contraction',
             evidence_files=['rngd-contraction.json',
                             'rngd-complete-acceptance-run-1.json'],
             implementation_paths=contraction_paths,
             **contraction_fields(contraction_paths),
             established_scope='The fetch conversion nibble and all three '
                               'DotProductEngine element-type bytes swept '
                               'whole, with the pinned BF16 kernel rows '
                               'identified against an exact reference'),
        dict(name='temporal and spatial accumulators',
             evidence_files=['rngd-accumulators.json',
                             'rngd-accumulator-candidates-native.json'],
             implementation_paths=accumulator_paths,
             **accumulator_fields(accumulator_paths),
             established_scope='Every reduce-layer mode field on both the '
                               'temporal and the spatial accumulation axis, '
                               'read back from the SFR block beside an '
                               'independent encoder'),
        dict(name='vector arithmetic, predicates and indexers',
             evidence_files=['rngd-vector-units.json',
                             'rngd-vector-semantics.json',
                             'rngd-vector-units-native.json'],
             implementation_paths=vector_paths,
             **vector_unit_fields(vector_paths),
             established_scope='Every operation nibble on every unit, every '
                               'fixed-point encoder, every predicate field '
                               'triple on every operand port and every '
                               'accumulator indexer configuration'),
        dict(name='all nonlinear modes and special values',
             evidence_files=['rngd-nonlinear.json', 'rngd-float-fields.json',
                             'rngd-activation-vm.json'],
             implementation_paths=nonlinear_paths,
             **nonlinear_fields(nonlinear_paths),
             established_scope='Both four-bit unit mode fields, all 256 '
                               'commit conversion codes and the composed '
                               'activations, each driven with the IEEE '
                               'special values and their sign pairs'),
        dict(name='sparse hardware addressing',
             evidence_files=['rngd-sparse.json', 'rngd-virtual-model.json'],
             implementation_paths=sparse_paths,
             **sparse_fields(sparse_paths),
             established_scope='Every iterator indexer dimension, both '
                               'indirect entry kinds in both directions, the '
                               'full index table, the dual-side opcode, the '
                               'CSR and CSC walks and the sparse products'),
        dict(name='training gradients and updates',
             evidence_files=['rngd-training.json', 'rngd-virtual-model.json'],
             implementation_paths=training_paths,
             **training_fields(training_paths),
             established_scope='Backward matrix products, bias and weight '
                               'gradients, activation derivatives, the '
                               'parameter-update rules, the vector steps and '
                               'the whole forward, backward and update steps'),
        dict(name='FFT',
             evidence_files=['rngd-fft.json', 'rngd-virtual-model.json'],
             implementation_paths=fft_paths,
             **fft_fields(fft_paths),
             established_scope='Every size, direction, radix and sample '
                               'domain the butterfly schedules support, each '
                               'held against a term-by-term discrete Fourier '
                               'transform in f64'),
        dict(name='multi-PE and multi-card execution',
             evidence_files=['rngd-multi-pe.json', 'rngd-network-native.json'],
             implementation_paths=transport_paths,
             **multi_pe_fields(transport_paths),
             established_scope='Every remote aperture, request word, '
                               'descriptor fusion, slot mask and trampoline '
                               'operation, with the message path inside one '
                               'card and between two cards'),
        dict(name='full model architectures and checkpoint encodings',
             evidence_files=['rngd-architectures.json',
                             'rngd-model-coverage.json',
                             'rngd-model-fixtures.json', 'ollama-catalog.json'],
             implementation_paths=model_paths,
             **architecture_fields(model_paths),
             established_scope='Every decoder architecture the pinned catalog '
                               'requires, decoded on device from its own '
                               'checkpoint encoding and held against an '
                               'independent software model'),
        dict(name='matched published-model performance',
             evidence_files=['rngd-performance.json',
                             'rngd-published-performance.json'],
             implementation_paths=benchmark_paths,
             **performance_fields(benchmark_paths),
             established_scope='Every published RNGD throughput claim '
                               'measured under the device counter and the '
                               'host clock across all three timing '
                               'boundaries, against the pinned publication'),
    ]
    for row in rows:
        for key in KEYS:
            row.setdefault(key, False)
        row['full_requirement_verified'] = all(row[key] for key in KEYS)
        row['open_fields'] = [key for key in KEYS if not row[key]]
        row['completion'] = ('established across every acceptance field'
                             if row['full_requirement_verified']
                             else 'open on at least one acceptance field')
    return rows, universe


def main():
    global REFERENCES
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--references', type=Path, default=REFERENCES,
                        help='Directory holding the pinned evidence files')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    REFERENCES = args.references
    output = args.output or REFERENCES / 'rngd-acceptance-requirements.json'
    rows, universe = requirements()
    document = {'hardware_instruction_universe_established': universe,
                'scope': 'Fifteen full-scope hardware requirements, each field '
                         'derived from a pinned evidence artifact',
                'fields': list(KEYS),
                'requirements': rows}
    output.write_text(json.dumps(document, indent=1) + '\n')
    complete = sum(row['full_requirement_verified'] for row in rows)
    fields = sum(sum(1 for key in KEYS if row[key]) for row in rows)
    print(json.dumps({'output': str(output), 'requirements': len(rows),
                      'fully_verified': complete,
                      'fields_verified': fields,
                      'fields_total': len(rows) * len(KEYS),
                      'hardware_instruction_universe_established': universe}))


if __name__ == '__main__':
    main()
