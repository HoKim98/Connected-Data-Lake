#!/usr/bin/env python3
"""Pin one native reduce-layer accumulator sweep as evidence.

Reads the JSON lines that `rngd-accumulators-probe` prints on the accelerator
host. The sweep reaches every encodable value of every `ReduceLayerMode` field:
the named accumulation, indexer-proceed, rounding, row-operation and data-path
codes on the temporal and the spatial accumulation axis, the whole row-0 by
row-1 pairing on both axes, all sixteen row-count and depth codes, the codes
the three-bit accumulation and row-operation fields and the two-bit rounding
field encode past their name tables, and the range boundaries of the
sixteen-bit accumulation limit, the eight-bit indexer base, the initial value
and the eight signed indexer strides. Every case loads its 48-byte accumulator
block into the reduce-layer SFR and reads the same bytes back, so a case
matches when the SFR view reports exactly the block the recovered field table
models.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
DATA_PATHS = ('Snoop', 'Blocking')
ACCUMULATIONS = ('Nop', 'AccWithReset', 'AccWithoutReset', 'ReadRow',
                 'ReadBroadcast')
PROCEEDS = ('MatchedOnly', 'Always')
ROUNDINGS = ('RoundAwayFromZero', 'RoundToNearestEven', 'KeepStickyBit')
ROW_OPERATIONS = ('IntAdd', 'IntMax', 'IntMin', 'FloatAdd', 'FloatMax',
                  'FloatMin')
AXES = ('temporal', 'spatial')
RESERVED_ACCUMULATIONS = (5, 6, 7)
RESERVED_ROUNDINGS = (3,)
RESERVED_ROW_OPERATIONS = (6, 7)
LIMITS = (0, 1, 2, 0x00ff, 0x0100, 0x7fff, 0x8000, 0xffff)
BASES = (0, 1, 0x0f, 0x7f, 0x80, 0xff)
INITIALS = (0, 1, 0x3f800000, 0x8000000000000000, 0xffffffffffffffff,
            0x0123456789abcdef)
INDEXER_WALKS = 6
TREE_CODES = 4


def mode_names():
    """Named-mode cases on both axes and both data paths."""
    names = []
    for axis in AXES:
        for path in DATA_PATHS:
            for accumulation in ACCUMULATIONS:
                for proceed in PROCEEDS:
                    for rounding in ROUNDINGS:
                        for operation in ROW_OPERATIONS:
                            names.append(
                                f'mode-{axis}-{path}-{accumulation}-{proceed}-'
                                f'{rounding}-{operation}x{operation}')
    return names


def rowpair_names():
    """The whole row-0 by row-1 pairing on both accumulation axes."""
    return [f'rowpair-{axis}-{row0}x{row1}'
            for axis in AXES
            for row0 in ROW_OPERATIONS
            for row1 in ROW_OPERATIONS]


def tree_names():
    """Every row-count and depth code the two-bit fields encode."""
    return [f'tree-rows{rows}-depth{depth}'
            for rows in range(TREE_CODES)
            for depth in range(TREE_CODES)]


def reserved_names():
    """Codes the mode fields encode past their name tables."""
    names = [f'reserved-accumulation-{code}'
             for code in RESERVED_ACCUMULATIONS]
    names += [f'reserved-rounding-{code}' for code in RESERVED_ROUNDINGS]
    for code in RESERVED_ROW_OPERATIONS:
        names.append(f'reserved-row0-{code}')
        names.append(f'reserved-row1-{code}')
    return names


def width_names():
    """Range boundaries of the geometry, initial-value and indexer fields."""
    names = [f'limit-0x{value:04x}' for value in LIMITS]
    names += [f'base-0x{value:02x}' for value in BASES]
    names += [f'initial-0x{value:016x}' for value in INITIALS]
    names += [f'indexer-{walk}' for walk in range(INDEXER_WALKS)]
    return names


FAMILIES = {
    'mode': mode_names(),
    'rowpair': rowpair_names(),
    'tree': tree_names(),
    'reserved': reserved_names(),
    'width': width_names(),
}


def required_names():
    """Every case name one complete sweep publishes."""
    names = []
    for family in FAMILIES.values():
        names.extend(family)
    return names


REQUIRED_CASES = len(required_names())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-accumulators.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    cases = {row['case']: row for row in rows}
    if len(cases) != len(rows):
        raise ValueError('the run repeats a case name')
    missing = [name for name in required_names() if name not in cases]
    if missing:
        raise ValueError(f'{len(missing)} cases are missing from the run: '
                         f'{missing[:4]}')
    if len(rows) != REQUIRED_CASES:
        raise ValueError(f'the run holds {len(rows)} cases and the sweep '
                         f'covers {REQUIRED_CASES}')
    missed = [name for name in required_names()
              if cases[name].get('matches_model') is not True]
    encoder = [name for name in required_names()
               if cases[name].get('encoder_matches_model') is not True]
    circular = [name for name in required_names()
                if cases[name].get('model_block') is None
                or cases[name].get('observed_block') is None]
    if circular:
        raise ValueError(f'{len(circular)} cases publish no independent model '
                         f'or no observation: {circular[:4]}')
    verified = not missed and not encoder
    evidence = {
        'scope': 'Native reduce-layer accumulator mode sweep across the '
                 'temporal and spatial accumulation axes, loading every '
                 'encodable value of every mode field into the SFR and '
                 'reading it back',
        'mode_word_contract': 'ReduceLayerMode packs data_path at bit 0, '
                              'num_rows at bit 2, depth at bit 4, '
                              'accumulation_mode at bit 8, '
                              'acc_indexer_proceed at bit 12, '
                              'fxp_shift_rounding_mode at bit 14, '
                              'row0_op_mode at bit 16, row1_op_mode at bit 20, '
                              'accumulation_limit at bit 24 and '
                              'acc_indexer_base at bit 40',
        'block_contract': 'The reduce-layer block holds the mode word, the '
                          'accumulation initial value, eight accumulator '
                          'indexer limits and eight signed accumulator '
                          'indexer strides, at SFR offset 0x13b0',
        'axis_contract': 'The temporal axis holds one row and walks 32 '
                         'accumulator iterations; the spatial axis opens the '
                         'four-row tree at full depth for one iteration',
        'record_contract': 'Each task publishes the case index, the outcome '
                           'and the 48 read-back bytes at record+0x10 in '
                           'caller-owned DRAM, then exits with status zero',
        'data_paths': list(DATA_PATHS),
        'accumulation_modes': list(ACCUMULATIONS),
        'reserved_accumulation_codes': list(RESERVED_ACCUMULATIONS),
        'indexer_proceed_modes': list(PROCEEDS),
        'rounding_modes': list(ROUNDINGS),
        'reserved_rounding_codes': list(RESERVED_ROUNDINGS),
        'row_operations': list(ROW_OPERATIONS),
        'reserved_row_operation_codes': list(RESERVED_ROW_OPERATIONS),
        'row_count_codes': list(range(TREE_CODES)),
        'depth_codes': list(range(TREE_CODES)),
        'accumulation_limits': list(LIMITS),
        'indexer_bases': list(BASES),
        'initial_values': [f'0x{value:016x}' for value in INITIALS],
        'indexer_walks': INDEXER_WALKS,
        'axes': list(AXES),
        'family_sizes': {name: len(family)
                         for name, family in FAMILIES.items()},
        'modes_enumerated': REQUIRED_CASES,
        'accumulators_verified': verified,
        'cases_missing_their_model': missed,
        'cases_missing_the_encoder': encoder,
        'implementation': 'src/arch/furiosa/rngd/commit.rs',
        'driver_example': 'examples/rngd-accumulators-probe.rs',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'accumulators_verified': verified}))
    if not verified:
        raise SystemExit(f'{len(missed)} cases miss their model and '
                         f'{len(encoder)} miss the encoder')


if __name__ == '__main__':
    main()
