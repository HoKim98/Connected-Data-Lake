#!/usr/bin/env python3
"""Pin one native sweep of the whole RNGD nonlinear mode space as evidence.

Reads the JSON lines that `rngd-nonlinear-probe` prints on the accelerator
host. The run drives both nonlinear units across every value of their
four-bit mode field, the commit engine across all 256 values of its
conversion selector byte, and seven composed activations, each against
twenty-four IEEE special values. Every mode the pinned sweep names must agree
with the exact software reference, and the run must cover the whole field
space.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
FPU_NAMED = (1, 2, 5, 6, 7, 8, 9, 10)
EXP_NAMED = (1, 2)
FPU_TABLE_MODES = (0, 1, 2, 4, 5, 6, 7, 8, 9, 10)
FIELD_VALUES = 16
CONVERSION_VALUES = 256
MODELED_CONVERSIONS = (1, 2)
SPECIAL_VALUES = 24
COMPOSED = ('relu', 'silu', 'gelu', 'mish', 'softplus', 'reciprocal', 'rsqrt')
REQUIRED = (
    tuple(f'fpu-mode-{mode}' for mode in FPU_NAMED)
    + tuple(f'exp-mode-{mode}' for mode in EXP_NAMED)
    + tuple(f'commit-conversion-{code}' for code in MODELED_CONVERSIONS)
    + tuple(f'composed-{name}' for name in COMPOSED)
)
COVERAGE = (
    tuple(f'fpu-mode-{mode}' for mode in range(FIELD_VALUES))
    + tuple(f'exp-mode-{mode}' for mode in range(FIELD_VALUES))
    + tuple(f'commit-conversion-{code}' for code in range(CONVERSION_VALUES))
    + tuple(f'composed-{name}' for name in COMPOSED)
)


def check_required(cases):
    """Every modeled case agrees with the reference on every special value."""
    for name in REQUIRED:
        row = cases[name]
        if row.get('matches_model') is not True:
            raise ValueError(f'{name} misses its reference: {row}')
        if row.get('retired') is not True:
            raise ValueError(f'{name} leaves a launch unretired: {row}')
        if row.get('encode_error'):
            raise ValueError(f'{name} carries an encode rejection: {row}')
        values = row.get('values') or []
        if len(values) != SPECIAL_VALUES:
            raise ValueError(f'{name} covers {len(values)} special values')
        for value in values:
            if value.get('matches') is not True:
                raise ValueError(f'{name} misses {value.get("value")}')
            if value.get('observed_bits') is None:
                raise ValueError(f'{name} skips {value.get("value")}')


def check_unnamed(cases):
    """Modes outside the vendor table stay held or classify as nothing."""
    for unit, table in (('fpu', FPU_TABLE_MODES), ('exp', EXP_NAMED)):
        for mode in range(FIELD_VALUES):
            row = cases[f'{unit}-mode-{mode}']
            if mode in table:
                continue
            if row.get('retired') and row.get('classified_as') is not None:
                raise ValueError(
                    f'{unit} mode {mode} retires as '
                    f'{row.get("classified_as")}')


def check_reachable_unnamed(cases):
    """Table modes the pinned sweep leaves unnamed publish observations."""
    for mode in FPU_TABLE_MODES:
        if mode in FPU_NAMED:
            continue
        row = cases[f'fpu-mode-{mode}']
        observations = row.get('observations') or []
        if len(observations) != SPECIAL_VALUES:
            raise ValueError(
                f'fpu mode {mode} publishes {len(observations)} observations')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-nonlinear.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    cases = {row['case']: row for row in rows if 'case' in row}
    for name in COVERAGE:
        if name not in cases:
            raise ValueError(f'{name} is missing from the run')
    check_required(cases)
    check_unnamed(cases)
    check_reachable_unnamed(cases)
    missed = [name for name, row in cases.items()
              if row.get('matches_model') is not True]
    evidence = {
        'scope': 'Native sweep of every RNGD nonlinear activation mode: both '
                 'four-bit unit mode fields, all 256 values of the commit '
                 'engine conversion selector byte and seven composed '
                 'activations, each driven with twenty-four IEEE special '
                 'values',
        'mode_field_contract': 'The multi-function unit at arithmetic offset '
                               '0x130 and the exponential unit at 0x148 each '
                               'select a function with the op_mode field the '
                               'pinned VectorUnitOpMode layout at formatter '
                               '0x6c8af50 places at bits 0 through 3, so 16 '
                               'mode values per unit span the encodable '
                               'space and the arg_mode field at bits 4 '
                               'through 7 stays clear',
        'unit_contract': 'The cluster source layout at formatter 0x6c79fc0 '
                         'names five routable FP units with codes 1 through '
                         '5 and cluster input with code 6. The '
                         'multi-function and exponential units are the pair '
                         'that evaluate a function of one operand, and the '
                         'fp_div slot at arithmetic offset 0x1a8 holds no '
                         'route code, which keeps it outside this circuit',
        'table_contract': 'The vendor mode conversion table at 0x15aac38 '
                          'publishes the multi-function modes 0, 1, 2 and 4 '
                          'through 10, and the pinned sweep names divide, '
                          'sqrt, tanh, sigmoid, erf, log, sin and cos among '
                          'them',
        'conversion_contract': 'The commit conversion selector occupies one '
                               'byte at commit block offset 0, so 256 codes '
                               'span it. Code 1 rounds FP32 to BF16 and code '
                               '2 applies the rectifier ahead of that '
                               'rounding',
        'special_value_contract': 'Both zeros, the subnormal endpoints, the '
                                  'smallest normal, the BF16 subnormal and '
                                  'finite endpoints, the largest finite FP32 '
                                  'magnitude, both infinities, the quiet and '
                                  'signaling NaNs and the unit anchors reach '
                                  'every mode with their sign pairs, and a '
                                  'result agrees when it matches the IEEE '
                                  'reference or its flush-to-zero form',
        'recovery_contract': 'A launch failure drops the session, reopens it '
                             'with 40 attempts 1500 ms apart and continues '
                             'with the next chunk, so one held task costs one '
                             'chunk of one mode',
        'nonlinear_verified': not missed,
        'modes_enumerated': len(COVERAGE),
        'special_values': SPECIAL_VALUES,
        'required_cases': list(REQUIRED),
        'missed_cases': missed,
        'implementation': 'src/arch/furiosa/rngd/float.rs, '
                          'src/arch/furiosa/rngd/activation.rs',
        'driver_example': 'examples/rngd-nonlinear-probe.rs',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': [cases[name] for name in COVERAGE],
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(cases),
                      'nonlinear_verified': not missed}))


if __name__ == '__main__':
    main()
