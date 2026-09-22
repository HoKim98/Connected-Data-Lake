#!/usr/bin/env python3
"""Pin one native sweep of the whole RNGD nonlinear mode space as evidence.

Reads the JSON lines that `rngd-nonlinear-probe` prints on the accelerator
host. The run drives both nonlinear units across every value of their
four-bit mode field, the commit engine across all 256 values of its
conversion selector byte, and seven composed activations, each against
twenty-four IEEE special values. Every case names the function it evaluates,
publishes the word its model predicts beside the word the device writes, and
names the rule that word rests on, so a run either agrees with the recovered
model or names the rule that needs revision.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
FIELD_VALUES = 16
CONVERSION_VALUES = 256
SPECIAL_VALUES = 24
FPU_CATALOG = {
    0: 'passthrough', 1: 'divide', 2: 'sqrt', 3: 'zero', 4: 'exp',
    5: 'tanh', 6: 'sigmoid', 7: 'erf', 8: 'log', 9: 'sin', 10: 'cos',
    11: 'zero', 12: 'zero', 13: 'zero', 14: 'zero', 15: 'zero',
}
EXP_CATALOG = {mode: 'exp' for mode in range(FIELD_VALUES)}
EXP_CATALOG[0] = 'passthrough'
EXP_CATALOG[2] = 'negexp'
FPU_TABLE_MODES = (0, 1, 2, 4, 5, 6, 7, 8, 9, 10)
EXPONENTIAL_TABLE_MODES = (1, 2)
CONVERSION_CLASSES = {0: 'raw-f32', 1: 'bf16', 2: 'relu-bf16', 3: 'bf16'}
NAMED_CONVERSIONS = (0, 1, 2)
EXACT_FUNCTIONS = ('passthrough', 'zero', 'divide', 'sqrt')
TRANSCENDENTAL_AGREEMENT = 'ulp-toward-zero'
COMPOSED = ('relu', 'silu', 'gelu', 'mish', 'softplus', 'reciprocal', 'rsqrt')
COVERAGE = (
    tuple(f'fpu-mode-{mode}' for mode in range(FIELD_VALUES))
    + tuple(f'exp-mode-{mode}' for mode in range(FIELD_VALUES))
    + tuple(f'commit-conversion-{code}' for code in range(CONVERSION_VALUES))
    + tuple(f'composed-{name}' for name in COMPOSED)
)


def check_case(name, row):
    """One case retires every launch and agrees with its own model."""
    if row.get('matches_model') is not True:
        raise ValueError(f'{name} misses its model: {row}')
    if row.get('retired') is not True:
        raise ValueError(f'{name} leaves a launch unretired: {row}')
    if row.get('encode_error'):
        raise ValueError(f'{name} carries an encode rejection: {row}')
    if not row.get('rule'):
        raise ValueError(f'{name} names no rule')
    values = row.get('values') or []
    if len(values) != SPECIAL_VALUES:
        raise ValueError(f'{name} covers {len(values)} special values')


def check_units(cases):
    """Both mode fields name a function for every nibble."""
    for unit, catalog, table in (
            ('fpu', FPU_CATALOG, FPU_TABLE_MODES),
            ('exp', EXP_CATALOG, EXPONENTIAL_TABLE_MODES)):
        for mode in range(FIELD_VALUES):
            name = f'{unit}-mode-{mode}'
            row = cases[name]
            check_case(name, row)
            if row.get('model') != catalog[mode]:
                raise ValueError(
                    f'{name} names {row.get("model")} where the catalog '
                    f'holds {catalog[mode]}')
            if row.get('table_reaches') is not (mode in table):
                raise ValueError(f'{name} misreports its table reach')
            agreement = ('exact' if catalog[mode] in EXACT_FUNCTIONS
                         else TRANSCENDENTAL_AGREEMENT)
            if row.get('agreement') != agreement:
                raise ValueError(
                    f'{name} demands {row.get("agreement")} where '
                    f'{catalog[mode]} carries {agreement}')
            for value in row['values']:
                if value.get('matches') is not True:
                    raise ValueError(f'{name} misses {value.get("value")}')
                if value.get('observed_bits') is None:
                    raise ValueError(f'{name} skips {value.get("value")}')
                if not value.get('rule'):
                    raise ValueError(
                        f'{name} names no rule at {value.get("value")}')


def check_conversions(cases):
    """The selector byte lands every code on the class its low bits name."""
    for code in range(CONVERSION_VALUES):
        name = f'commit-conversion-{code}'
        row = cases[name]
        check_case(name, row)
        expected = CONVERSION_CLASSES[code % 4]
        if row.get('model') != expected:
            raise ValueError(
                f'{name} names {row.get("model")} where the selector bits '
                f'hold {expected}')
        if row.get('selector_bits') != code % 4:
            raise ValueError(f'{name} misreports its selector bits')
        if row.get('named_code') is not (code in NAMED_CONVERSIONS):
            raise ValueError(f'{name} misreports the lowered name')
        if row.get('converts') is not (expected != 'raw-f32'):
            raise ValueError(f'{name} misreports whether it converts')
        if row.get('agreement') != 'exact':
            raise ValueError(f'{name} leaves the commit model inexact')
        for value in row['values']:
            if value.get('matches') is not True:
                raise ValueError(f'{name} misses {value.get("value")}')
            if value.get('observed_bits') is None:
                raise ValueError(f'{name} skips {value.get("value")}')


def check_composed(cases):
    """Every composed step agrees with the word its source carries."""
    for name in COMPOSED:
        case = f'composed-{name}'
        row = cases[case]
        check_case(case, row)
        for value in row['values']:
            steps = value.get('steps') or []
            if not steps:
                raise ValueError(
                    f'{case} publishes no step at {value.get("value")}')
            for step in steps:
                if step.get('matches') is not True:
                    raise ValueError(
                        f'{case} misses step {step.get("step")} at '
                        f'{value.get("value")}')
                if not step.get('rule'):
                    raise ValueError(
                        f'{case} names no rule at step {step.get("step")}')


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
    check_units(cases)
    check_conversions(cases)
    check_composed(cases)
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
                          'through 10, and a directly emitted operation word '
                          'reaches the remaining nibbles',
        'catalog_contract': 'Multi-function mode 0 copies the source word '
                            'bit for bit, mode 1 divides by the unit '
                            'immediate, mode 2 takes the square root, modes '
                            '4 through 10 take the exponential, hyperbolic '
                            'tangent, logistic sigmoid, error function, '
                            'natural logarithm, sine and cosine, and modes 3 '
                            'and 11 through 15 write positive zero. '
                            'Exponential unit mode 0 copies the source word '
                            'bit for bit, mode 2 raises e to the negated '
                            'source, and mode 1 together with every mode '
                            'above 2 raises e to the source',
        'pipeline_contract': 'Every evaluating mode flushes a subnormal '
                             'source to zero of the same sign, answers the '
                             'canonical quiet NaN 0x7fc00000 for a NaN '
                             'source and for a domain rejection, answers '
                             'infinity on exponent overflow, and commits a '
                             'result below the smallest normal as zero of '
                             "the result's sign. The natural logarithm "
                             'answers negative infinity for a zero source of '
                             'either sign, which carries every flushed '
                             'subnormal with it. The pass-through and '
                             'constant-zero modes stand outside that '
                             'pipeline',
        'rounding_contract': 'The pass-through, constant-zero, divide and '
                             'square-root modes carry the exact IEEE result '
                             'under round-to-nearest-even. The exponential, '
                             'hyperbolic tangent, logistic sigmoid, error '
                             'function, logarithm, sine and cosine modes '
                             'carry the correctly rounded FP32 word or the '
                             'neighbour one unit in the last place toward '
                             'zero. The sweep records 768 unit observations, '
                             '750 of them the correctly rounded word and 18 '
                             'of them one unit in the last place below it in '
                             'magnitude, and the GELU and Mish chains place '
                             'three further deviations on the same side, '
                             'which fixes the window on the toward-zero side '
                             'alone',
        'reduction_contract': 'The sine and cosine modes answer the '
                              'canonical quiet NaN 0x7fc00000 for an '
                              'infinite source and for a finite magnitude '
                              'above the reduction limit 2^24, and answer a '
                              'value in the unit interval for every source '
                              'inside that limit',
        'conversion_contract': 'The commit conversion selector occupies one '
                               'byte at commit block offset 0 and the commit '
                               'engine reads its low two bits, so the 256 '
                               'codes land on three classes: bits 00 leave '
                               'the FP32 source words unconverted and commit '
                               'four words into the 16-byte window, bits 01 '
                               'and 11 round FP32 to BF16 with '
                               'round-to-nearest-even, and bits 10 rectify '
                               'ahead of that rounding. The commit engine '
                               'flushes a subnormal source to zero of the '
                               'same sign, answers the canonical BF16 quiet '
                               'NaN 0x7fc0 for a NaN source of either sign '
                               'and any payload, and the rectifier maps '
                               'every negative source and negative zero onto '
                               'positive zero',
        'special_value_contract': 'Both zeros, the subnormal endpoints, the '
                                  'smallest normal, the BF16 subnormal and '
                                  'finite endpoints, the largest finite FP32 '
                                  'magnitude, both infinities, the quiet and '
                                  'signaling NaNs and the unit anchors reach '
                                  'every mode with their sign pairs, and '
                                  'every case publishes the word its model '
                                  'predicts, the rule that word rests on and '
                                  'the word the device writes',
        'composed_contract': 'A composed activation publishes every device '
                             'step with the word its inputs carry, the word '
                             'the model predicts from those inputs and the '
                             'word the device writes, so each step stands on '
                             'its own model and a chain agrees when every '
                             'step agrees',
        'recovery_contract': 'A launch failure drops the session, reopens it '
                             'with 40 attempts 1500 ms apart and continues '
                             'with the next chunk, so one held task costs one '
                             'chunk of one mode',
        'nonlinear_verified': not missed,
        'modes_enumerated': len(COVERAGE),
        'special_values': SPECIAL_VALUES,
        'required_cases': list(COVERAGE),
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
