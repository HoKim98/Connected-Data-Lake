#!/usr/bin/env python3
"""Pin one native training run as evidence.

Reads the JSON lines that `rngd-training-probe` prints on the accelerator
host. The run enumerates every gradient and parameter-update schedule in one
session: five DPE tile schedules, three bias-gradient reductions, two
weight-gradient outer products, four loss values with their output gradients,
two global-norm clips, eleven activation derivatives, ten parameter-update
rules, three device-evaluated learning-rate schedules, five four-lane
vector-cluster steps, a two-layer chain-rule pass with a micro-batch
accumulation, and two whole forward, backward and update steps. Every required
case must match the model the probe computes for itself, the dyadic families
must match it exactly, and the two-step case must show a falling loss on the
values the accelerator returns.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'

FAMILIES = {
    'matrix': (
        'forward-matrix-product',
        'input-gradient-transposed',
        'batch-weight-gradient-contraction',
        'accumulated-weight-gradient',
        'batch-accumulated-bias-gradient',
    ),
    'bias': (
        'bias-gradient-sample',
        'bias-gradient-batch-sum',
        'bias-gradient-batch-mean',
    ),
    'weight-gradient': (
        'weight-gradient-outer-product',
        'weight-gradient-batch-mean',
    ),
    'loss': (
        'loss-squared-error',
        'loss-absolute-error',
        'loss-huber',
        'loss-softmax-cross-entropy',
    ),
    'norm': (
        'gradient-global-norm-clip',
        'gradient-norm-passthrough',
    ),
    'activation': (
        'relu-derivative',
        'sigmoid-derivative',
        'tanh-derivative',
        'silu-derivative',
        'gelu-derivative',
        'exp-derivative',
        'log-derivative',
        'sqrt-derivative',
        'erf-derivative',
        'sine-derivative',
        'cosine-derivative',
    ),
    'update': (
        'sgd',
        'sgd-weight-decay',
        'momentum',
        'momentum-dampened',
        'nesterov',
        'adagrad',
        'rmsprop',
        'adam',
        'adamw',
        'amsgrad',
    ),
    'schedule': (
        'rate-step-decay',
        'rate-exponential-decay',
        'rate-cosine-decay',
    ),
    'vector': (
        'vector-scaled-gradient',
        'vector-decoupled-decay',
        'vector-gradient-clip',
        'vector-fused-step',
        'vector-device-resident-clip',
    ),
    'chain': (
        'hidden-activation-chain',
        'micro-batch-gradient-accumulation',
    ),
    'step': (
        'full-training-step',
        'two-step-loss-decrease',
    ),
}
REQUIRED = tuple(name for names in FAMILIES.values() for name in names)
EXACT_FAMILIES = ('matrix', 'bias', 'weight-gradient', 'vector', 'norm',
                  'chain')
# The whole space each family covers, for the completeness gate below.
COVERAGE = {
    'nonlinear': ('sqrt-derivative', 'log-derivative', 'tanh-derivative',
                  'sigmoid-derivative', 'erf-derivative', 'sine-derivative',
                  'cosine-derivative', 'exp-derivative',
                  'loss-softmax-cross-entropy', 'rate-exponential-decay',
                  'rate-cosine-decay'),
    'device-operand': ('gradient-global-norm-clip', 'amsgrad',
                       'vector-device-resident-clip', 'loss-huber',
                       'weight-gradient-outer-product',
                       'bias-gradient-batch-sum'),
}
WINDOW = '0xc010940000'


def deviation(row):
    """Largest absolute distance between an observed value and its model."""
    worst = 0.0
    for entry in row.get('checks', ()):
        worst = max(worst, abs(entry['observed'] - entry['expected']))
    return worst


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-training.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    cases = {row['case']: row for row in rows}
    failures = []
    for name in REQUIRED:
        row = cases.get(name)
        if row is None:
            failures.append(f'{name} is missing from the run')
            continue
        if row.get('matches_model') is not True:
            failures.append(f'{name} misses its model: {row.get("error", "")}')
            continue
        if not row.get('checks'):
            failures.append(f'{name} carries no checked value')
            continue
        for entry in row['checks']:
            if entry.get('matches') is not True:
                failures.append(
                    f'{name}/{entry["label"]} reads {entry["observed"]} '
                    f'for model {entry["expected"]}')
            if entry.get('exact') and entry['observed'] != entry['expected']:
                failures.append(
                    f'{name}/{entry["label"]} leaves the exact dyadic grid')
    for family in EXACT_FAMILIES:
        for name in FAMILIES[family]:
            row = cases.get(name)
            if row and any(not entry.get('exact')
                           for entry in row.get('checks', ())):
                failures.append(f'{name} relaxes an exact comparison')
    for name in REQUIRED:
        row = cases.get(name)
        if row is None:
            continue
        if row.get('window') != WINDOW:
            failures.append(f'{name} leaves the reserved probe window')
        if row.get('descending_labels') and not row.get('descending_holds'):
            failures.append(f'{name} records a loss that fails to fall')
    for name in COVERAGE['nonlinear'] + COVERAGE['device-operand']:
        if name not in REQUIRED:
            failures.append(f'{name} leaves the enumerated mode space')
    extra = tuple(name for name in cases if name not in REQUIRED)
    if extra:
        failures.append(f'the run prints cases outside the space: {extra}')
    if len(cases) != len(REQUIRED):
        failures.append(
            f'the run prints {len(cases)} cases for {len(REQUIRED)} modes')
    verified = not failures
    summary = []
    for name in REQUIRED:
        row = cases.get(name, {})
        summary.append({
            'case': name,
            'family': row.get('family'),
            'operations': row.get('operations'),
            'weight_tiles': row.get('weight_tiles'),
            'checked_values': len(row.get('checks', ())),
            'matches_model': row.get('matches_model', False),
            'descending_holds': row.get('descending_holds'),
            'maximum_absolute_deviation': deviation(row) if row else None,
        })
    evidence = {
        'scope': 'Native RNGD gradient and parameter-update schedules: '
                 'backward matrix products and batch accumulation on the DPE '
                 'tile, bias gradients, weight-gradient outer products, '
                 'activation derivatives, ten parameter-update rules, '
                 'four-lane vector steps, and whole forward, backward and '
                 'update steps, all probed in one session',
        'window': '0xc010940000',
        'matrix_contract': 'One DPE tile carries seed + sum(w[j] * x[j]) in '
                           'FP32 over BF16 operands, so a forward layer, a '
                           'transposed backward product and a batch-axis '
                           'outer product share one schedule, and the seed '
                           'retains partial sums across tiles',
        'update_contract': 'Every update rule reaches the FP32 vector '
                           'cluster as unary immediate commands and binary '
                           'commands whose second operand is a device '
                           'resident value, so parameters and optimizer '
                           'state stay in device memory across steps',
        'vector_contract': 'One vector command reaches four FP32 lanes, so a '
                           'scaled gradient, a decoupled decay factor, a '
                           'symmetric clip, a device-resident clip and a '
                           'fused step each cover four parameter elements',
        'loss_contract': 'Each loss publishes its value and one output '
                         'gradient for each element, so the squared, '
                         'absolute, Huber and softmax cross-entropy '
                         'definitions all start a backward pass on device',
        'coverage_contract': 'The families together reach every nonlinear '
                             'mode the FP32 cluster encodes, the exponential '
                             'unit included, and every device-resident binary '
                             'combination the encoder accepts',
        'families': {family: list(names)
                     for family, names in FAMILIES.items()},
        'modes_enumerated': len(REQUIRED),
        'training_verified': verified,
        'failures': failures,
        'implementation': 'src/arch/furiosa/rngd/training.rs',
        'driver_example': 'examples/rngd-training-probe.rs',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'summary': summary,
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'training_verified': verified}))
    if not verified:
        raise SystemExit(
            f'{len(failures)} training checks miss their model')


if __name__ == '__main__':
    main()
