#!/usr/bin/env python3
"""Pin one native sparse hardware addressing run as evidence.

Reads the JSON lines that `rngd-sparse-probe` prints on the accelerator host.
Every enumerated mode must match the model the example computes on its own:
the dense iterator indexers, descending and replaying strides on every
indexer, the mixed-radix order three active indexers carry, gather and scatter
through both entry kinds on every indirect dimension, indirect walks nested
under an outer indexer in both directions, the full 32-slot index table,
repeated and unaligned index tables, the dual opcode that drives both
descriptor sides from one table, the CSR row
walks and CSC column walks over one sparse matrix, both dense expansions, and
the sparse matrix-vector products the gathered operands feed into the dot
engine.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
DIMENSIONS = range(8)
TRIPLES = range(6)
FAMILIES = ('dense-indexer', 'descending', 'replay', 'gather-address',
            'gather-list', 'scatter-address', 'scatter-list',
            'nested-gather', 'nested-scatter', 'csr-row', 'csc-column')


def required_cases():
    """Every case name one complete sweep publishes."""
    names = [f'{family}-{index}'
             for family in FAMILIES for index in DIMENSIONS]
    names += [f'triple-{index}' for index in TRIPLES]
    names += ['full-gather-32', 'full-scatter-32']
    names += ['duplicate-source', 'duplicate-destination', 'unaligned-index']
    names += ['dual-address', 'dual-list']
    names += ['csr-expansion', 'csc-expansion']
    names += [f'product-row-{index}' for index in DIMENSIONS]
    names += ['product-expanded']
    return names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-sparse.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    cases = {row['case']: row for row in rows}
    missed = []
    for name in required_cases():
        row = cases.get(name)
        if row is None:
            raise ValueError(f'{name} is missing from the run')
        if row.get('matches_model') is not True:
            missed.append(row)
        elif row.get('unmodelled_iterations', 0) != 0:
            missed.append(row)
    evidence = {
        'scope': 'Native sparse hardware addressing over the RNGD Tensor DMA: '
                 'every iterator indexer dimension with a positive, negative '
                 'and zero stride, the mixed-radix order of three active '
                 'indexers, gather and scatter through both indirect entry '
                 'kinds, nested indirect walks in both directions, the full '
                 '32-slot index table, repeated and unaligned index '
                 'tables, the dual opcode that drives both descriptor '
                 'sides, CSR row and CSC column index walks, both '
                 'dense expansions, and the sparse matrix-vector products '
                 'built on the additive index contract',
        'iterator_contract': 'Each side carries eight iterator indexers with a '
                             'uint16 limit and a signed int32 stride, axis 0 '
                             'advances fastest, and one iteration moves a '
                             '32-byte granule',
        'opcode_contract': 'The two-bit dma_desc_t.metadata opcode names the '
                           'source side in bit 0 and the destination side in '
                           'bit 1, so value 3 drives both sides from the one '
                           '32-slot index table',
        'index_contract': 'Iteration i of the indirect side reaches base + '
                          'i * stride + indirect_indices[i] in bytes, so '
                          'indices[i] = (target - i) * stride reaches the '
                          'granule the walk names',
        'compressed_contract': 'A CSR row walk gathers the vector lanes the '
                               'row columns name, a CSC column walk scatters '
                               'a column into the row slots it names, and the '
                               'two expansions rebuild one matrix in '
                               'transposed order',
        'sparse_verified': not missed,
        'modes_enumerated': len(required_cases()),
        'implementation': 'src/arch/furiosa/rngd/addressing.rs',
        'task_builder': 'src/arch/furiosa/rngd/task.rs:dma_descriptor_task',
        'driver_example': 'examples/rngd-sparse-probe.rs',
        'run_sha256': hashlib.sha256(args.run.read_bytes()).hexdigest(),
        'cases': rows,
    }
    if args.binary:
        evidence['binary_sha256'] = hashlib.sha256(
            args.binary.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(evidence, indent=1) + '\n')
    print(json.dumps({'output': str(args.output), 'cases': len(rows),
                      'sparse_verified': not missed}))
    if missed:
        raise SystemExit(
            f'{len(missed)} sparse cases miss their model: '
            + ', '.join(row['case'] for row in missed))


if __name__ == '__main__':
    main()
