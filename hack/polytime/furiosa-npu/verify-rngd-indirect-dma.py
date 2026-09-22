#!/usr/bin/env python3
"""Pin one native indirect Tensor DMA run as evidence.

Reads the JSON lines that `rngd-indirect-dma` prints on the accelerator host.
Both address-entry cases must match the additive model, which places iteration
`i` of the indirect side at `base + i * stride + indirect_indices[i]`. The list
entry cases record what the engine produces for each candidate table encoding.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
REFERENCES = REPO / 'contrib/polytime-machine-npu/tests/reference'
ADDRESS_CASES = ('source-address', 'destination-address')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path, help='JSON lines from the host run')
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-indirect-dma.json')
    parser.add_argument('--binary', type=Path)
    args = parser.parse_args()
    rows = [json.loads(line) for line in
            args.run.read_text().splitlines() if line.strip()]
    cases = {row['case']: row for row in rows}
    for name in ADDRESS_CASES:
        row = cases.get(name)
        if row is None:
            raise ValueError(f'{name} is missing from the run')
        if row.get('matches_additive_model') is not True:
            raise ValueError(f'{name} misses the additive model: {row}')
    evidence = {
        'scope': 'Native indirect Tensor DMA index contract for descriptor '
                 'opcodes 1 and 2, probed against a tagged source region',
        'address_entry_contract': 'Iteration i of the indirect side reaches '
                                  'base + i * stride + indirect_indices[i], '
                                  'with the index counted in bytes',
        'address_entry_verified': True,
        'list_entry_contract': 'Word offsets, double-word offsets and '
                               'double-word device addresses in a table the '
                               'index names leave the loop addresses in place, '
                               'so a further descriptor field enables the list '
                               'path',
        'implementation': 'src/arch/furiosa/rngd/tuc.rs',
        'task_builder': 'src/arch/furiosa/rngd/task.rs:dma_descriptor_task',
        'driver_example': 'examples/rngd-indirect-dma.rs',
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
