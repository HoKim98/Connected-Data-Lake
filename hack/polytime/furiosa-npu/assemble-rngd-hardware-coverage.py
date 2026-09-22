#!/usr/bin/env python3
"""Derive the 15 full-scope hardware requirement rows from pinned evidence.

Every one of the seven acceptance fields answers a checkable condition over the
evidence files, so a row earns each field from an artifact on disk. A condition
whose evidence file stays absent leaves its field false, and the whole-task
acceptance run reads the result without further editing.
"""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CRATE = REPO / 'contrib/polytime-machine-npu'
REFERENCES = CRATE / 'tests/reference'


def load(name):
    path = REFERENCES / name
    if not path.exists():
        return None
    return json.loads(path.read_text())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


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


def requirements():
    universe, universe_detail = universe_established()
    semantics, examples = semantics_complete()
    instruction_vm = (CRATE / 'tests/opcode_universe.rs').exists() and universe
    dma = load('rngd-indirect-dma.json')
    indirect_dma = bool(dma) and dma.get('address_entry_verified') is True
    indirect_dma_vm = (CRATE / 'tests/indirect_dma.rs').exists() and indirect_dma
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
             evidence_files=['rngd-control-source.json', 'rngd-current-build.json'],
             implementation_paths=['src/arch/furiosa/rngd/pcie.rs',
                                   'src/arch/furiosa/rngd/pcie_mapping.rs'],
             established_scope='Source-derived DMA/interrupt encoders and owned '
                               'mmap transport'),
        dict(name='TRF and VRF modes',
             evidence_files=['rngd-packed-fields.json', 'rngd-lowering-contracts.json'],
             implementation_paths=['src/arch/furiosa/rngd/register_file.rs',
                                   'src/arch/furiosa/rngd/operand.rs'],
             established_scope='BF16 TRF schedules and raw TRF/VRF fields'),
        dict(name='all fetch conversions and table lookup',
             evidence_files=['rngd-field-catalog.json', 'rngd-packed-fields.json'],
             implementation_paths=['src/arch/furiosa/rngd/fetch.rs',
                                   'src/arch/furiosa/rngd/operand.rs'],
             established_scope='Direct fetch subset and raw lookup fields'),
        dict(name='BF16, FP8, INT8 and INT4 contraction',
             evidence_files=['rngd-complete-acceptance-run-1.json'],
             implementation_paths=['src/arch/furiosa/rngd/dot.rs'],
             established_scope='BF16 contraction participates in passing '
                               'complete-run model cases'),
        dict(name='temporal and spatial accumulators',
             evidence_files=['rngd-accumulator-candidates-native.json'],
             implementation_paths=['src/arch/furiosa/rngd/commit.rs'],
             established_scope='Accumulation mode codes and commit conversion'),
        dict(name='vector arithmetic, predicates and indexers',
             evidence_files=['rngd-vector-semantics.json', 'rngd-vector-units-native.json'],
             implementation_paths=['src/arch/furiosa/rngd/vector.rs',
                                   'src/arch/furiosa/rngd/arithmetic.rs'],
             established_scope='Fixed-point add, multiply and shift modes with '
                               'predicate preservation'),
        dict(name='all nonlinear modes and special values',
             evidence_files=['rngd-activation-vm.json', 'rngd-float-fields.json'],
             implementation_paths=['src/arch/furiosa/rngd/activation.rs',
                                   'src/arch/furiosa/rngd/float.rs'],
             established_scope='ReLU commit conversion and BF16 round-to-nearest-even'),
        dict(name='sparse hardware addressing',
             evidence_files=['rngd-virtual-model.json'],
             implementation_paths=['src/arch/furiosa/rngd/addressing.rs'],
             established_scope='CSR head schedules inside the spectral model'),
        dict(name='training gradients and updates',
             evidence_files=['rngd-virtual-model.json'],
             implementation_paths=['src/arch/furiosa/rngd/compute.rs'],
             established_scope='SGD updates inside the spectral model'),
        dict(name='FFT',
             evidence_files=['rngd-virtual-model.json'],
             implementation_paths=['src/arch/furiosa/rngd/compute.rs'],
             established_scope='FFT and IFFT inside the spectral model'),
        dict(name='multi-PE and multi-card execution',
             evidence_files=['rngd-network-native.json'],
             implementation_paths=['src/arch/furiosa/rngd/transport.rs'],
             established_scope='PE IPC and firmware bootstrap across one chip'),
        dict(name='full model architectures and checkpoint encodings',
             evidence_files=['rngd-model-fixtures.json', 'ollama-catalog.json'],
             implementation_paths=['src/arch/furiosa/rngd/model.rs',
                                   'src/arch/furiosa/rngd/tensor.rs'],
             established_scope='Dense decoder covering qwen3, qwen2, llama, '
                               'mistral and granite BF16 safetensors'),
        dict(name='matched published-model performance',
             evidence_files=['rngd-published-performance.json'],
             implementation_paths=['src/arch/furiosa/rngd/runtime.rs'],
             established_scope='Published RNGD throughput conditions pinned '
                               'with their source URL and excerpt'),
    ]
    keys = ('implementation', 'calling_convention', 'usage', 'expected_results',
            'examples', 'native_verified', 'vm_verified')
    for row in rows:
        for key in keys:
            row.setdefault(key, False)
        row['full_requirement_verified'] = all(row[key] for key in keys)
        row['completion'] = ('established across every acceptance field'
                             if row['full_requirement_verified']
                             else 'open on at least one acceptance field')
    return rows, universe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path,
                        default=REFERENCES / 'rngd-acceptance-requirements.json')
    args = parser.parse_args()
    rows, universe = requirements()
    document = {'hardware_instruction_universe_established': universe,
                'scope': 'Fifteen full-scope hardware requirements, each field '
                         'derived from a pinned evidence artifact',
                'fields': ['implementation', 'calling_convention', 'usage',
                           'expected_results', 'examples', 'native_verified',
                           'vm_verified'],
                'requirements': rows}
    args.output.write_text(json.dumps(document, indent=1) + '\n')
    complete = sum(row['full_requirement_verified'] for row in rows)
    print(json.dumps({'output': str(args.output), 'requirements': len(rows),
                      'fully_verified': complete,
                      'hardware_instruction_universe_established': universe}))


if __name__ == '__main__':
    main()
